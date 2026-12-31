import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { Repo } from '../src/server/git.js';
import { openServer, createApp } from '../src/server/app.js';
import { now } from '../src/server/db.js';
import { fixture as binaryFixture } from './helpers.js';

const quiet = { info() {}, error() {} };

function repositories(t) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'td-repo-sync-'));
  const cleanup = [];
  t.after(async () => {
    for (const close of cleanup.reverse()) await close();
    fs.rmSync(root, { recursive: true, force: true });
  });
  const remote = path.join(root, 'remote.git');
  const producer = path.join(root, 'producer');
  const dataDir = path.join(root, 'server');
  const local = path.join(dataDir, 'repo');
  const git = (dir, ...args) => execFileSync('git', args, { cwd: dir, encoding: 'utf8', stdio: 'pipe' }).trim();
  fs.mkdirSync(dataDir);
  git(root, 'init', '--bare', '-q', '-b', 'main', remote);
  git(root, 'clone', '-q', remote, producer);
  const commit = (dir, files, message = 'fixture change') => {
    for (const [file, content] of Object.entries(files)) {
      fs.mkdirSync(path.dirname(path.join(dir, file)), { recursive: true });
      fs.writeFileSync(path.join(dir, file), typeof content === 'string' ? content : JSON.stringify(content));
    }
    git(dir, 'add', '-A');
    git(dir, '-c', 'user.name=Test', '-c', 'user.email=test@example.invalid', 'commit', '-q', '-m', message);
    return git(dir, 'rev-parse', 'HEAD');
  };
  const base = commit(producer, {
    'data/decomp.json': { name: 'before', sourceDirs: ['src'], includeDirs: ['include'], headerGlobs: ['include/**'], obsoleteSetting: true },
    'src/base.cpp': 'int base_value;\n',
    '.gitattributes': '* text eol=lf\n',
    '.gitignore': 'ignored.txt\n',
  });
  git(producer, 'push', '-q', 'origin', 'HEAD');
  git(root, 'clone', '-q', remote, local);
  git(local, 'remote', 'rename', 'origin', 'publish');
  git(local, 'remote', 'add', 'origin', path.join(root, 'wrong-remote.git'));
  const advance = (files) => {
    const head = commit(producer, files);
    git(producer, 'push', '-q', 'origin', 'HEAD');
    return head;
  };
  return { root, remote, producer, dataDir, local, git, commit, base, advance, cleanup, repo: new Repo(local) };
}

function serverFixture(t, repos) {
  fs.writeFileSync(path.join(repos.dataDir, 'server.json'), JSON.stringify({ pushRemote: 'publish', verifyConcurrency: 2, publicUrl: 'http://127.0.0.1', listen: { host: '127.0.0.1', port: 0 } }));
  const ctx = openServer(repos.dataDir, { log: quiet });
  const exe = path.join(repos.dataDir, 'target.exe');
  const pe = binaryFixture().pe;
  fs.writeFileSync(exe, pe);
  ctx.store.run(`INSERT INTO versions (id, sha256, file, size, is_current, created_at) VALUES ('test', 'test', ?, ?, 1, ?)`, exe, pe.length, now());
  const user = Number(ctx.store.run(`INSERT INTO users (name, role, status, created_at) VALUES ('maintainer', 'maintainer', 'active', ?)`, now()).lastInsertRowid);
  repos.cleanup.push(() => { ctx.verifier.stop(); ctx.store.db.close(); });
  const batch = (kind, base = repos.base, files = { 'forbidden.txt': 'invalid\n' }) => {
    const id = Number(ctx.store.run(`INSERT INTO batches (user_id, base_commit, files_json, state, kind, created_at) VALUES (?, ?, ?, 'queued', ?, ?)`, user, base, JSON.stringify(files), kind, now()).lastInsertRowid);
    if (kind === 'code') {
      const symbol = `fn_${id}`;
      ctx.store.run(`INSERT INTO symbols (id, kind, unit, created_at) VALUES (?, 'function', 'src/base.cpp', ?)`, symbol, now());
      const task = Number(ctx.store.run(`INSERT INTO tasks (symbol_id, state, updated_at) VALUES (?, 'verifying', ?)`, symbol, now()).lastInsertRowid);
      ctx.store.run(`INSERT INTO attempts (task_id, user_id, base_commit, files_json, state, batch_id, created_at) VALUES (?, ?, ?, ?, 'queued', ?, ?)`, task, user, base, JSON.stringify(files), id, now());
    }
    return id;
  };
  return { ctx, batch, user };
}

async function drained(verifier) {
  for (let i = 0; i < 100 && verifier.running; i++) await new Promise((resolve) => setTimeout(resolve, 10));
  assert.equal(verifier.running, 0, 'verification finishes');
}

test('sync fetches pushRemote and fast-forwards its current branch, preserving local-ahead work', (t) => {
  const r = repositories(t);
  const remoteHead = r.advance({ 'src/remote.cpp': 'int remote_value;\n' });
  assert.deepEqual(r.repo.sync('publish'), { remote: 'publish', branch: 'refs/heads/main', before: r.base, head: remoteHead, remoteHead, state: 'fast-forward' });
  assert.equal(fs.readFileSync(path.join(r.local, 'src/remote.cpp'), 'utf8'), 'int remote_value;\n');
  assert.equal(r.repo.sync('publish').state, 'current');
  const ahead = r.commit(r.local, { 'src/local.cpp': 'int local_value;\n' });
  assert.equal(r.repo.sync('publish').state, 'ahead');
  assert.equal(r.repo.head(), ahead);
  assert.equal(r.repo.show('HEAD', 'src/local.cpp'), 'int local_value;\n');
});

test('divergence touching the same file gives both commits and leaves both histories and worktree intact', (t) => {
  const r = repositories(t);
  const local = r.commit(r.local, { 'src/base.cpp': 'int local_value;\n' });
  const remote = r.advance({ 'src/base.cpp': 'int base_value;\nint remote_value;\n' });
  assert.throws(() => r.repo.sync('publish'), (e) => /diverged/.test(e.message) && e.message.includes(local) && e.message.includes(remote) && e.message.includes('src/base.cpp') && /maintainer.*reconcile/.test(e.message));
  assert.equal(r.repo.head(), local);
  assert.equal(r.repo.show('HEAD', 'src/base.cpp'), 'int local_value;\n');
  assert.equal(r.repo.isClean(), true);
});

test('divergence over disjoint files is joined by a merge commit keeping both histories', (t) => {
  const r = repositories(t);
  const local = r.commit(r.local, { 'src/local.cpp': 'int local_value;\n' });
  const remote = r.advance({ 'README.md': 'docs\n' });
  const result = r.repo.sync('publish');
  assert.equal(result.state, 'merged');
  assert.equal(result.before, local);
  assert.equal(result.remoteHead, remote);
  assert.deepEqual(r.git(r.local, 'log', '-1', '--format=%P').split(' '), [local, remote]);
  assert.equal(r.repo.show('HEAD', 'src/local.cpp'), 'int local_value;\n');
  assert.equal(r.repo.show('HEAD', 'README.md'), 'docs\n');
  assert.equal(r.repo.isClean(), true);
  r.repo.push('publish');
  assert.equal(r.repo.sync('publish').state, 'current');
});

test('dirty tracked, staged and untracked files are preserved, as are ignored files upstream would track', (t) => {
  const r = repositories(t);
  r.advance({ 'src/base.cpp': 'int upstream_value;\n', 'new.txt': 'remote\n' });
  fs.writeFileSync(path.join(r.local, 'src/base.cpp'), 'int operator_edit;\n');
  fs.writeFileSync(path.join(r.local, 'new.txt'), 'local\n');
  r.git(r.local, 'add', 'src/base.cpp');
  const index = r.git(r.local, 'show', ':src/base.cpp');
  assert.throws(() => r.repo.sync('publish'), /dirty server working tree/);
  assert.equal(r.repo.head(), r.base);
  assert.equal(r.git(r.local, 'show', ':src/base.cpp'), index);
  assert.equal(fs.readFileSync(path.join(r.local, 'new.txt'), 'utf8'), 'local\n');
});

test('ignored untracked content is not overwritten by a fast-forward', (t) => {
  const r = repositories(t);
  fs.writeFileSync(path.join(r.local, 'ignored.txt'), 'operator data\n');
  fs.writeFileSync(path.join(r.producer, 'ignored.txt'), 'remote data\n');
  r.git(r.producer, 'add', '-f', 'ignored.txt');
  r.advance({ 'src/remote.cpp': 'int remote_value;\n' });
  assert.throws(() => r.repo.sync('publish'), /overwritten|untracked/i);
  assert.equal(r.repo.head(), r.base);
  assert.equal(fs.readFileSync(path.join(r.local, 'ignored.txt'), 'utf8'), 'operator data\n');
});

test('failed fetch never reuses FETCH_HEAD or reports success', (t) => {
  const r = repositories(t);
  r.repo.sync('publish');
  r.git(r.local, 'remote', 'set-url', 'publish', path.join(r.root, 'unavailable.git'));
  assert.throws(() => r.repo.sync('publish'), /repository sync.*failed.*local HEAD/s);
  assert.equal(r.repo.head(), r.base);
});

test('code and maintenance admission waits for every active lane and retries dirty sync safely', async (t) => {
  const r = repositories(t);
  const { ctx, batch } = serverFixture(t, r);
  const remote = r.advance({ 'src/remote.cpp': 'int remote_value;\n' });
  const code = batch('code', remote);
  const maintenance = batch('maintenance', remote);
  for (const lane of [ctx.verifier, ctx.merger, ctx.checks]) {
    lane.running = 1;
    ctx.verifier.pump();
    assert.equal(r.repo.head(), r.base);
    assert.equal(ctx.store.get('SELECT state FROM batches WHERE id = ?', code).state, 'queued');
    lane.running = 0;
  }
  fs.writeFileSync(path.join(r.local, 'operator.txt'), 'preserve me\n');
  ctx.verifier.pump();
  for (const id of [code, maintenance]) {
    const row = ctx.store.get('SELECT state, result_json FROM batches WHERE id = ?', id);
    assert.equal(row.state, 'queued');
    assert.match(JSON.parse(row.result_json).repositorySync.error, /dirty server working tree/);
  }
  assert.equal(ctx.verifier.repositoryBlocked, true);
  assert.equal(fs.readFileSync(path.join(r.local, 'operator.txt'), 'utf8'), 'preserve me\n');
  fs.renameSync(path.join(r.local, 'operator.txt'), path.join(r.root, 'preserved.txt'));
  ctx.verifier.pump();
  await drained(ctx.verifier);
  assert.equal(r.repo.head(), remote);
  assert.equal(ctx.verifier.repositoryBlocked, false);
  for (const id of [code, maintenance]) {
    const row = ctx.store.get('SELECT state, result_json FROM batches WHERE id = ?', id);
    assert.equal(row.state, 'returned');
    assert.match(row.result_json, /static gate/);
    assert.equal(JSON.parse(row.result_json).repositorySync, undefined);
  }
});

test('sync failure blocks new merge/check work and an operator reconciliation resumes queued work', async (t) => {
  const r = repositories(t);
  const { ctx, batch, user } = serverFixture(t, r);
  const queued = batch('maintenance');
  const approved = batch('code');
  ctx.store.run(`UPDATE batches SET state = 'open' WHERE id = ?`, approved);
  ctx.store.run(`UPDATE attempts SET state = 'approved' WHERE batch_id = ?`, approved);
  const checkId = Number(ctx.store.run(`INSERT INTO check_jobs (user_id, files_hash, files_json, state, created_at) VALUES (?, 'test', '{}', 'queued', ?)`, user, now()).lastInsertRowid);
  const local = r.commit(r.local, { 'src/local.cpp': 'int local_value;\n', 'src/base.cpp': 'int local_base;\n' });
  const remote = r.advance({ 'src/remote.cpp': 'int remote_value;\n', 'src/base.cpp': 'int remote_base;\n' });
  ctx.verifier.pump();
  const error = JSON.parse(ctx.store.get('SELECT result_json FROM batches WHERE id = ?', queued).result_json).repositorySync.error;
  assert.ok(error.includes(local) && error.includes(remote));
  await ctx.merger.pump();
  ctx.checks.pump();
  assert.equal(ctx.store.get('SELECT state FROM batches WHERE id = ?', approved).state, 'open');
  assert.equal(ctx.store.get('SELECT state FROM check_jobs WHERE id = ?', checkId).state, 'queued');
  assert.equal(r.repo.head(), local);
  // Deliberate operator reconciliation, not an automatic reset/rebase by sync.
  r.git(r.producer, 'fetch', '-q', r.local, 'main');
  r.git(r.producer, 'merge', '-q', '--no-edit', '-s', 'ours', '--no-commit', 'FETCH_HEAD');
  r.git(r.producer, 'checkout', 'FETCH_HEAD', '--', 'src/local.cpp');
  r.git(r.producer, '-c', 'user.name=Test', '-c', 'user.email=test@example.invalid', 'commit', '-q', '--no-edit');
  r.git(r.producer, 'push', '-q', 'origin', 'HEAD');
  ctx.verifier.pump();
  await drained(ctx.verifier);
  assert.equal(ctx.verifier.repositoryBlocked, false);
  assert.equal(ctx.store.get('SELECT state FROM batches WHERE id = ?', queued).state, 'returned');
  ctx.checks.pump();
  for (let i = 0; i < 100 && ctx.checks.running; i++) await new Promise((resolve) => setTimeout(resolve, 10));
  assert.equal(ctx.store.get('SELECT state FROM check_jobs WHERE id = ?', checkId).state, 'done');
  assert.equal(ctx.repo.show('HEAD', 'src/local.cpp'), 'int local_value;\n');
  assert.equal(ctx.repo.show('HEAD', 'src/remote.cpp'), 'int remote_value;\n');
});

test('concurrent batches retain their snapshot until maintenance and code both finish', async (t) => {
  const r = repositories(t);
  const { ctx, batch } = serverFixture(t, r);
  ctx.config.verifyConcurrency = 2;
  const releases = [];
  const hold = () => new Promise((resolve) => releases.push(resolve));
  const code = batch('code');
  const maintenance = batch('maintenance');
  ctx.verifier.verifyBatch = async (b) => { await hold(); ctx.store.run(`UPDATE batches SET state = 'returned' WHERE id = ?`, b.id); };
  ctx.maintenance.run = async (id) => { await hold(); ctx.store.run(`UPDATE batches SET state = 'returned' WHERE id = ?`, id); };
  ctx.verifier.pump();
  assert.equal(ctx.verifier.running, 2);
  assert.equal(ctx.store.get('SELECT state FROM batches WHERE id = ?', code).state, 'verifying');
  assert.equal(ctx.store.get('SELECT state FROM batches WHERE id = ?', maintenance).state, 'verifying');
  const remote = r.advance({ 'src/cohort.cpp': 'int cohort_value;\n' });
  const next = batch('maintenance');
  ctx.verifier.pump();
  releases.shift()();
  await new Promise((resolve) => setImmediate(resolve));
  assert.equal(ctx.verifier.running, 1);
  assert.equal(r.repo.head(), r.base);
  assert.equal(ctx.store.get('SELECT state FROM batches WHERE id = ?', next).state, 'queued');
  releases.shift()();
  await new Promise((resolve) => setImmediate(resolve));
  assert.equal(r.repo.head(), remote);
  assert.equal(ctx.store.get('SELECT state FROM batches WHERE id = ?', next).state, 'verifying');
  releases.shift()();
  await drained(ctx.verifier);
});

test('FF reloads compile-command paths and invalidates old checks before maintenance uses new roots', async (t) => {
  const r = repositories(t);
  const { ctx, batch } = serverFixture(t, r);
  const id = batch('maintenance', r.base, { 'fresh/empty.h': '' });
  ctx.store.run(`INSERT INTO batch_checks (batch_id, head, check_json) VALUES (?, ?, '{}')`, id, r.base);
  const shared = ctx.project;
  const remote = r.advance({
    'data/decomp.json': { name: 'after', sourceDirs: ['newsrc'], includeDirs: ['fresh'], headerGlobs: ['fresh/**'], toolchain: 'newtool', compileCommands: 'data/new-commands.json' },
    'data/new-commands.json': { shapes: [['/c']], units: {} },
    'data/toolchain.lock.json': { newtool: { clSha256: 'new-digest' } },
  });
  ctx.verifier.pump();
  await drained(ctx.verifier);
  assert.equal(ctx.store.get('SELECT state FROM batches WHERE id = ?', id).state, 'merged');
  assert.equal(ctx.repo.isAncestor(remote), true);
  assert.equal(ctx.repo.show('HEAD', 'fresh/empty.h'), '');
  assert.equal(ctx.project, shared);
  assert.equal(ctx.maintenance.project, shared);
  assert.equal(ctx.tasks.project, shared);
  assert.equal(ctx.project.name, 'after');
  assert.equal(ctx.project.obsoleteSetting, undefined);
  assert.deepEqual(ctx.project.compile, { shapes: [['/c']], units: {} });
  assert.equal(ctx.config.envDigest, 'new-digest');
  assert.equal(ctx.store.get('SELECT COUNT(*) AS n FROM batch_checks').n, 0);
});

test('compile settings that arrive through the remote leave the units they change owed a measurement', async (t) => {
  const r = repositories(t);
  const { ctx } = serverFixture(t, r);
  const decomp = { name: 'before', sourceDirs: ['src'], includeDirs: [], headerGlobs: [], compileCommands: 'data/compile.json' };
  const list = (a) => ({ shapes: [['/one'], ['/two']], units: { 'src/a.cpp': a, 'src/b.cpp': 0, 'src/gone.cpp': a } });
  const owed = [];
  ctx.verifier.remeasureOwed = function () { owed.push([...this.owedUnits].sort()); this.owedUnits = new Set(); };
  const sync = () => { ctx.verifier.needsSync = true; ctx.verifier.pump(); };
  r.advance({ 'data/decomp.json': decomp, 'data/compile.json': list(0), 'src/a.cpp': 'int a;\n', 'src/b.cpp': 'int b;\n' });
  sync();
  owed.length = 0;
  r.advance({ 'data/compile.json': list(9) });
  sync();
  assert.equal(ctx.verifier.syncError, null, 'a shape that does not exist does not stop synchronization');
  r.advance({ 'data/compile.json': list(1) });
  sync();
  assert.deepEqual(owed, [['src/a.cpp']], 'owed once its shape exists');
});

test('split web serves only published config and lock snapshots, even during an unpublished FF', async (t) => {
  const r = repositories(t);
  const { ctx } = serverFixture(t, r);
  ctx.verifier.syncRepository();
  const web = openServer(r.dataDir, { log: quiet });
  web.runsWorker = false;
  const server = createApp(web);
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  r.cleanup.push(async () => { await new Promise((resolve) => server.close(resolve)); web.store.db.close(); });
  const info = async () => {
    const response = await fetch(`http://127.0.0.1:${server.address().port}/api/info`);
    assert.equal(response.status, 200);
    return response.json();
  };
  r.advance({ 'data/decomp.json': { name: 'published', toolchain: 'newtool' }, 'data/toolchain.lock.json': { newtool: { clSha256: 'published-digest' } } });
  r.repo.sync('publish'); // Repo moved, but the worker has not reloaded/published project data yet.
  let response = await info();
  assert.equal(response.project, 'before');
  assert.equal(response.toolchain, 'msvc2010');
  assert.deepEqual(response.toolchainLock, {});
  fs.writeFileSync(path.join(r.local, 'data/decomp.json'), '{partial worktree write');
  ctx.verifier.refreshProject();
  ctx.store.setMeta('repository_project_head', r.repo.head());
  response = await info();
  assert.equal(response.project, 'published');
  assert.equal(response.toolchain, 'newtool');
  assert.deepEqual(response.toolchainLock, { newtool: { clSha256: 'published-digest' } });
  assert.equal(web.config.envDigest, 'published-digest');
});

test('startup refreshes an idle worker even with no queued batches', (t) => {
  const r = repositories(t);
  const { ctx } = serverFixture(t, r);
  const remote = r.advance({ 'data/decomp.json': { name: 'startup-refreshed' } });
  ctx.verifier.start();
  ctx.verifier.stop();
  assert.equal(r.repo.head(), remote);
  assert.equal(ctx.project.name, 'startup-refreshed');
  assert.equal(ctx.store.getMeta('repository_project_head'), remote);
});

test('missing incoming compile commands block verification without publishing stale project data', async (t) => {
  const r = repositories(t);
  const { ctx, batch } = serverFixture(t, r);
  ctx.verifier.syncRepository();
  const id = batch('maintenance');
  const remote = r.advance({ 'data/decomp.json': { name: 'broken', compileCommands: 'data/commands.json' } });
  ctx.verifier.pump();
  assert.equal(r.repo.head(), remote);
  assert.equal(ctx.project.name, 'before');
  assert.equal(ctx.store.getMeta('repository_project_head'), r.base);
  const row = ctx.store.get('SELECT state, result_json FROM batches WHERE id = ?', id);
  assert.equal(row.state, 'queued');
  assert.match(JSON.parse(row.result_json).repositorySync.error, /missing compile commands: data\/commands\.json/);
  const repaired = r.advance({ 'data/commands.json': { shapes: [['/c']], units: {} } });
  ctx.verifier.pump();
  await drained(ctx.verifier);
  assert.equal(ctx.project.name, 'broken');
  assert.equal(ctx.store.getMeta('repository_project_head'), repaired);
  assert.equal(ctx.verifier.repositoryBlocked, false);
  assert.equal(ctx.store.get('SELECT state FROM batches WHERE id = ?', id).state, 'returned');
});

test('continuous submissions join the running lanes without a fetch while the remote has nothing new', async (t) => {
  const r = repositories(t);
  const { ctx, batch } = serverFixture(t, r);
  ctx.merger.start();
  r.cleanup.push(() => ctx.merger.stop());
  const events = [];
  const sync = ctx.repo.sync.bind(ctx.repo);
  ctx.repo.sync = (...args) => { events.push('sync'); return sync(...args); };
  const releases = [];
  ctx.verifier.verifyBatch = async (b) => {
    events.push(`verify:${b.id}`);
    await new Promise((resolve) => releases.push(resolve));
    ctx.store.run(`UPDATE batches SET state = 'returned' WHERE id = ?`, b.id);
  };
  ctx.merger.merge = async (b) => {
    events.push(`merge:${b.id}`);
    ctx.store.run(`UPDATE batches SET state = 'merged' WHERE id = ?`, b.id);
  };
  for (let round = 0; round < 3; round++) {
    const approved = batch('code');
    ctx.store.run(`UPDATE batches SET state = 'open' WHERE id = ?`, approved);
    ctx.store.run(`UPDATE attempts SET state = 'approved' WHERE batch_id = ?`, approved);
    const first = batch('code');
    const second = batch('code');
    const queued = batch('code');
    const start = events.length;
    ctx.verifier.pump();
    // Only the first synchronization after a start fetches; afterwards the remote is only asked.
    assert.deepEqual(events.slice(start), [...(round ? [] : ['sync']), `merge:${approved}`, `verify:${first}`, `verify:${second}`]);
    assert.equal(ctx.verifier.syncPending, false, 'remaining synchronized work does not demand another fetch');
    releases.shift()();
    await new Promise((resolve) => setImmediate(resolve));
    assert.ok(events.includes(`verify:${queued}`));
    const incoming = batch('code');
    ctx.verifier.pump();
    assert.equal(ctx.store.get('SELECT state FROM batches WHERE id = ?', incoming).state, 'queued', 'both lanes are taken');
    releases.shift()();
    await new Promise((resolve) => setImmediate(resolve));
    assert.equal(events.at(-1), `verify:${incoming}`, 'it takes the first free lane while the other still runs');
    assert.equal(ctx.verifier.running, 2);
    assert.equal(events.filter((event) => event === 'sync').length, 1);
    releases.shift()();
    releases.shift()();
    await drained(ctx.verifier);
  }
});

test('old broad partial batches drain small merges and exclude maintenance without blocking code verification', async (t) => {
  const r = repositories(t);
  const { ctx, batch } = serverFixture(t, r);
  ctx.merger.start();
  r.cleanup.push(() => ctx.merger.stop());
  ctx.config.pushRemote = null;
  const makeApproved = (cost) => {
    const id = batch('code');
    ctx.store.run(`UPDATE batches SET state = 'open', cost = ? WHERE id = ?`, cost, id);
    ctx.store.run(`UPDATE attempts SET state = 'approved' WHERE batch_id = ?`, id);
    return id;
  };
  const small = makeApproved(1);
  const broad = makeApproved(140);
  const pending = batch('code');
  ctx.store.run(`UPDATE attempts SET batch_id = ?, state = 'in_review' WHERE batch_id = ?`, broad, pending);
  ctx.store.run(`UPDATE batches SET state = 'returned' WHERE id = ?`, pending);
  const newer = makeApproved(1);
  const otherSmall = makeApproved(1);
  const started = [];
  const releases = new Map();
  const merge = async (b) => {
    started.push(b.id);
    await new Promise((resolve) => releases.set(b.id, resolve));
    ctx.store.run(`UPDATE batches SET state = 'merged' WHERE id = ?`, b.id);
  };
  ctx.merger.merge = merge;
  ctx.merger.mergeApprovedPart = merge;
  const first = ctx.merger.pump();
  assert.deepEqual(started, [small], 'older broad partial prevents admission of newer whole batches');
  releases.get(small)();
  await first;
  const big = ctx.merger.pump();
  assert.deepEqual(started, [small, broad]);
  assert.equal(ctx.merger.runningBig, 1);
  const maintenance = batch('maintenance');
  const code = batch('code');
  let releaseCode;
  ctx.verifier.verifyBatch = async (b) => {
    await new Promise((resolve) => { releaseCode = resolve; });
    ctx.store.run(`UPDATE batches SET state = 'returned' WHERE id = ?`, b.id);
  };
  let releaseMaintenance;
  ctx.maintenance.run = async (id) => {
    await new Promise((resolve) => { releaseMaintenance = resolve; });
    ctx.store.run(`UPDATE batches SET state = 'merged' WHERE id = ?`, id);
  };
  ctx.verifier.pump();
  assert.equal(ctx.store.get('SELECT state FROM batches WHERE id = ?', code).state, 'verifying');
  assert.equal(ctx.store.get('SELECT state FROM batches WHERE id = ?', maintenance).state, 'queued');
  await ctx.merger.pump();
  assert.deepEqual(started, [small, broad]);
  releases.get(broad)();
  await big;
  const smalls = ctx.merger.pump();
  assert.deepEqual(started, [small, broad, newer, otherSmall]);
  assert.equal(ctx.merger.running, 2, 'small merges retain concurrency');
  releases.get(newer)();
  releases.get(otherSmall)();
  await smalls;
  ctx.verifier.pump();
  assert.equal(ctx.verifier.runningMaintenance, 1);
  const waiting = makeApproved(1);
  await ctx.merger.pump();
  assert.ok(!started.includes(waiting), 'maintenance excludes merge commits too');
  ctx.store.run(`UPDATE batches SET state = 'returned' WHERE id = ?`, waiting);
  releaseMaintenance();
  releaseCode();
  await drained(ctx.verifier);
});

test('main advancing during baseline refresh retries instead of committing unchecked results', async (t) => {
  const r = repositories(t);
  const { ctx, batch } = serverFixture(t, r);
  ctx.config.pushRemote = null;
  const id = batch('code', r.base, { 'src/base.cpp': 'int changed_value;\n' });
  ctx.store.run(`UPDATE batches SET state = 'open' WHERE id = ?`, id);
  ctx.store.run(`UPDATE attempts SET state = 'approved' WHERE batch_id = ?`, id);
  ctx.verifier.globalsGate = () => [];
  ctx.verifier.mergeCheck = async () => ({ check: { units: [] }, rec: {}, changedHeaders: [] });
  let release;
  ctx.verifier.refreshBaselines = async () => new Promise((resolve) => { release = resolve; });
  ctx.verifier.evaluate = () => assert.fail('stale baseline must not be evaluated');
  const merging = ctx.merger.merge(ctx.store.get('SELECT * FROM batches WHERE id = ?', id));
  await new Promise((resolve) => setImmediate(resolve));
  const advanced = r.commit(r.local, { 'src/unrelated.cpp': 'int unrelated;\n' });
  release();
  await merging;
  assert.equal(r.repo.head(), advanced);
  assert.equal(ctx.store.get('SELECT state FROM batches WHERE id = ?', id).state, 'open');
  assert.equal(ctx.store.get('SELECT state FROM attempts WHERE batch_id = ?', id).state, 'approved');
});

test('a selected merge superseded during compilation is settled without resurrecting its task', async (t) => {
  const r = repositories(t);
  const { ctx, batch } = serverFixture(t, r);
  const id = batch('code', r.base, { 'src/base.cpp': 'int changed_value;\n' });
  ctx.store.run(`UPDATE batches SET state = 'open' WHERE id = ?`, id);
  ctx.store.run(`UPDATE attempts SET state = 'approved' WHERE batch_id = ?`, id);
  ctx.verifier.globalsGate = () => [];
  let release;
  ctx.verifier.mergeCheck = async () => new Promise((resolve) => { release = resolve; });
  ctx.verifier.refreshBaselines = () => assert.fail('obsolete selection must not refresh or commit');
  const merging = ctx.merger.merge(ctx.store.get('SELECT * FROM batches WHERE id = ?', id));
  ctx.store.run(`UPDATE attempts SET state = 'superseded' WHERE batch_id = ?`, id);
  ctx.store.run(`UPDATE tasks SET state = 'done' WHERE id IN (SELECT task_id FROM attempts WHERE batch_id = ?)`, id);
  release({ check: { units: [] }, rec: {}, changedHeaders: [] });
  await merging;
  assert.equal(r.repo.head(), r.base);
  assert.equal(ctx.store.get('SELECT state FROM batches WHERE id = ?', id).state, 'returned');
  assert.equal(ctx.store.get('SELECT state FROM tasks WHERE id = (SELECT task_id FROM attempts WHERE batch_id = ?)', id).state, 'done');
});

test('split children retain broad-header classification when their merge retries', async (t) => {
  const r = repositories(t);
  const { ctx, batch } = serverFixture(t, r);
  ctx.config.pushRemote = null;
  const parent = batch('code');
  const pending = batch('code');
  ctx.store.run(`UPDATE batches SET state = 'open', cost = 140 WHERE id = ?`, parent);
  ctx.store.run(`UPDATE attempts SET state = 'approved' WHERE batch_id = ?`, parent);
  ctx.store.run(`UPDATE attempts SET batch_id = ?, state = 'in_review' WHERE batch_id = ?`, parent, pending);
  ctx.store.run(`UPDATE batches SET state = 'returned' WHERE id = ?`, pending);
  let child;
  ctx.merger.merge = async (b) => { child = b; };
  await ctx.merger.mergeApprovedPart(ctx.store.get('SELECT * FROM batches WHERE id = ?', parent));
  assert.equal(child.cost, 140);
  const selected = ctx.merger.next();
  assert.equal(selected.batch.id, child.id);
  assert.equal(selected.batch.cost, 140);
  assert.equal(selected.whole, true);
});

test('submissions arriving during fetch wait for a subsequent synchronization', async (t) => {
  const r = repositories(t);
  const { ctx, batch } = serverFixture(t, r);
  const approved = batch('code');
  ctx.store.run(`UPDATE batches SET state = 'open' WHERE id = ?`, approved);
  ctx.store.run(`UPDATE attempts SET state = 'approved' WHERE batch_id = ?`, approved);
  ctx.merger.start();
  r.cleanup.push(() => ctx.merger.stop());
  const first = batch('code');
  const events = [];
  const releases = [];
  ctx.merger.merge = async (b) => {
    events.push(`merge:${b.id}`);
    ctx.store.run(`UPDATE batches SET state = 'merged' WHERE id = ?`, b.id);
  };
  let incoming;
  let incomingHead;
  const sync = ctx.repo.sync.bind(ctx.repo);
  ctx.repo.sync = (...args) => {
    const result = sync(...args);
    events.push('sync');
    if (!incoming) {
      incomingHead = r.advance({ 'src/during-fetch.cpp': 'int during_fetch;\n' });
      incoming = batch('code', incomingHead);
    }
    return result;
  };
  ctx.verifier.verifyBatch = async (b) => {
    events.push(`verify:${b.id}`);
    if (b.id === incoming) assert.equal(r.repo.head(), incomingHead);
    await new Promise((resolve) => releases.push(resolve));
    ctx.store.run(`UPDATE batches SET state = 'returned' WHERE id = ?`, b.id);
  };
  ctx.verifier.pump();
  assert.deepEqual(events, ['sync', `merge:${approved}`, `verify:${first}`]);
  assert.equal(ctx.verifier.syncedThrough, first);
  assert.equal(ctx.store.get('SELECT state FROM batches WHERE id = ?', incoming).state, 'queued');
  assert.equal(ctx.verifier.syncPending, true);
  ctx.verifier.pump();
  assert.equal(events.length, 3, 'another sync must wait until the current verification finishes');
  releases.shift()();
  await new Promise((resolve) => setImmediate(resolve));
  assert.deepEqual(events, ['sync', `merge:${approved}`, `verify:${first}`, 'sync', `verify:${incoming}`]);
  releases.shift()();
  await drained(ctx.verifier);
});

test('verifier priority admission waits until merger startup recovery completes', async (t) => {
  const r = repositories(t);
  const { ctx, batch } = serverFixture(t, r);
  const approved = batch('code');
  ctx.store.run(`UPDATE batches SET state = 'merging' WHERE id = ?`, approved);
  ctx.store.run(`UPDATE attempts SET state = 'approved' WHERE batch_id = ?`, approved);
  let starts = 0;
  ctx.merger.merge = async (b) => {
    starts++;
    assert.equal(ctx.store.get('SELECT state FROM batches WHERE id = ?', b.id).state, 'open');
    ctx.store.run(`UPDATE batches SET state = 'merged' WHERE id = ?`, b.id);
  };
  ctx.verifier.start();
  assert.equal(starts, 0, 'verifier startup must not race merge recovery');
  ctx.merger.start();
  r.cleanup.push(() => ctx.merger.stop());
  ctx.verifier.pump();
  await new Promise((resolve) => setImmediate(resolve));
  assert.equal(starts, 1);
  assert.equal(ctx.store.get('SELECT state FROM batches WHERE id = ?', approved).state, 'merged');
  ctx.merger.stop();
  assert.equal(ctx.merger.started, false);
});

test('symbol corrections during compilation cannot commit analysis from the old context', async (t) => {
  const r = repositories(t);
  const { ctx, batch } = serverFixture(t, r);
  ctx.config.pushRemote = null;
  const files = { 'src/base.cpp': 'int changed_value;\n' };
  const id = batch('code', r.base, files);
  ctx.store.run(`UPDATE batches SET state = 'open' WHERE id = ?`, id);
  ctx.store.run(`UPDATE attempts SET state = 'approved' WHERE batch_id = ?`, id);
  ctx.verifier.globalsGate = () => [];
  let release;
  ctx.verifier.mergeCheck = async () => {
    const cacheSnapshot = ctx.verifier.checkSnapshot(files);
    await new Promise((resolve) => { release = resolve; });
    // The unit was compared while fn_1 had no decorated name.
    const unit = { file: 'src/base.cpp', compiled: true, includes: [], functions: [], inputs: { names: [], symbols: [['fn_1', [null, null, null]]] } };
    return { check: { units: [unit] }, rec: {}, changedHeaders: [], cacheSnapshot };
  };
  ctx.verifier.refreshBaselines = async () => {};
  ctx.verifier.evaluate = () => assert.fail('old symbol analysis must not be evaluated');
  const merging = ctx.merger.merge(ctx.store.get('SELECT * FROM batches WHERE id = ?', id));
  ctx.store.run(`UPDATE symbols SET decorated = '?Corrected@@YAXXZ' WHERE id = 'fn_1'`);
  release();
  await merging;
  assert.equal(r.repo.head(), r.base);
  assert.equal(ctx.store.get('SELECT state FROM batches WHERE id = ?', id).state, 'open');
  assert.equal(ctx.store.get('SELECT state FROM attempts WHERE batch_id = ?', id).state, 'approved');
});

test('older synchronized maintenance drains merge lanes before newer approved code', async (t) => {
  const r = repositories(t);
  const { ctx, batch } = serverFixture(t, r);
  const old = batch('code');
  const maintenance = batch('maintenance');
  const newer = batch('code');
  for (const id of [old, newer]) {
    ctx.store.run(`UPDATE batches SET state = 'open', cost = 1 WHERE id = ?`, id);
    ctx.store.run(`UPDATE attempts SET state = 'approved' WHERE batch_id = ?`, id);
  }
  ctx.verifier.syncRepository();
  ctx.merger.start();
  r.cleanup.push(() => ctx.merger.stop());
  const started = [];
  let releaseOld;
  ctx.merger.merge = async (b) => {
    started.push(b.id);
    if (b.id === old) await new Promise((resolve) => { releaseOld = resolve; });
    ctx.store.run(`UPDATE batches SET state = 'merged' WHERE id = ?`, b.id);
  };
  const first = ctx.merger.pump();
  assert.deepEqual(started, [old]);
  await ctx.merger.pump();
  assert.deepEqual(started, [old], 'timer-driven admission also respects maintenance age');
  releaseOld();
  await first;
  let releaseMaintenance;
  ctx.maintenance.run = async (id) => {
    assert.equal(id, maintenance);
    await new Promise((resolve) => { releaseMaintenance = resolve; });
    ctx.store.run(`UPDATE batches SET state = 'merged' WHERE id = ?`, id);
  };
  ctx.verifier.pump();
  assert.equal(ctx.verifier.runningMaintenance, 1);
  assert.deepEqual(started, [old]);
  releaseMaintenance();
  await drained(ctx.verifier);
  await new Promise((resolve) => setImmediate(resolve));
  assert.deepEqual(started, [old, newer]);
});
