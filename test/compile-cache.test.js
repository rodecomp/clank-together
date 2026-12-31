import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { CompileCache } from '../src/shared/compile-cache.js';

function setup(t) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'td-cc-'));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  const job = path.join(root, 'job');
  fs.mkdirSync(path.join(job, 'out'), { recursive: true });
  const header = path.join(job, 'a.h');
  fs.writeFileSync(header, 'old');
  const base = path.join(job, 'out', 'u');
  for (const ext of ['.obj', '.cod']) fs.writeFileSync(base + ext, 'outputs of old');
  const old = new Date(Date.now() - 60_000);
  fs.utimesSync(header, old, old);
  const cache = () => new CompileCache({ dir: path.join(root, 'cache'), jobDir: job });
  return { header, base, cache };
}

const store = (cache, base, startedMs) => cache.store('k', base, { includes: ['a.h'], log: '== u', hasPre: false, root: '/job', startedMs });

test('outputs of a header unchanged since the compile started are returned for it', (t) => {
  const { base, cache } = setup(t);
  store(cache(), base, Date.now() - 1000);
  assert.ok(cache().restore('k', base, { wantPre: false, root: '/job' }));
});

test('a header rewritten during the compile files nothing under its new contents', (t) => {
  const { header, base, cache } = setup(t);
  const startedMs = Date.now() - 1000;
  fs.writeFileSync(header, 'new'); // a stash pop or checkout while the compiler ran
  store(cache(), base, startedMs);
  assert.equal(cache().restore('k', base, { wantPre: false, root: '/job' }), null);
});

test('pruning drops the manifests of dropped outputs and keeps one restored since', (t) => {
  const { base, cache } = setup(t);
  const c = cache();
  const put = (key, text, ageMs) => {
    for (const ext of ['.obj', '.cod']) fs.writeFileSync(base + ext, text.repeat(300_000));
    c.store(key, base, { includes: ['a.h'], log: '', hasPre: false, root: '/job' });
    const { out } = c.readManifest(key)[0];
    const at = new Date(Date.now() - ageMs);
    fs.utimesSync(path.join(c.dir, 'objects', out.slice(0, 2), out), at, at);
    fs.utimesSync(c.manifestFile(key), at, at);
  };
  put('aa', 'a', 3 * 3600_000);
  put('bb', 'b', 2 * 3600_000);
  put('cc', 'c', 3600_000);
  const restore = (key) => c.restore(key, base, { wantPre: false, root: '/job' });
  assert.ok(restore('aa')); // oldest when stored, but used last
  c.capMb = 1.5; // room for two of the three
  c.prune();
  assert.ok(!fs.existsSync(c.manifestFile('bb')));
  assert.ok(restore('aa'));
  assert.ok(restore('cc'));
});
