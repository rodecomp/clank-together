// Contributor operations, shared by the `td` CLI and the MCP server.

import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync, spawnSync } from 'node:child_process';
import { Api } from './api.js';
import { Workspace, sha256File } from './workspace.js';
import { PEImage } from '../shared/pe.js';
import { checkUnits, summarizeCheck, markCopies } from '../shared/check.js';
import { reconcile } from '../shared/reconcile.js';
import { lintSubmission, matchesAny } from '../shared/lint.js';
import { isUnit, loadProject, loadToolchainLock, projectConfigPaths, scanAnnotations, unitSettings } from '../shared/project.js';
import { hex } from '../shared/annotations.js';
import { fillPlaceholders, resolveCompileRunner, run, unitPrelude } from '../shared/build.js';
import { rememberServer } from './update.js';
import { extractTarGz } from '../shared/tar.js';
import { functionRegions } from '../server/split.js';

export function api(ws) {
  return new Api(ws.config.server, ws.config.token);
}

/**
 * Creates a workspace, or brings an existing one up to date (a rerun after a partial install):
 * clones the repo or fast-forwards a clean clone, downloads and verifies the target, fetches the
 * symbol snapshot and records toolchain settings. A compiler set up earlier is kept unless
 * runner options are given.
 */
export async function setup({ server, dir, token, exe, runner, vc, sdk, image, toolchain, log = console.log }) {
  const anon = new Api(server);
  const info = await anon.get('/api/info');
  if (!info.version) throw new Error('the server has no target version yet');

  const abs = path.resolve(dir);
  const existing = new Workspace(abs);
  const useToken = token ?? existing.config.token;
  // Without a token the workspace is compile-only: it builds and checks the existing source but
  // cannot claim, submit or review (td config token <token> adds one later).
  let me = null;
  if (useToken) {
    // Check the token first: the target download may be limited to approved contributors.
    me = await new Api(server, useToken).get('/api/me');
    log(`authenticated as ${me.name} (${me.role})`);
  } else {
    log(`no API token: compile-only workspace (it cannot claim or submit work). To contribute, create a token under Account on ${server} and run: td config token <token>`);
  }

  if (!fs.existsSync(path.join(abs, '.git'))) {
    log(`cloning ${info.git} into ${abs}`);
    execFileSync('git', ['clone', '-q', info.git, abs], { stdio: 'inherit' });
  } else {
    const { pulled, changed } = pullMain(new Workspace(abs));
    log(pulled ? `updated ${abs} to the server's main` : changed.length ? `kept ${abs} as it is: ${changed.length} uncommitted files` : `kept ${abs} as it is: it has local commits main does not`);
  }
  const ws = new Workspace(abs);
  ws.config.server = server.replace(/\/+$/, '');
  rememberServer(ws.config.server);
  if (useToken) {
    ws.config.token = useToken;
    ws.config.user = me.name;
  }
  fs.mkdirSync(ws.tdDir, { recursive: true });
  ensureIgnored(ws);

  if (exe) {
    const got = sha256File(exe);
    if (got !== info.version.sha256) throw new Error(`${exe} is not the target of version ${info.version.id}: sha256 ${got}, expected ${info.version.sha256}`);
    fs.copyFileSync(exe, ws.targetFile);
  } else {
    await refreshTarget(ws, info.version, log);
  }
  log(`target verified: sha256 ${info.version.sha256}`);

  const lock = loadToolchainLock(abs)[info.toolchain] ?? {};
  if (runner || vc || sdk || image || toolchain || !ws.config.runners?.[info.toolchain]) {
    ws.config.runners = { ...ws.config.runners, [info.toolchain]: runnerConfig({ runner, vc, sdk, image: image ?? (runner === 'docker' ? lock.image : undefined), toolchain, project: ws.project }) };
  }
  ws.save();
  await refreshSymbols(ws, info.version.id);
  ws.config.envDigest = await computeEnvDigest(ws, info.toolchain);
  if (lock.clSha256 && ws.config.envDigest && ws.config.envDigest !== lock.clSha256) {
    log(`WARNING: your cl.exe (sha256 ${ws.config.envDigest}) is not the pinned one (${lock.clSha256}); results may differ from the server`);
  }
  ws.save();
  writeEditorCompileDb(ws);
  return ws;
}

function ensureIgnored(ws) {
  const gi = path.join(ws.dir, '.git', 'info', 'exclude');
  const cur = fs.existsSync(gi) ? fs.readFileSync(gi, 'utf8') : '';
  if (!cur.split(/\r?\n/).includes('.td/')) fs.appendFileSync(gi, `${cur.endsWith('\n') || !cur ? '' : '\n'}.td/\n`);
}

function runnerConfig({ runner, vc, sdk, image, toolchain, project, compiler = project.compile?.compiler }) {
  // --toolchain: a toolchain root laid out like the project's compile commands expect (${TC});
  // the compiler path and include environment come from config/compile.json (`compiler`: an extra
  // toolchain's own, from compile.json toolchains).
  if (toolchain) {
    if (!compiler) throw new Error('this project has no compile.json compiler entry; use --vc instead of --toolchain');
    const type = runner ?? (os.platform() === 'win32' ? 'native' : 'wine');
    const root = type === 'wine' ? 'Z:' + path.posix.resolve(toolchain).replace(/\//g, '\\') : path.win32.resolve(toolchain);
    const clPath = compiler.replaceAll('${TC}', type === 'wine' ? path.posix.resolve(toolchain) : root).replace(type === 'wine' ? /\\/g : /\//g, type === 'wine' ? '/' : '\\');
    if (!fs.existsSync(clPath)) throw new Error(`compiler not found at ${clPath}`);
    const jobs = Math.max(1, os.cpus().length - 2);
    if (type === 'wine') return { type, clPath, wine: 'wine', toolchainRoot: root, jobs, env: { WINEDEBUG: '-all' } };
    return { type, clPath, toolchainRoot: root, jobs, env: { PATH: `${path.dirname(clPath)};${process.env.PATH ?? ''}` } };
  }
  // Nothing local given: compile on the server (remote check).
  if (!runner && !vc && !image) return { type: 'remote' };
  const type = runner ?? (os.platform() === 'win32' && vc ? 'native' : 'docker');
  if (type === 'remote') return { type };
  if (type === 'docker') {
    if (!image) throw new Error('no docker image configured; pass --image or set it in data/toolchain.lock.json');
    return { type, image };
  }
  if (!vc) throw new Error(`--vc <path to the VC directory of Visual Studio 2010> is required for the ${type} runner`);
  const p = type === 'wine' ? path.posix : path.win32;
  const clPath = p.join(vc, 'bin', 'cl.exe');
  if (type === 'wine') return { type, clPath, wine: 'wine', env: { WINEDEBUG: '-all' } };
  const include = [p.join(vc, 'include'), ...(sdk ? [p.join(sdk, 'Include')] : [])].join(';');
  const lib = [p.join(vc, 'lib'), ...(sdk ? [p.join(sdk, 'Lib')] : [])].join(';');
  const ide = p.join(vc, '..', 'Common7', 'IDE');
  return { type, clPath, env: { INCLUDE: include, LIB: lib, PATH: `${p.join(vc, 'bin')};${ide};${process.env.PATH ?? ''}` } };
}

async function computeEnvDigest(ws, toolchain) {
  const r = ws.config.runners?.[toolchain];
  if (!r) return null;
  if (r.type === 'remote') return null; // the server's compiler is the pinned one
  if (r.type !== 'docker') return fs.existsSync(r.clPath) ? sha256File(r.clPath) : null;
  const out = await run('docker', ['run', '--rm', '--network', 'none', r.image, 'sha256sum', '/opt/msvc/bin/cl.exe'], { timeoutMs: 120_000 });
  return /^[0-9a-f]{64}/.exec(out.output)?.[0] ?? null;
}

async function refreshTarget(ws, version, log) {
  if (!version?.sha256) throw new Error('the server has no target checksum');
  const updated = !fs.existsSync(ws.targetFile) || sha256File(ws.targetFile) !== version.sha256;
  if (updated) {
    if (!version.download) throw new Error(`this project does not distribute the target; provide ${ws.targetFile} for version ${version.id} (expected sha256 ${version.sha256})`);
    log?.(`downloading target ${version.id} (${(version.size / 1048576).toFixed(1)} MiB)`);
    await api(ws).download(version.download, ws.targetFile, version.sha256);
  }
  // Another process may already have replaced the file under a long-running MCP workspace.
  ws._pe = null;
  return updated;
}

export async function refreshSymbols(ws, version) {
  // The symbol table is large and changes in bursts; download it only when it changed.
  const etagFile = ws.symbolsFile + '.etag';
  const known = fs.existsSync(ws.symbolsFile) && fs.existsSync(etagFile) ? fs.readFileSync(etagFile, 'utf8') : null;
  const url = version ? `/api/symbols?version=${encodeURIComponent(version)}` : '/api/symbols';
  const r = await api(ws).getIfChanged(url, known);
  if (!r) return JSON.parse(fs.readFileSync(ws.symbolsFile, 'utf8'));
  fs.writeFileSync(ws.symbolsFile, JSON.stringify(r.data));
  if (r.etag) fs.writeFileSync(etagFile, r.etag);
  ws._symbols = null;
  return r.data;
}

/**
 * Writes the clangd compile database the repo's `.clangd` points at (`CompilationDatabase:`), from
 * data/compile.json with this clone's paths and the local toolchain. Every clone (main or worker
 * slot) gets its own, so editor diagnostics resolve includes of the clone being edited.
 */
export function writeEditorCompileDb(ws) {
  const clangd = path.join(ws.dir, '.clangd');
  const project = ws.project;
  const { compile } = project;
  const runners = ws.config.runners;
  if (!compile?.units || !fs.existsSync(clangd)) return null;
  const dbDir = /^\s*CompilationDatabase:\s*(\S+)\s*$/m.exec(fs.readFileSync(clangd, 'utf8'))?.[1];
  if (!dbDir) return null;
  const source = path.resolve(ws.dir).replace(/\\/g, '/');
  const kits = new Map();
  const entries = [];
  for (const unit of Object.keys(compile.units)) {
    const settings = unitSettings(project, unit);
    const { toolchain, cflags, compiler, env } = settings;
    if (!kits.has(toolchain)) {
      const configured = Object.hasOwn(runners ?? {}, toolchain) && runners[toolchain];
      let kit = null;
      if (configured?.toolchainRoot && (configured.type === 'native' || configured.type === 'wine')) {
        kit = compiler ? resolveCompileRunner(runners, settings, unit) : configured;
      }
      kits.set(toolchain, kit);
    }
    const kit = kits.get(toolchain);
    if (!kit) continue; // clangd needs local headers; never describe a missing kit using the default
    const tc = (kit.type === 'wine' ? kit.toolchainRoot.replace(/^Z:/i, '') : kit.toolchainRoot).replace(/\\/g, '/');
    const expand = (s) => fillPlaceholders(s, { tc, src: source });
    const clPath = (compiler ? kit.clPath : expand(compile.compiler ?? kit.clPath)).replace(/\\/g, '/');
    const include = env.INCLUDE ?? (compiler ? kit.env?.INCLUDE : '') ?? '';
    const includes = include.split(';').filter(Boolean).map((p) => `/imsvc${expand(p).replace(/\\/g, '/')}`);
    const flags = cflags.filter((f) => !/^[/-]execution-charset:\./i.test(f)).map(expand);
    const file = `${source}/${unit}`;
    const prelude = unitPrelude(project, unit, (rel) => fs.existsSync(path.join(ws.dir, rel)));
    const forced = prelude ? [`/FI${source}/${prelude}`] : [];
    entries.push({ directory: source, file, arguments: [clPath, ...flags, ...includes, ...forced, file] });
  }
  const out = path.join(ws.dir, dbDir, 'compile_commands.json');
  if (!entries.length && !fs.existsSync(out)) return null;
  fs.mkdirSync(path.dirname(out), { recursive: true });
  fs.writeFileSync(out, JSON.stringify(entries, null, 1));
  return out;
}

/**
 * Fast-forwards the clone to the server's main and refreshes its target and symbols. Only a clean
 * working tree moves: in a shared checkout, uncommitted files may be someone's unfinished work.
 * When main was rewritten (same changes, new commit IDs), the clone's own commits no longer lie on
 * it and a fast-forward is impossible; if each of them is on main by content, nothing would be lost,
 * so the clone is moved to main. A local commit main does not have keeps the clone where it is.
 */
export async function sync(ws) {
  const { pulled, rewritten, changed } = pullMain(ws);
  const { version } = await api(ws).get('/api/info');
  const updated = await refreshTarget(ws, version);
  const snap = await refreshSymbols(ws, version.id);
  // A newer Ghidra project on the server is only announced (it is a large download).
  let ghidra = null;
  try {
    const g = await api(ws).get('/api/ghidra-project');
    if (g.sha256 !== ws.config.ghidraPackage) ghidra = `a newer Ghidra project is available (${(g.size / 1048576).toFixed(0)} MB): td ghidra download`;
  } catch {}
  const note = changed.length
    ? `not fast-forwarded: ${changed.length} uncommitted files (${changed.slice(0, 5).join(', ')}); submit or set them aside first`
    : 'could not fast-forward (local commits or conflicting changes); merge origin/main yourself';
  writeEditorCompileDb(ws);
  return { head: ws.head(), fastForwarded: pulled, ...(rewritten && { rewrittenMain: true }), target: { version: version.id, sha256: version.sha256, updated }, symbols: snap.symbols.length, ghidra, note: pulled ? null : note };
}

/** Fetches origin and moves a clean clone to its main (see sync). */
function pullMain(ws) {
  ws.git('fetch', '-q', 'origin');
  const changed = ws.changedFiles();
  let pulled = !changed.length;
  let rewritten = false;
  if (pulled) {
    try {
      ws.git('merge', '-q', '--ff-only', '@{u}');
    } catch {
      pulled = false;
      if (localCommitsOnUpstream(ws)) {
        ws.git('reset', '-q', '--keep', '@{u}');
        pulled = rewritten = true;
      }
    }
  }
  return { pulled, rewritten, changed };
}

/**
 * Whether every commit the clone has that its upstream lacks is on the upstream all the same: the
 * same change (git's patch-id, as `--cherry-pick` compares them), as after the server rewrote
 * main's history. Merge commits carry no patch of their own; one counts when its tree is on the
 * upstream too.
 */
export function localCommitsOnUpstream(ws) {
  const list = (...args) => ws.git(...args).split('\n').filter(Boolean);
  // --cherry-pick drops a commit whose change is also on the other side; --left-only keeps ours.
  if (list('rev-list', '--no-merges', '--left-only', '--cherry-pick', 'HEAD...@{u}').length) return false;
  const merges = list('rev-list', '--merges', '@{u}..HEAD');
  if (!merges.length) return true;
  const trees = new Set(list('log', '--format=%T', `${ws.git('merge-base', 'HEAD', '@{u}')}..@{u}`));
  return merges.every((m) => trees.has(ws.git('rev-parse', `${m}^{tree}`)));
}

/**
 * Compiles and compares locally with the same pipeline the server uses. `includers`: also every
 * unit that includes a changed header (what the server compiles before it merges), so a header
 * change is known to build everywhere before it is submitted.
 * Named files are compiled over a clean copy of HEAD, so other edits in a shared checkout (another
 * agent's unfinished work) are not part of the check. Without files: the working tree as it is.
 */
export async function check(ws, files, { wait = true, includers = false, strict = false, selfcheck = null } = {}) {
  const project = ws.project;
  const explicit = !!files?.length;
  const targets = explicit ? files.map((f) => f.replace(/\\/g, '/')) : ws.changedFiles();
  const runners = ws.config.runners;
  if (!Object.values(runners ?? {}).some((r) => r && r.type !== 'remote')) {
    if (ws.config.remoteChecks) return remoteCheck(ws, targets, { wait, explicit });
    throw new Error('no local compiler set up: run "td toolchain install" once (it downloads the compiler from the server), then check again. The server only compiles submissions.');
  }
  const units = new Set(targets.filter(isUnit));
  const headers = targets.filter((f) => !isUnit(f) && /\.(h|hpp|inl)$/i.test(f));
  if (headers.length && !ws.config.token) {
    // Which units include a header is the server's index, for accounts only.
    if (!units.size) throw new Error(`without an API token td cannot look up which .cpp files include ${headers.join(', ')}: name the .cpp files to compile`);
  } else if (headers.length) {
    const { includers: map } = await api(ws).post('/api/includers', { headers });
    for (const list of Object.values(map)) {
      // Without includers: one unit per header, enough to see it compile and what it expands to.
      for (const u of includers ? list : list.slice(0, 1)) units.add(u);
    }
  }
  if (!units.size) throw new Error('nothing to check: pass .cpp files or modify some');
  const repoDir = explicit ? headTree(ws) : ws.dir;
  const overrides = explicit ? readFiles(ws, targets) : {};
  // One job directory per source tree, kept between checks and brought up to date by size and
  // mtime: copying the whole tree each time costs more than compiling a small unit.
  const tree = explicit ? 'head' : 'work';
  // Before per-tree job directories, every check recopied the tree into .td/build.
  fs.rmSync(path.join(ws.tdDir, 'build'), { recursive: true, force: true });
  const result = await checkUnits({
    repoDir,
    overrides,
    jobDir: path.join(ws.tdDir, `build-${tree}`),
    incremental: true,
    scan: scanAnnotations(repoDir, project, overrides, { cacheFile: path.join(ws.tdDir, `annotations-${tree}.json`) }),
    project,
    units: [...units],
    symbols: ws.symbols,
    nameIndex: ws.nameIndex,
    pe: ws.pe,
    runners,
    strict,
    selfcheck,
  });
  const rec = reconcile(result, ws.symbols, ws.pe);
  return markCopies(summarizeCheck(result, rec, new Set(targets)), ws.symbols);
}

/** A detached worktree at HEAD under .td/, updated on each use. */
function headTree(ws) {
  const dir = path.join(ws.tdDir, 'head');
  if (!fs.existsSync(path.join(dir, '.git'))) ws.git('worktree', 'add', '-q', '--detach', '-f', dir, 'HEAD');
  // -f: the tree is only read; anything left in it is discarded.
  execFileSync('git', ['checkout', '-q', '-f', '--detach', ws.head()], { cwd: dir, stdio: 'ignore' });
  return dir;
}

function readFiles(ws, files) {
  const out = {};
  for (const f of files) out[f] = fs.readFileSync(path.join(ws.dir, f), 'utf8');
  return out;
}

/**
 * Compiles and compares on the server (its sandboxed compiler), for contributors without a
 * local toolchain. Sends the changed files and the commit they are based on; nothing is submitted.
 */
async function remoteCheck(ws, targets, { wait = true, explicit = false } = {}) {
  const files = {};
  for (const f of new Set(explicit ? targets : [...targets, ...ws.changedFiles()])) {
    const abs = path.join(ws.dir, f);
    if (fs.existsSync(abs) && /\.(c|cc|cpp|cxx|h|hpp|inl)$/i.test(f)) files[f.replace(/\\/g, '/')] = fs.readFileSync(abs, 'utf8');
  }
  const r = await api(ws).post('/api/check', { baseCommit: ws.head(), files, ...(wait ? {} : { wait: false }) });
  if (r.checkId && !r.units) return { ...r, compiledOn: 'server' };
  if (r.gate === 'rejected') {
    const e = new Error('the static gate rejects this code:\n' + r.lintErrors.map((x) => `  ${x.file ?? ''}${x.line ? ':' + x.line : ''} ${x.message}`).join('\n'));
    e.details = r.lintErrors;
    throw e;
  }
  if (r.gate === 'conflict') throw new Error(`your changes conflict with newer work on main (${r.conflicts.join(', ')}); run td sync and merge`);
  if (r.units && fs.existsSync(ws.symbolsFile)) markCopies(r, ws.symbols);
  return { ...r, compiledOn: 'server' };
}

/**
 * The original function as text. A local Ghidra (td ghidra install/build) answers locally;
 * otherwise, or when it is older than the release td pins (it cannot open the server's project),
 * the server's Ghidra export does.
 */
export async function original(ws, query, kind) {
  const { ghidraVersionAt, ghidraAtLeast, GHIDRA_RELEASE } = await import('../shared/ghidra.js');
  const local = ws.config.ghidraHome ? ghidraVersionAt(ws.config.ghidraHome) : null;
  if (local && ghidraAtLeast(local, GHIDRA_RELEASE.version)) {
    const { decompile, disassemble } = await import('./ghidra.js');
    const s = ws.findSymbol(query);
    const addr = s?.addr ?? (/^0x[0-9a-f]+$/i.test(query) ? Number.parseInt(query, 16) : null);
    if (addr == null) throw new Error(`unknown symbol ${query}`);
    return kind === 'asm' ? disassemble(ws, addr) : decompile(ws, addr);
  }
  const r = await api(ws).get(`/api/original/${encodeURIComponent(query)}`);
  if (kind === 'asm') return r.asm;
  return r.pseudocode ?? `// no pseudocode for ${r.symbol ?? query} yet (${r.source}); the assembly is available with td disasm`;
}

/**
 * Submits work. `taskIds` empty = every task you hold, as one batch (the regions you claimed,
 * plus functions you took back to fix). Defaults to all changed files those tasks allow; named
 * `files` are the whole submission, and only functions rewritten in them count as new work.
 */
export async function submit(ws, taskIds = [], { files, notes, agentMeta } = {}) {
  const me = await api(ws).get('/api/me');
  let ids = taskIds.length ? taskIds.map(Number) : me.leases;
  // Held functions whose code was not touched stay held; they are not new work.
  if (!taskIds.length && ids.length) {
    const rewritten = rewrittenFunctions(ws, me.leasedAllowedPaths ?? [], files);
    const symbols = me.leasedSymbols ?? [];
    ids = symbols.filter((t) => rewritten.has(t.symbol)).map((t) => t.taskId);
  }
  let allowed = taskIds.length ? (await api(ws).post('/api/tasks/allowed-paths', { taskIds: ids })).allowedPaths : me.leasedAllowedPaths;
  // Shared regions: functions another agent holds are submitted as competing candidates, but only
  // the ones this agent actually rewrote.
  if (!taskIds.length && me.regionTasks?.length) {
    const rewritten = rewrittenFunctions(ws, me.regionAllowedPaths ?? [], files);
    const extra = me.regionTasks.filter((t) => rewritten.has(t.symbol)).map((t) => t.taskId);
    if (extra.length) {
      ids = [...new Set([...ids, ...extra])];
      allowed = [...new Set([...allowed, ...(me.regionAllowedPaths ?? [])])];
    }
  }
  if (!ids.length && me.leases.length) {
    // Held, but none of them differs from HEAD in the working tree (committed locally, edited in
    // another clone, or written in a file outside the held ones' paths).
    throw new Error(
      `none of the ${me.leases.length} functions you hold has changed code in this working tree compared with HEAD (${(me.leasedAllowedPaths ?? []).slice(0, 5).join(', ')}). ` +
        'Leave your work uncommitted in this clone, or name the tasks: td_submit taskIds: [...]',
    );
  }
  if (!ids.length) throw new Error('you hold no tasks; claim a region first (td_regions, then td_claim_region)');
  const candidates = files?.length ? files : ws.changedFiles().filter((f) => matchesAny(f, allowed));
  if (!candidates.length) throw new Error(`no changed files match the allowed paths of your tasks (${allowed.join(', ')})`);
  const contents = {};
  for (const f of candidates) contents[f.replace(/\\/g, '/')] = fs.readFileSync(path.join(ws.dir, f), 'utf8');
  const errors = lintSubmission(contents, { allowedPaths: allowed, limits: ws.project.lintLimits, allowedPragmas: ws.project.allowedPragmas, allowedAsm: ws.project.allowedAsm, baseSize: (f) => ws.size(f), trackedPaths: ws.trackedPaths(), unitPrelude: ws.project.unitPrelude, baseText: (f) => ws.show(f) });
  if (errors.length) {
    const e = new Error('submission fails the static gate:\n' + errors.map((x) => `  ${x.file ?? ''}${x.line ? ':' + x.line : ''} ${x.message}`).join('\n'));
    e.details = errors;
    throw e;
  }
  return api(ws).post('/api/batches', { taskIds: ids, baseCommit: ws.head(), files: contents, notes, agentMeta, envDigest: ws.config.envDigest });
}

/**
 * A maintenance batch (maintainers): the named files, with no function tasks. The server checks it
 * like any batch and merges it only when no function's compiled code changes.
 */
export async function submitMaintenance(ws, files, { notes, force = false, deleted = [] } = {}) {
  if (!files.length && !deleted.length) throw new Error('name the files of the change (--files a.cpp,b.h and/or --delete c.h)');
  const contents = {};
  for (const f of files) contents[f.replace(/\\/g, '/')] = fs.readFileSync(path.join(ws.dir, f), 'utf8');
  const tracked = new Set(ws.trackedPaths());
  for (const f of deleted.map((x) => x.replace(/\\/g, '/'))) {
    if (Object.hasOwn(contents, f)) throw new Error(`${f} is both submitted and deleted`);
    if (!tracked.has(f)) throw new Error(`${f} is not tracked on main; nothing to delete`);
    contents[f] = null;
  }
  // Configuration in the batch (admins): the gate runs under the configuration being submitted.
  const configPaths = projectConfigPaths(ws.project);
  const project = configPaths.some((f) => typeof contents[f] === 'string') ? loadProject(ws.dir, (f) => (typeof contents[f] === 'string' ? contents[f] : ws.show(f))) : ws.project;
  const errors = lintSubmission(contents, { allowedPaths: [...project.sourceDirs.map((d) => `${d}/**`), ...project.headerGlobs], configPaths, limits: project.lintLimits, allowedPragmas: project.allowedPragmas, allowedAsm: project.allowedAsm, baseSize: (f) => ws.size(f), trackedPaths: [...tracked], allowDeletions: true, unitPrelude: project.unitPrelude, baseText: (f) => ws.show(f) });
  if (errors.length) {
    const e = new Error('submission fails the static gate:\n' + errors.map((x) => `  ${x.file ?? ''}${x.line ? ':' + x.line : ''} ${x.message}`).join('\n'));
    e.details = errors;
    throw e;
  }
  return api(ws).post('/api/maintenance', { baseCommit: ws.head(), files: contents, notes, ...(force && { force: true }) });
}

/** Correct symbol metadata and immediately replace the workspace's cached name mappings. */
export async function correctSymbol(ws, id, correction) {
  const result = await api(ws).post(`/api/admin/symbols/${encodeURIComponent(id)}`, correction);
  await refreshSymbols(ws);
  return result;
}

/** Annotated functions whose definition differs from HEAD in the changed (or named) files under allowed paths. */
function rewrittenFunctions(ws, allowed, files) {
  const out = new Set();
  const changed = files?.length ? files.map((f) => f.replace(/\\/g, '/')) : ws.changedFiles();
  for (const f of changed.filter((x) => matchesAny(x, allowed))) {
    const abs = path.join(ws.dir, f);
    if (!fs.existsSync(abs)) continue;
    const text = fs.readFileSync(abs, 'utf8').replace(/\r\n/g, '\n');
    let before = null;
    try {
      before = ws.gitRaw('show', 'HEAD:' + f.replace(/\\/g, '/'));
    } catch {}
    const now = functionRegions(text);
    const old = before ? functionRegions(before) : new Map();
    if (!now) continue;
    const body = (t, r) => t.split('\n').slice(r.start, r.end).join('\n');
    for (const [id, r] of now) {
      const o = old?.get(id);
      if (!o || body(before, o) !== body(text, r)) out.add(id);
    }
  }
  return out;
}

// --- regions (a source file or class worked on as a whole)

export function regions(ws, { free = false, prefix = null, limit = 30 } = {}) {
  return api(ws).get('/api/regions?limit=' + limit + (free ? '&free=1' : '') + (prefix ? '&prefix=' + encodeURIComponent(prefix) : ''));
}

export function claimRegion(ws, { kind = 'unit', key }) {
  if (!key) throw new Error('name the region: the source file (kind unit) or the class (kind class)');
  return api(ws).post('/api/regions/claim', { kind, key });
}

/** Merged functions that still differ from the original, lowest score first. `maxScore` is a percent. */
export function improvable(ws, { maxScore, minSize, prefix, byUnit = false, sort, limit, includeRelocOnly = false } = {}) {
  const q = new URLSearchParams();
  if (maxScore != null && maxScore !== '') {
    const pct = Number(maxScore);
    if (!Number.isFinite(pct) || pct < 0 || pct > 100) throw new Error('--max-score is a percentage from 0 to 100');
    q.set('maxScore', String(pct / 100));
  }
  if (minSize != null && minSize !== '') q.set('minSize', String(minSize));
  if (prefix) q.set('prefix', prefix);
  if (byUnit) q.set('by', 'unit');
  if (sort) q.set('sort', sort);
  if (limit != null && limit !== '') q.set('limit', String(limit));
  if (includeRelocOnly) q.set('includeRelocOnly', '1');
  return api(ws).get('/api/improvable?' + q.toString());
}

export function releaseRegion(ws, { kind = 'unit', key }) {
  return api(ws).post('/api/regions/release', { kind, key });
}

/**
 * Downloads the compiler packages from the server (approved accounts only): the project's default
 * toolchain and every extra one the project compiles some units with (compile.json
 * shapeToolchains). Each is unpacked into ~/.clank/toolchains/<hash> (shared by every workspace)
 * and becomes this workspace's runner of that name; other runners stay as they are. Each kit
 * then test-compiles a small file (`smoke`: the check, replaceable in tests).
 */
export async function toolchainInstall(ws, { log = console.log, smoke = smokeCompile } = {}) {
  const meta = await api(ws).get('/api/toolchain');
  if (!meta.available) throw new Error(meta.note ?? 'the server has no compiler package');
  if (os.platform() !== 'win32') {
    try {
      execFileSync('wine', ['--version'], { stdio: 'ignore' });
    } catch {
      throw new Error(process.arch === 'x64'
        ? `the compiler is a Windows program: install wine first (${WINE_INSTALL}), then run td toolchain install again`
        : `the compiler is an x86 Windows program: on ${process.arch} it needs x86 wine under emulation (box64 + wine, or an x86-64 container: docker run --platform linux/amd64), then run td toolchain install again`);
    }
  }
  const packages = [{ ...meta, name: ws.project.toolchain, compiler: ws.project.compile?.compiler }];
  for (const extra of meta.extra ?? []) {
    packages.push({ ...extra, compiler: ws.project.compile?.toolchains?.[extra.name]?.compiler });
  }
  const missing = Object.values(ws.project.compile?.shapeToolchains ?? {}).filter((name) => !packages.some((p) => p.name === name));
  const lock = loadToolchainLock(ws.dir);
  const installed = {};
  for (const pkg of packages) {
    const root = await fetchToolchain(ws, pkg, log);
    ws.config.runners = { ...ws.config.runners, [pkg.name]: runnerConfig({ toolchain: root, project: ws.project, compiler: pkg.compiler }) };
    if (ws.config.runners[pkg.name].type === 'wine') checkWineRuns(pkg.name, ws.config.runners[pkg.name].clPath);
    const kitEnv = pkg.name === ws.project.toolchain ? ws.project.compile?.env : ws.project.compile?.toolchains?.[pkg.name]?.env;
    log(`test-compiling with ${pkg.name}`);
    await smoke(pkg.name, ws.config.runners[pkg.name], kitEnv);
    const clSha256 = sha256File(ws.config.runners[pkg.name].clPath);
    installed[pkg.name] = { root, matchesLock: !lock[pkg.name]?.clSha256 || lock[pkg.name].clSha256 === clSha256 };
  }
  ws.config.envDigest = await computeEnvDigest(ws, ws.project.toolchain);
  ws.save();
  writeEditorCompileDb(ws);
  const pinned = lock[ws.project.toolchain]?.clSha256;
  return {
    installed: installed[ws.project.toolchain].root,
    toolchains: installed,
    env: toolchainEnv(ws.project.toolchain, installed),
    runner: ws.config.runners[ws.project.toolchain].type,
    clSha256: ws.config.envDigest,
    matchesServer: !pinned || pinned === ws.config.envDigest,
    ...(missing.length ? { missing: [...new Set(missing)] } : {}),
    note: missing.length
      ? `the server has no package for ${[...new Set(missing)].join(', ')}: units built with it cannot be checked here; ask a maintainer`
      : 'td_check now compiles on this machine. Check your whole region (and td_check includers: true after header changes) before td_submit.',
  };
}

/**
 * The variables standalone builds (rodecomp scripts/exe/build_exe.py, rodecomp-plugins build.py)
 * read to find the kits: RODECOMP_TOOLCHAIN for the default one, RODECOMP_<NAME>_TOOLCHAIN for each
 * extra one, NAME being its name without the "ragnarok-" prefix, upper case, - as _ (ragnarok-vc90 ->
 * RODECOMP_VC90_TOOLCHAIN). Values are host paths.
 */
export function toolchainEnv(defaultName, installed) {
  const env = {};
  for (const [name, { root }] of Object.entries(installed)) {
    const key = name === defaultName ? 'RODECOMP_TOOLCHAIN' : `RODECOMP_${name.replace(/^ragnarok-/, '').toUpperCase().replace(/-/g, '_')}_TOOLCHAIN`;
    env[key] = root;
  }
  return env;
}

const WINE_INSTALL = 'Debian/Ubuntu: sudo dpkg --add-architecture i386 && sudo apt update && sudo apt install wine wine64 wine32:i386';

/**
 * Runs a kit's cl.exe once under wine: without arguments it prints its banner. A 32-bit cl.exe
 * (VC9, VC10) under a wine without 32-bit support exits 0 and prints nothing, so the banner is
 * what proves the compiler runs.
 */
function checkWineRuns(name, clPath) {
  // cl.exe prints its banner on stderr.
  const r = spawnSync('wine', [clPath], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'], env: { ...process.env, WINEDEBUG: '-all' }, timeout: 120_000 });
  if (/Microsoft \(R\)/.test(`${r.stdout ?? ''}${r.stderr ?? ''}`)) return;
  const pe = new PEImage(fs.readFileSync(clPath));
  throw new Error(pe.is64
    ? `the ${name} compiler does not run under wine: check your wine install (${WINE_INSTALL}), then run td toolchain install again`
    : `the ${name} compiler is a 32-bit Windows program and your wine cannot run 32-bit programs: install 32-bit wine (${WINE_INSTALL}), then run td toolchain install again`);
}

// Needs the compiler, its C++ library headers and the Windows SDK headers of the kit.
const SMOKE_SOURCE = '#include <windows.h>\n#include <string>\nint td_smoke(const char *s) { std::string t(s); return (int)t.size() + (int)GetLastError(); }\n';

/**
 * Compiles a small C++ file with a freshly installed kit, its include environment from
 * compile.json and the runner it will use: proves cl.exe runs and finds its headers, before
 * the first td_check depends on it.
 */
async function smokeCompile(name, runner, kitEnv) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'td-smoke-'));
  try {
    fs.writeFileSync(path.join(dir, 'smoke.cpp'), SMOKE_SOURCE);
    const wine = runner.type === 'wine';
    const at = (f) => (wine ? 'Z:' + path.posix.join(dir, f).replace(/\//g, '\\') : path.join(dir, f));
    const roots = { src: at('').replace(/[\\/]$/, ''), tc: runner.toolchainRoot };
    const env = { ...process.env, ...runner.env, ...Object.fromEntries(Object.entries(kitEnv ?? {}).map(([k, v]) => [k, fillPlaceholders(v, roots)])) };
    const args = ['/nologo', '/TP', '/EHsc', '/c', `/Fo${at('smoke.obj')}`, at('smoke.cpp')];
    const [cmd, pre] = wine ? [runner.wine ?? 'wine', [runner.clPath]] : [runner.clPath, []];
    const r = await run(cmd, [...pre, ...args], { env, cwd: dir, timeoutMs: 300_000 });
    if (r.code !== 0 || !fs.existsSync(path.join(dir, 'smoke.obj'))) {
      const output = (r.output ?? '').trim().split(/\r?\n/).slice(-15).join('\n');
      throw new Error(`the ${name} compiler is installed but a test compile failed${r.timedOut ? ' (timed out)' : ''}:\n${output}\nRun td toolchain install again; if it keeps failing, ask a maintainer and include this output`);
    }
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

/** One package (`pkg` from /api/toolchain), downloaded and unpacked once per hash; its root folder. */
async function fetchToolchain(ws, pkg, log) {
  const base = path.join(os.homedir(), '.clank', 'toolchains', pkg.sha256.slice(0, 16));
  const done = path.join(base, '.complete');
  if (!fs.existsSync(done)) {
    fs.mkdirSync(base, { recursive: true });
    const archive = path.join(base, 'toolchain.tar.gz');
    if (!fs.existsSync(archive) || sha256File(archive) !== pkg.sha256) {
      log(`downloading the ${pkg.name} compiler package (${(pkg.size / 1048576).toFixed(0)} MB)`);
      const query = pkg.name === ws.project.toolchain ? '' : `?name=${encodeURIComponent(pkg.name)}`;
      await api(ws).download(`${ws.config.server}/api/toolchain/download${query}`, archive, pkg.sha256);
    }
    log('unpacking');
    const n = await extractTarGz(archive, base);
    fs.rmSync(archive, { force: true });
    fs.writeFileSync(done, JSON.stringify({ files: n, sha256: pkg.sha256, at: new Date().toISOString() }));
  }
  return path.join(base, pkg.root ?? 'toolchain');
}


export function relPath(ws, f) {
  return path.relative(ws.dir, path.resolve(f)).replace(/\\/g, '/');
}
