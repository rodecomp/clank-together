import { test } from 'node:test';
import assert from 'node:assert/strict';
import { Store } from '../src/server/db.js';
import { Verifier, bestResults, keepsOwnerRecord } from '../src/server/verify.js';
import { duplicateDefinitions, linkedOwners } from '../src/server/linked.js';
import { markCopies } from '../src/shared/check.js';
import { reconcile } from '../src/shared/reconcile.js';

// A header's template copy that one unit stops emitting (or emits differently) is not a regression
// unless the header changed; a unit's own function is.
test('header-defined copies are not regressions while the header is unchanged', () => {
  const grep = 'HEAD:Engine/H/stpl.h:FUNCTION: fn_00002\nHEAD:Engine/H/stpl.h:FUNCTION: fn_00003\n';
  const v = Object.create(Verifier.prototype);
  v.repo = { git: () => grep };
  const found = [
    { id: 'fn_00001', file: 'Engine/A.cpp', was: 'exact', now: 'mismatch' },
    { id: 'fn_00002', file: 'Engine/A.cpp', was: 'exact', now: 'removed' },
    { id: 'fn_00003', file: 'Engine/A.cpp', was: 'exact', now: 'removed' },
    { id: 'fn_00004', file: 'Engine/A.cpp', was: 'exact', now: 'mismatch' },
  ];
  const results = new Map([
    ['fn_00001', { file: 'Engine/A.cpp' }],
    ['fn_00004', { file: 'Engine/H/other.h' }],
  ]);
  assert.deepEqual(v.withoutHeaderCopies(found, results, { 'Engine/A.cpp': '' }).map((r) => r.id), ['fn_00001']);

  // Header changed: a removed annotation counts, a still-annotated copy not compiled here does not.
  const header = '// FUNCTION: fn_00002 <A>\ntemplate<class T> void f() {}\n';
  const files = { 'Engine/A.cpp': '', 'Engine/H/stpl.h': header, 'Engine/H/other.h': '' };
  assert.deepEqual(v.withoutHeaderCopies(found, results, files).map((r) => r.id), ['fn_00001', 'fn_00003', 'fn_00004']);
});

test('changing only a relocated operand is not a duplicate of main', t => {
  const v = baselineFixture(t);
  const { symbol } = v.store.ensureSymbol({ kind: 'function', versionId: 'one', addr: 0x401000, size: 8 });
  v.store.run('INSERT INTO func_status (symbol_id,file,status,score,code_hash,effective_hash,commit_hash,updated_at) VALUES (?,?,?,?,?,?,?,0)',
    symbol.id, v.unit, 'mismatch', 0.9, 'same opcodes', 'original linked operands', v.repo.head());
  const unchanged = effectiveHash => v.unchangedOnMain(symbol.id, {}, v.repo.head(), { codeHash: 'same opcodes', effectiveHash }, () => null);
  assert.equal(unchanged('different linked operands'), false);
  assert.equal(unchanged('original linked operands'), true);
});

// A recorded status older than main (a header change merged since): main is compiled once and the
// record brought up to date, so the submission is compared with what main builds.
test('a stale baseline is measured again on main before it counts as a regression', async (t) => {
  const v = baselineFixture(t);
  const { store, repo, unit } = v;
  const { symbol } = store.ensureSymbol({ kind: 'function', versionId: 'one', addr: 0x401000, size: 8 });
  store.run('INSERT INTO func_status (symbol_id, file, status, score, code_hash, confirmed, commit_hash, updated_at) VALUES (?, ?, ?, ?, ?, 1, ?, 0)',
    symbol.id, unit, 'mismatch', 0.8589, 'old', repo.head());
  const row = () => store.get('SELECT score, confirmed FROM func_status WHERE symbol_id = ?', symbol.id);
  const fn = (score, codeHash) => v.result({ id: symbol.id, status: 'mismatch', score, codeHash });
  v.regressions = (check) => Math.abs(row().score - check.units[0].functions[0].score) > 1e-4 ? [{ id: symbol.id, file: unit }] : [];
  let compiles = 0;
  v.check = async () => (compiles++, { check: fn(0.8612, 'main') });
  const submission = fn(0.8612, 'main');
  assert.equal(await v.refreshBaselines(submission, {}, 'batch-1'), 1);
  assert.equal(row().score, 0.8612);
  assert.equal(row().confirmed, 1, 'the confirmation stays');
  assert.deepEqual(v.regressions(submission), [], 'no regression against what main builds');
  // A real regression is measured on main once per commit, not on every batch.
  assert.equal(await v.refreshBaselines(fn(0.5, 'worse'), {}, 'batch-2'), 0);
  assert.equal(await v.refreshBaselines(fn(0.5, 'worse'), {}, 'batch-3'), 0);
  assert.equal(compiles, 1);
  assert.equal(store.get("SELECT COUNT(*) AS n FROM events WHERE type = 'baseline_refreshed'").n, 1);
});

function baselineFixture(t) {
  const v = Object.create(Verifier.prototype);
  v.log = { info() {} };
  v.repo = { head: () => 'c0ffee' };
  v.store = new Store(':memory:');
  t.after(() => v.store.db.close());
  v.store.run("INSERT INTO versions (id, sha256, file, size, is_current, created_at) VALUES ('one', 'hash', 'target.exe', 1024, 1, 0)");
  v.unit = 'Engine/FrameScript.cpp';
  v.result = (...functions) => ({ units: [{ file: v.unit, compiled: true, functions, inferred: [], bindings: {} }] });
  return v;
}

test('baseline refresh replaces evidence even without a score change and measures other emitted functions', async (t) => {
  const v = baselineFixture(t);
  const { store, unit } = v;
  const fn = store.ensureSymbol({ kind: 'function', versionId: 'one', addr: 0x401000, size: 8 }).symbol;
  const inline = store.ensureSymbol({ kind: 'function', versionId: 'one', addr: 0x401008, size: 8 }).symbol;
  store.run('INSERT INTO func_status (symbol_id, file, status, score, code_hash, commit_hash, updated_at) VALUES (?, ?, ?, 1, ?, ?, 0)',
    fn.id, unit, 'exact', 'same', 'previous');
  const result = { id: fn.id, addr: 0x401000, status: 'exact', score: 1, codeHash: 'same', size: { ours: 8, original: 8 }, differingBytes: 0,
    asm: '0000  ret', diffRegions: [], relocations: [], file: 'Engine/Script.inl', line: 12 };
  v.regressions = () => [{ id: fn.id, file: unit }];
  v.check = async () => ({ check: v.result(result, { ...result, id: inline.id, addr: 0x401008 }) });
  assert.equal(await v.refreshBaselines(v.result(), {}, 'first'), 2);
  const row = () => store.get('SELECT * FROM func_status WHERE symbol_id = ?', fn.id);
  const measured = row();
  assert.deepEqual([measured.file, measured.commit_hash, measured.comparison_version, measured.comparison_addr, measured.comparison_size], [unit, 'c0ffee', 'one', 0x401000, 8]);
  assert.deepEqual([measured.our_size, measured.differing_bytes, measured.failing_references], [8, 0, 0]);
  assert.deepEqual(JSON.parse(measured.comparison_json), { asm: result.asm, size: result.size, diffRegions: [], relocations: [], file: result.file, line: result.line });
  assert.equal(store.get('SELECT comparison_addr FROM func_status WHERE symbol_id = ?', inline.id).comparison_addr, 0x401008);

  v.repo.head = () => 'new-main';
  v.check = async () => ({ check: v.result({ id: fn.id, addr: result.addr, status: 'missing', score: 0 }) });
  assert.equal(await v.refreshBaselines(v.result(), {}, 'second'), 1);
  const missing = row();
  assert.equal(missing.commit_hash, 'new-main');
  assert.deepEqual([missing.comparison_json, missing.comparison_version, missing.comparison_addr, missing.comparison_size, missing.our_size, missing.differing_bytes, missing.failing_references], Array(7).fill(null));
});

test('baseline evidence counts a wrong reconciled address without changing the score or raw comparison', async (t) => {
  const v = baselineFixture(t);
  const fn = v.store.ensureSymbol({ kind: 'function', versionId: 'one', addr: 0x401000, size: 8 }).symbol;
  const callee = v.store.ensureSymbol({ kind: 'function', versionId: 'one', addr: 0x401008 }).symbol;
  v.store.run('UPDATE symbols SET decorated = ? WHERE id = ?', '?Target', callee.id);
  const relocations = [{ symbol: '?Target', actual: 0x401010, ok: true, unresolved: true }, { symbol: '?Target', actual: 0x401008, ok: true, unresolved: true }];
  const result = { id: fn.id, addr: 0x401000, status: 'match_unresolved', comparisonStatus: 'match_unresolved', score: 1,
    size: { ours: 8, original: 8 }, differingBytes: 0, relocations };
  const check = v.result(result);
  check.units[0].inferred = [{ symbol: '?Target', addr: 0x401010 }];
  const rec = reconcile(check, v.store.symbolMap('one'));
  v.regressions = () => [{ id: fn.id, file: v.unit }];
  v.check = async () => ({ check, rec });
  await v.refreshBaselines(v.result(), {}, 'changed-references');
  const row = v.store.get('SELECT * FROM func_status WHERE symbol_id = ?', fn.id);
  assert.deepEqual([row.status, row.score, row.differing_bytes, row.failing_references, row.reloc_only], ['mismatch', 1, 0, 1, 0]);
  const refs = JSON.parse(row.comparison_json).relocations;
  assert.equal(refs[0].ok, false);
  assert.deepEqual(refs[1], relocations[1]);
  assert.equal(relocations[0].ok, true, 'cache retains raw evidence for the next reconciliation');
});

// A header layout fix that moves a peer-confirmed function in another unit closer to the original
// is progress; moving it away is a regression its reviewers never saw.
test('a peer-confirmed function may move closer to the original, not away from it', () => {
  const v = Object.create(Verifier.prototype);
  v.repo = { git: () => '' };
  v.store = { all: () => [{ symbol_id: 'fn_19918', file: 'WoW/Missile_C.cpp', status: 'mismatch', score: 0.9, confirmed: 1 }] };
  const at = (score) => ({ units: [{ file: 'WoW/Missile_C.cpp', compiled: true, functions: [{ id: 'fn_19918', status: 'mismatch', score }] }] });
  assert.deepEqual(v.regressions(at(0.905)), []);
  assert.deepEqual(v.regressions(at(0.9)), []);
  assert.deepEqual(v.regressions(at(0.895)).map((r) => r.was), ['peer-confirmed']);
});

// No submission may lower a score on main: not a neighbour's, not the revised function's own, and
// not a merged mismatch that was never peer-confirmed.
test('a lower score is a regression, also for the revised function', () => {
  const v = Object.create(Verifier.prototype);
  v.repo = { git: () => '' };
  v.store = { all: () => [
    { symbol_id: 'fn_01724', file: 'A.cpp', status: 'mismatch', score: 0.625, confirmed: 1 },
    { symbol_id: 'fn_01726', file: 'A.cpp', status: 'mismatch', score: 0.924, confirmed: 1 },
    { symbol_id: 'fn_01721', file: 'A.cpp', status: 'exact', score: 1, confirmed: 0 },
    { symbol_id: 'fn_01730', file: 'A.cpp', status: 'mismatch', score: 0.8, confirmed: 0 },
    { symbol_id: 'fn_01731', file: 'A.cpp', status: 'mismatch', score: 0.8, confirmed: 0 },
  ] };
  const check = { units: [{ file: 'A.cpp', compiled: true, functions: [
    { id: 'fn_01724', status: 'mismatch', score: 0.617 },
    { id: 'fn_01726', status: 'mismatch', score: 0.9 },
    { id: 'fn_01721', status: 'mismatch', score: 0.99 },
    { id: 'fn_01730', status: 'mismatch', score: 0.79 },
    { id: 'fn_01731', status: 'mismatch', score: 0.85 },
  ] }] };
  const found = v.regressions(check);
  assert.deepEqual(found.map((r) => r.id), ['fn_01724', 'fn_01726', 'fn_01721', 'fn_01730']);
  assert.deepEqual(found.map((r) => r.was), ['peer-confirmed', 'peer-confirmed', 'exact', 'mismatch']);
});

// Library templates pinned in a linkage prelude are skipped tasks: batches 44013 and 44264 lowered
// one from exact to 71% unnoticed. Only removing a skipped function is free.
test('a skipped function may be removed, but its linked copy may not get worse', (t) => {
  const v = baselineFixture(t);
  const { store, unit } = v;
  v.project = { compile: { units: { [unit]: {} } } };
  v.repo.git = () => '';
  const { symbol } = store.ensureSymbol({ kind: 'function', versionId: 'one', addr: 0x401000, size: 8 });
  store.run('UPDATE symbols SET decorated = ? WHERE id = ?', '?f@@YAXXZ', symbol.id);
  store.run('INSERT INTO func_status (symbol_id, file, status, score, commit_hash, updated_at) VALUES (?, ?, ?, 1, ?, 0)', symbol.id, unit, 'exact', 'c0ffee');
  store.run("INSERT INTO tasks (symbol_id, type, state, updated_at) VALUES (?, 'function', 'skipped', 0)", symbol.id);
  const check = (...functions) => ({ units: [{ file: unit, compiled: true, defined: functions.map((f) => f.symbol), functions }] });
  const copy = (status, score) => ({ id: symbol.id, symbol: '?f@@YAXXZ', implicit: true, file: 'prelude/other.h', status, score });
  assert.deepEqual(v.regressions(check(copy('mismatch', 0.7119))).map((r) => [r.id, r.was, r.now]), [[symbol.id, 'exact', 'mismatch']]);
  assert.deepEqual(v.regressions(check(copy('exact', 1))), []);
  assert.deepEqual(v.regressions(check(copy('missing', 0))), []);
  assert.deepEqual(v.regressions(check()), []);
});

// fn_05593: the exact copy left its unit and the linker went on to a 51% one in a unit the batch
// never compiled.
function copiesFixture(t, status, file) {
  const v = baselineFixture(t);
  const { store } = v;
  v.project = { compile: { units: { 'a.cpp': {}, 'b.cpp': {}, 'c.cpp': {} } } };
  v.repo.git = () => '';
  const { symbol } = store.ensureSymbol({ kind: 'function', versionId: 'one', addr: 0x401000, size: 8 });
  store.run('UPDATE symbols SET decorated = ? WHERE id = ?', '?f@@YAXXZ', symbol.id);
  store.run('INSERT INTO func_status (symbol_id, file, status, score, commit_hash, updated_at) VALUES (?, ?, ?, ?, ?, 0)', symbol.id, file, status, status === 'exact' ? 1 : 0.5, 'c0ffee');
  const defines = (unit) => store.run('INSERT INTO unit_defs (unit, decorated) VALUES (?, ?)', unit, '?f@@YAXXZ');
  const unit = (name, ...copies) => ({ file: name, compiled: true, defined: copies.map(() => '?f@@YAXXZ'),
    functions: copies.map(([s, score]) => ({ id: symbol.id, symbol: '?f@@YAXXZ', implicit: true, file: 'x.h', status: s, score })) });
  return { v, id: symbol.id, defines, unit };
}

test('the unit whose copy takes over is compiled, and its copy may not be worse', (t) => {
  const { v, id, defines, unit } = copiesFixture(t, 'exact', 'a.cpp');
  defines('a.cpp');
  defines('c.cpp');
  const dropped = { units: [unit('a.cpp')] };
  assert.deepEqual(v.unmeasuredOwners(dropped), ['c.cpp']);
  assert.deepEqual(v.unmeasuredOwners({ units: [unit('a.cpp', ['exact', 1])] }), [], 'the linked copy stays');
  const worse = { units: [...dropped.units, unit('c.cpp', ['mismatch', 0.514])] };
  assert.deepEqual(v.unmeasuredOwners(worse), []);
  assert.deepEqual(v.regressions(worse).map((r) => [r.id, r.now]), [[id, 'mismatch']]);
  assert.deepEqual(v.regressions({ units: [...dropped.units, unit('c.cpp', ['exact', 1])] }), []);
});

test('deleting the linked unit hands over to the next copy', (t) => {
  const { v, id, defines, unit } = copiesFixture(t, 'exact', 'a.cpp');
  defines('a.cpp');
  defines('c.cpp');
  const files = { 'a.cpp': null, 'b.cpp': '' };
  assert.deepEqual(v.unmeasuredOwners({ units: [unit('b.cpp')] }, files), ['c.cpp']);
  assert.deepEqual(v.regressions({ units: [unit('b.cpp'), unit('c.cpp', ['mismatch', 0.5])] }, files).map((r) => r.id), [id]);
});

test('a new copy earlier in link order is judged although the recorded unit was not compiled', (t) => {
  const { v, id, defines, unit } = copiesFixture(t, 'exact', 'c.cpp');
  defines('c.cpp');
  assert.deepEqual(v.regressions({ units: [unit('a.cpp', ['mismatch', 0.9])] }).map((r) => r.id), [id]);
  assert.deepEqual(v.regressions({ units: [unit('a.cpp', ['exact', 1])] }), []);
});

test('a stale record is refreshed from the unit main links, not only the recorded one', async (t) => {
  const { v, defines, unit } = copiesFixture(t, 'exact', 'c.cpp');
  defines('a.cpp');
  defines('c.cpp');
  let measured;
  v.remeasure = async (files) => { measured = files; return 1; };
  await v.refreshBaselines({ units: [unit('a.cpp', ['mismatch', 0.5])] }, {}, 'stale');
  assert.deepEqual(measured, ['c.cpp', 'a.cpp']);
});

// A function whose annotation an older merge removed from main (its record still says exact)
// is not "removed" by every later submission of the unit it was recorded at.
test('a function main no longer annotates is no regression', () => {
  const v = Object.create(Verifier.prototype);
  const found = [
    { id: 'fn_07162', file: 'Engine/SE3.cpp', was: 'exact', now: 'removed' },
    { id: 'fn_00009', file: 'Engine/SE3.cpp', was: 'exact', now: 'removed' },
  ];
  v.repo = { git: () => 'HEAD:Engine/SE3.cpp:FUNCTION: fn_00009\n' };
  assert.deepEqual(v.withoutHeaderCopies(found, new Map(), {}).map((r) => r.id), ['fn_00009'], 'still on main: removing it counts');
  v.repo = { git: () => { throw Object.assign(new Error('git grep'), { status: 1 }); } };
  assert.deepEqual(v.withoutHeaderCopies(found, new Map(), {}), []);
  v.repo = { git: () => { throw Object.assign(new Error('git broke'), { status: 128 }); } };
  assert.equal(v.withoutHeaderCopies(found, new Map(), {}).length, 2, 'main unknown: strict');
});

// A header function emitted by several units is recorded at its owner unit (symbols.unit, where the
// original keeps it) when that copy is as good as the best one; a better copy elsewhere still wins.
test('the owner unit copy wins a tie, never a worse one', () => {
  const owner = 'Contents/Items/BarterMgr.cpp';
  const check = (gameScore, ownerScore, ownerStatus = 'exact') => ({
    units: [
      { file: 'Client/GameMode.cpp', functions: [{ id: 'fn_00001', status: 'exact', score: gameScore }] },
      { file: owner, functions: [{ id: 'fn_00001', status: ownerStatus, score: ownerScore }] },
    ],
  });
  const ownerOf = (id) => (id === 'fn_00001' ? owner : null);
  assert.equal(bestResults(check(1, 1), ownerOf).get('fn_00001').unit, owner);
  assert.equal(bestResults(check(1, 1)).get('fn_00001').unit, 'Client/GameMode.cpp', 'without owners the first best copy stays');
  assert.equal(bestResults(check(1, 0.98, 'mismatch'), ownerOf).get('fn_00001').unit, 'Client/GameMode.cpp');
  const better = { units: [check(1, 1).units[1], { file: 'Client/GameMode.cpp', functions: [{ id: 'fn_00001', status: 'mismatch', score: 0.9 }] }] };
  assert.equal(bestResults(better, ownerOf).get('fn_00001').unit, owner);
});

test('with a known linked unit only its copy counts', () => {
  const check = { units: [
    { file: 'b.cpp', compiled: true, functions: [{ id: 'fn_1', symbol: '?f@@YAXXZ', status: 'exact', score: 1 }] },
    { file: 'a.cpp', compiled: true, functions: [{ id: 'fn_1', symbol: '?f@@YAXXZ', status: 'mismatch', score: 0.5 }] },
  ] };
  const linkedTo = (unit) => (id, decorated) => (decorated === '?f@@YAXXZ' ? unit : null);
  const owned = bestResults(check, null, linkedTo('a.cpp')).get('fn_1');
  assert.deepEqual([owned.unit, owned.f.status, owned.linked], ['a.cpp', 'mismatch', true], 'an exact non-owner copy does not make it exact');
  assert.equal(bestResults(check, null, linkedTo('c.cpp')).has('fn_1'), false, 'owner not compiled: no result');
  assert.equal(bestResults(check, null, linkedTo(null)).get('fn_1').unit, 'b.cpp', 'unknown owner: best copy');
});

test('linked owner is the first defining unit in compile.json order', () => {
  const rows = [];
  const store = {
    all: (sql, d) => (sql.startsWith('SELECT unit FROM unit_defs') ? rows.filter((r) => r.decorated === d) : []),
  };
  const project = { compile: { units: { 'z.cpp': {}, 'm.cpp': {}, 'a.cpp': {} } } };
  rows.push({ unit: 'a.cpp', decorated: '?f' }, { unit: 'm.cpp', decorated: '?f' });
  assert.equal(linkedOwners(store, project)('?f'), 'm.cpp');
  assert.equal(linkedOwners(store, project)('?g'), null, 'defined nowhere: unknown');
  // What a check compiled replaces the stored definitions of that unit.
  const check = { units: [{ file: 'm.cpp', compiled: true, defined: [] }, { file: 'z.cpp', compiled: true, defined: ['?g'] }] };
  assert.equal(linkedOwners(store, project, check)('?f'), 'a.cpp');
  assert.equal(linkedOwners(store, project, check)('?g'), 'z.cpp');
});

test('a name defined outside a COMDAT and anywhere else would not link', () => {
  // main: guild.cpp emits ?dtor as a COMDAT (an implicit template copy); old.cpp defines ?solo strongly.
  const rows = [
    { unit: 'guild.cpp', decorated: '?dtor', strong: 0 },
    { unit: 'skills.cpp', decorated: '?dtor', strong: 0 },
    { unit: 'old.cpp', decorated: '?solo', strong: 1 },
  ];
  const store = { all: (sql, d) => rows.filter((r) => r.decorated === d) };
  const unit = (file, defined, strong = []) => ({ file, compiled: true, defined, strong });

  // fn_48931's case: a non-inline explicit specialization next to the COMDAT copies elsewhere.
  const dup = duplicateDefinitions(store, { units: [unit('store.cpp', ['?dtor'], ['?dtor'])] });
  assert.deepEqual(dup.map((d) => [d.decorated, d.units.map((u) => u.unit).sort()]), [['?dtor', ['guild.cpp', 'skills.cpp', 'store.cpp']]]);

  // COMDAT copies of one name in several units are what the linker folds: no conflict.
  assert.deepEqual(duplicateDefinitions(store, { units: [unit('store.cpp', ['?dtor'])] }), []);

  // A unit the check recompiled counts with what it defines now, not what main recorded.
  assert.deepEqual(duplicateDefinitions(store, { units: [unit('old.cpp', []), unit('new.cpp', ['?solo'], ['?solo'])] }), []);

  // Moving a strong definition to another unit without recompiling the first one: still twice.
  assert.equal(duplicateDefinitions(store, { units: [unit('new.cpp', ['?solo'], ['?solo'])] }).length, 1);
  // ...unless the change deletes (or moves away) that unit.
  assert.deepEqual(duplicateDefinitions(store, { units: [unit('new.cpp', ['?solo'], ['?solo'])] }, ['old.cpp']), []);

  // A strong definition alone is fine.
  assert.deepEqual(duplicateDefinitions(store, { units: [unit('x.cpp', ['?only'], ['?only'])] }), []);
});

test('td check marks the rows of a non-linked unit as copies', () => {
  const summary = { units: [
    { file: 'a.cpp', functions: [{ id: 'fn_1', status: 'exact', score: 1 }, { id: 'fn_2', status: 'mismatch', score: 0.4 }] },
    { file: 'b.cpp', functions: [{ id: 'fn_1', status: 'mismatch', score: 0.7 }] },
  ] };
  const symbols = new Map([['fn_1', { linked_unit: 'b.cpp' }], ['fn_2', { linked_unit: null }]]);
  markCopies(summary, symbols);
  assert.deepEqual(summary.units[0].functions[0], { id: 'fn_1', status: 'copy', score: 1, measured: 'exact', linkedUnit: 'b.cpp' });
  assert.equal(summary.units[0].functions[1].status, 'mismatch', 'unknown linked unit: as measured');
  assert.equal(summary.units[1].functions[0].status, 'mismatch', 'the linked copy is measured');
});

test('a record at the owner unit is kept unless the owner was compiled or a copy is strictly better', () => {
  const owner = 'Contents/Items/BarterMgr.cpp';
  const old = { file: owner, status: 'exact', score: 1 };
  const other = new Set(['Client/GameMode.cpp']);
  assert.equal(keepsOwnerRecord(old, { status: 'exact', score: 1 }, owner, other), true);
  assert.equal(keepsOwnerRecord(old, { status: 'mismatch', score: 0.7 }, owner, other), true);
  assert.equal(keepsOwnerRecord(old, { status: 'exact', score: 1 }, owner, new Set([owner])), false, 'owner compiled: its own result decides');
  assert.equal(keepsOwnerRecord({ ...old, status: 'mismatch', score: 0.5 }, { status: 'mismatch', score: 0.8 }, owner, other), false, 'strictly better elsewhere replaces it');
  assert.equal(keepsOwnerRecord({ ...old, file: 'Client/GameMode.cpp' }, { status: 'exact', score: 1 }, owner, other), false, 'only records held at the owner are protected');
});

test('a baseline refresh from another unit leaves an equal record at the owner unit', async (t) => {
  const v = baselineFixture(t);
  const { store } = v;
  const owner = 'Contents/Items/BarterMgr.cpp';
  const { symbol } = store.ensureSymbol({ kind: 'function', versionId: 'one', addr: 0x401000, size: 8, unit: owner });
  store.run('INSERT INTO func_status (symbol_id, file, status, score, code_hash, commit_hash, updated_at) VALUES (?, ?, ?, 1, ?, ?, 0)', symbol.id, owner, 'exact', 'own', 'previous');
  v.regressions = () => [{ id: symbol.id, file: v.unit }];
  v.check = async () => ({ check: v.result({ id: symbol.id, status: 'exact', score: 1, codeHash: 'other' }) });
  await v.refreshBaselines(v.result(), {}, 'header-copy');
  assert.deepEqual({ ...store.get('SELECT file, code_hash FROM func_status WHERE symbol_id = ?', symbol.id) }, { file: owner, code_hash: 'own' });
});
