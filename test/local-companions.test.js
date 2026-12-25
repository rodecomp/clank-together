import test from 'node:test';
import assert from 'node:assert/strict';
import { addCompanionCandidate, createCompanionLookup, renamedCompanion } from '../src/shared/local-companions.js';
import { reconcile } from '../src/shared/reconcile.js';

const unit = 'Source/UI/Quest/UIRenewQuestUI.obj';
const type = 'AAV?$EncryptedName@$0CP@$0LCDNBAPCPEJNHCL@@@XZ';
const oldOwner = `?NormalOnButtonName@@YA${type}`;
const newOwner = `??R<lambda_59>@?1??OnCreate@CUIRenewQuestUI@@UAEXHH@Z@QBE${type}`;
const forms = owner => ({
  eh: `__ehhandler$${owner}`,
  guard: owner === oldOwner ? `${unit}|?$S185@?1?${owner}@4IA` : `${unit}|??__J?1?${owner}@51`,
  name: `${unit}|?name@?1?${owner}@4V${owner === oldOwner ? 2 : 4}@A`,
  dtor: `??__Fname@?1?${owner}@YAXXZ`,
});
const kinds = { eh: 'global', guard: 'global', name: 'global', dtor: 'function' };

function lookup({ stored = forms(oldOwner), extra = [], bound = true, defined = true, ownerKept = false } = {}) {
  const symbols = new Map(), nameIndex = new Map();
  let n = 0;
  for (const [role, decorated] of [...Object.entries(stored), ...extra]) {
    const id = `id_${n++}`;
    symbols.set(id, { id, kind: kinds[role], decorated, addr: 0x1000 + n });
    nameIndex.set(decorated, id);
    addCompanionCandidate(nameIndex, { decorated, id });
  }
  if (ownerKept) nameIndex.set(oldOwner, 'fn_other');
  const functions = new Map(defined ? [[newOwner, {}]] : []);
  const bindings = new Map(bound ? [[newOwner, 'fn_16402']] : []);
  const resolve = createCompanionLookup({ functions, bindings, symbols, nameIndex });
  return Object.fromEntries(Object.entries(forms(newOwner)).map(([role, name]) => [role, resolve(name) && symbols.get(resolve(name)).decorated]));
}

test('companions of a helper rewritten as a lambda resolve to the stored symbols', () => {
  assert.deepEqual(lookup(), forms(oldOwner));
});

test('companions stay unresolved without a bound local owner, while the old owner exists, or when ambiguous', () => {
  const none = { eh: null, guard: null, name: null, dtor: null };
  assert.deepEqual(lookup({ bound: false }), none);
  assert.deepEqual(lookup({ defined: false }), none);
  assert.deepEqual(lookup({ ownerKept: true }), none);
  const twin = forms(`?NormalOnButtonName2@@YA${type}`);
  assert.deepEqual(lookup({ extra: Object.entries(twin) }), none);
});

const was = `${unit}|??__J?1???R<lambda_1>@?4??Init@@YAXPAD@Z@QBE@XZ@51`;
const is = `${unit}|??__J?1???R<lambda_1>@?4??Split@@YAXXZ@QBE@XZ@51`;

test('a companion takes a new name only in its unit and role, once the old name is gone', () => {
  const gone = () => false;
  assert.equal(renamedCompanion(was, is, gone), true);
  assert.equal(renamedCompanion(was, is, (n) => n === was.split('|')[1]), false);
  assert.equal(renamedCompanion(was, is.replace(unit, 'Source/Other.obj'), gone), false);
  const deep = (s) => s.replace('__J?1?', '__J?L@?');
  assert.equal(renamedCompanion(deep(was), deep(is), gone), true, 'a scope numbered with letters');
  assert.equal(renamedCompanion(was, `${unit}|?name@?1???R<lambda_1>@?4??Split@@YAXXZ@QBE@XZ@4HA`, gone), false);
  assert.equal(renamedCompanion(null, is, gone), false);
});

test('a writable static and its guard follow their function to another unit, a constant does not', () => {
  const always = () => true;
  const moved = (name) => name.replace(unit, 'Source/Other.obj').replace('0x11111111', '0x22222222');
  const data = `${unit}|?name@?1???R<lambda_1>@?4??Init@@YAXPAD@Z@QBE@XZ@4V?$EncryptedName@$05$00@?A0x11111111@@A`;
  assert.equal(renamedCompanion(was, moved(was), always), true);
  assert.equal(renamedCompanion(data, moved(data), always), true);
  assert.equal(renamedCompanion(data, moved(data).replace('Init@@', 'Load@@'), always), false);
  assert.equal(renamedCompanion(data.replace(/A$/, 'B'), moved(data).replace(/A$/, 'B'), always), false);
});

test('reconcile renames an address only when one new name claims it and the old name is unused', () => {
  const symbols = new Map([['gl_1', { id: 'gl_1', kind: 'global', decorated: was, addr: 0x1000 }]]);
  const run = (...inferred) => reconcile({ units: [{ bindings: {}, functions: [], inferred }] }, symbols).renamed;
  const claim = { symbol: is, addr: 0x1000, renames: was };
  assert.deepEqual(run(claim), [{ decorated: is, old: was, id: 'gl_1', addr: 0x1000 }]);
  assert.deepEqual(run(claim, { symbol: was, addr: 0x1000 }), []);
  assert.deepEqual(run(claim, { ...claim, symbol: is.replace('Split', 'Other') }), []);
  assert.deepEqual(run(claim, { ...claim, addr: 0x2000 }), []);
  assert.deepEqual(run({ symbol: is, addr: 0x1000 }), []);
});

test('an implicit copy is exact when its references reach known addresses, not when they are structural or unknown', () => {
  const symbols = new Map([['fn_1', { id: 'fn_1', kind: 'function', addr: 0x1000 }]]);
  const run = (ref, implicit = true) => {
    const f = { status: 'match_unresolved', implicit, relocations: [{ symbol: '?g@@YAXXZ', actual: 0x1000, ok: true, unresolved: true, ...ref }] };
    const rec = reconcile({ units: [{ bindings: {}, functions: [f], inferred: [] }] }, symbols);
    assert.deepEqual(rec.learned, []);
    return f.status;
  };
  assert.equal(run({}), 'exact');
  assert.equal(run({}, false), 'match_unresolved');
  assert.equal(run({ actual: 0x2000 }), 'match_unresolved');
  assert.equal(run({ structural: true }), 'match_unresolved');
});

test('a different unit, role or signature is not a companion', () => {
  const stored = forms(oldOwner);
  const r = lookup({ stored: { ...stored, name: stored.name.replace(unit, 'Source/Other.obj'),
    eh: stored.eh.replace('$0CP@', '$0CQ@'), guard: stored.dtor.replace('??__F', '??__E') } });
  assert.deepEqual(r, { eh: null, guard: null, name: null, dtor: stored.dtor });
});
