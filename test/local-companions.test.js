import test from 'node:test';
import assert from 'node:assert/strict';
import { addCompanionCandidate, createCompanionLookup } from '../src/shared/local-companions.js';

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

test('a different unit, role or signature is not a companion', () => {
  const stored = forms(oldOwner);
  const r = lookup({ stored: { ...stored, name: stored.name.replace(unit, 'Source/Other.obj'),
    eh: stored.eh.replace('$0CP@', '$0CQ@'), guard: stored.dtor.replace('??__F', '??__E') } });
  assert.deepEqual(r, { eh: null, guard: null, name: null, dtor: stored.dtor });
});
