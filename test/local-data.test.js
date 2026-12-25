import test from 'node:test';
import assert from 'node:assert/strict';
import { addLocalDataCandidate, createLocalDataLookup } from '../src/shared/local-data.js';
import { CoffObject } from '../src/shared/coff.js';
import { compareFunction, onlySwappedAddends, STATUS } from '../src/shared/compare.js';
import { PEImage } from '../src/shared/pe.js';
import { buildCoff, buildPe, FN_ADDR, GLOBAL_ADDR } from './helpers.js';

const unit = 'Source/UI/Box.obj', moved = 'Source/Box.obj';
const signer = '?data@?1??Sign@?A0x12345678@@YAXXZ@4HA';
const original = signer.replace('12345678', 'deadbeef');
const guard = '?$TSS0@?1??Instance@Box@@SAAAV2@XZ@4HA';
const instance = '?Instance@Box@@SAAAV1@XZ';
const local = name => ({ name, storageClass: 3, section: 1 });
const qual = (object, name) => `${object}|${name}`;

function example({ name = signer, from = unit, stored = original, defs = [local(name)],
  extra = [], kind = 'global', owner, renamed, missingBinding = false, privateFn = false, noEdge = false,
  section = { name: '.bss', isCode: false } } = {}) {
  const symbols = new Map(), nameIndex = new Map(), bindings = new Map(), functions = new Map();
  for (const [id, decorated] of [['gl_1', qual(from, stored)], ...extra]) {
    symbols.set(id, { id, kind, decorated, addr: 0x401000 });
    addLocalDataCandidate(nameIndex, { id, decorated });
  }
  if (owner) {
    symbols.set('fn_1', { kind: 'function', decorated: renamed ?? owner, addr: 0x402000 });
    if (!missingBinding) bindings.set(owner, 'fn_1');
    functions.set(owner, { name: owner, isStatic: privateFn, relocs: noEdge ? [] : [{ symbol: defs[0] }] });
  }
  const obj = { dataSymbols: () => defs, section: () => section };
  return createLocalDataLookup({ obj, unitObj: unit, functions, bindings, symbols, nameIndex });
}

test('only the anonymous namespace tag changes in a unit-qualified local data identity', () => {
  const lookup = example();
  assert.equal(lookup(qual(unit, signer)), 'gl_1');
  assert.equal(lookup(qual(moved, signer)), null);
  assert.equal(lookup(signer), null);
  for (const opts of [{ from: moved }, { stored: original.replace('Sign', 'Other') },
    { stored: original.replace('4HA', '4IA') }, { kind: 'function' }, { defs: [] },
    { defs: [{ ...local(signer), storageClass: 2 }] }, { section: { name: '.xdata$x', isCode: false } }]) {
    assert.equal(example(opts)(qual(unit, signer)), null);
  }
});

test('ambiguity in the database or the compiled object cannot select the first matching local', () => {
  const third = original.replace('deadbeef', 'cafebabe');
  const key = qual(unit, signer);
  assert.equal(example({ extra: [['gl_2', qual(unit, third)], ['gl_1', qual(unit, original)]] })(key), null);
  assert.equal(example({ defs: [local(signer), local(third)] })(key), null);
  assert.equal(example({ extra: [['gl_1', qual(unit, original)]] })(key), 'gl_1');
});

test('a function-local static init guard keeps its identity when only the $S counter changes', () => {
  const ours = '?$S400@?1??PriestBodyPath2@@YAAAV?$EncryptedName@$0BC@$0?HAMANAFGKGGIIAGB@@@XZ@4IA';
  const stored = ours.replace('$S400@', '$S401@');
  const tls = { name: '.tls$', isCode: false };
  const key = qual(unit, ours);
  assert.equal(example({ name: ours, stored, section: tls })(key), 'gl_1');
  assert.equal(example({ name: ours, stored: ours, section: tls })(key), 'gl_1', 'same counter');
  assert.equal(example({ name: ours, stored: stored.replace('PriestBodyPath2', 'PriestBodyPath3'), section: tls })(key), null, 'another owner');
  assert.equal(example({ name: ours, stored: stored.replace('@4IA', '@4HA'), section: tls })(key), null, 'another type');
  assert.equal(example({ name: ours, stored, from: moved, section: tls })(key), null, 'another unit');
  assert.equal(example({ name: ours, stored, section: tls, extra: [['gl_2', qual(unit, ours.replace('$S400@', '$S7@'))]] })(key), null, 'two guards in the database');
  assert.equal(example({ name: ours, stored, section: tls, defs: [local(ours), local(ours.replace('$S400@', '$S9@'))] })(key), null, 'two guards compiled');
  const tagged = '?$S695@?1???RHangameJoinUrl@?A0x6e101330@@QBEAAV?$EncryptedName@$0FA@$0?MDE@@XZ@4IA';
  assert.equal(example({ name: tagged, stored: tagged.replace('$S695@', '$S696@').replace('6e101330', 'c7bc3558'), section: tls })(qual(unit, tagged)), 'gl_1', 'counter and namespace tag');
});

test('guards of one scope keep their order when the counters shift, also onto each other', () => {
  const at = (n) => `?$S${n}@?L@??Receive@Mode@@QAEXXZ@4IA`;
  const find = (stored, ours, name) => example({ name: at(name), stored: at(stored[0]), section: { name: '.bss', isCode: false },
    extra: stored.slice(1).map((n, i) => [`gl_${i + 2}`, qual(unit, at(n))]), defs: ours.map((n) => local(at(n))) })(qual(unit, at(name)));
  assert.equal(find([1101, 1102], [1103, 1104], 1103), 'gl_1');
  assert.equal(find([1101, 1102], [1104, 1103], 1104), 'gl_2');
  assert.equal(find([1101, 1102], [1102, 1103], 1102), 'gl_1', 'the counter of the other guard');
  assert.equal(find([1102, 1101], [9, 10], 9), 'gl_2', 'numeric order, not the order of the records');
  assert.equal(find([1101, 1102], [1103], 1103), null, 'one is gone: which one is unknown');
  assert.equal(find([1101, 1102], [1103, 1104, 1105], 1104), null, 'one is new');
});

test('only an exchanged base and index at scale 1 leaves the references where they are', () => {
  const same = (ours, orig) => {
    const a = Buffer.from(ours, 'hex'), b = Buffer.from(orig, 'hex');
    return onlySwappedAddends(a, b, [...a.keys()].filter((i) => a[i] !== b[i]));
  };
  assert.equal(same('880439', '88040f'), true, 'mov [ecx+edi], al');
  assert.equal(same('88440aff', '884411ff'), true, 'with a displacement');
  assert.equal(same('880439', '88040e'), false, 'another register');
  assert.equal(same('880479', '88044f'), false, 'scaled index');
  assert.equal(same('88040d', '880429'), false, 'ebp as base without displacement');
  assert.equal(same('b039', 'b00f'), false, 'an immediate');
  assert.equal(same('8bc139', '8bc10f'), false, 'no SIB byte');
});

test('a moved function static requires its exact externally bound and referencing owner', () => {
  for (const [name, owner] of [[guard, instance], ['?buf@?7??Read@@YAXXZ@4PADA', '?Read@@YAXXZ']]) {
    const args = { from: moved, name, stored: name, owner };
    assert.equal(example(args)(qual(unit, name)), 'gl_1');
    for (const opts of [{ missingBinding: true }, { privateFn: true }, { noEdge: true },
      { owner: '?Other@@YAXXZ' }, { renamed: '?Different@@YAXXZ' }, { from: 'Source/Other.obj' },
      { extra: [['gl_2', qual('Third/Box.obj', name)]] }]) {
      assert.equal(example({ ...args, ...opts })(qual(unit, name)), null);
    }
  }
});

test('unrelated file statics, vtables and unsupported owner backrefs remain unresolved', () => {
  for (const name of ['?g_counter@@3HA', '??_7Guard@?A0x12345678@@6B@',
    '?buf@?1??Read@@YAHPAH0@Z@4HA', '?buf@?1??Sign@?A0x12345678@@YAXXZ@4VItem@?A0x98765432@@A']) {
    assert.equal(example({ name, stored: name, from: moved, owner: instance })(qual(unit, name)), null);
  }
});

test('the candidate ID is independent of the address in the original instruction', () => {
  const obj = new CoffObject(buildCoff({ sections: [
    { name: '.text', data: Buffer.from('a100000000c3', 'hex'), relocs: [{ offset: 1, type: 6, symbolIndex: 1 }] },
    { name: '.bss', data: Buffer.alloc(8), characteristics: 0xc0000080 },
  ], symbols: [{ name: '_caller', section: 1, type: 32 }, { name: signer, section: 2, storageClass: 3 }] }));
  const functions = new Map(obj.functions().map(f => [f.name, f]));
  const target = { id: 'gl_1', kind: 'global', addr: GLOBAL_ADDR, decorated: qual(unit, original) };
  const symbols = new Map([[target.id, target]]), nameIndex = new Map();
  addLocalDataCandidate(nameIndex, target);
  const lookup = createLocalDataLookup({ obj, unitObj: unit, functions, bindings: new Map(), symbols, nameIndex });
  const fn = functions.get('_caller');
  for (const [addr, status] of [[GLOBAL_ADDR, STATUS.EXACT], [GLOBAL_ADDR + 4, STATUS.MISMATCH]]) {
    const body = Buffer.from(fn.bytes);
    body.writeUInt32LE(addr, 1);
    const pe = new PEImage(buildPe({ sections: [{ name: '.text', rva: 0x1000, data: body },
      { name: '.data', rva: 0x5000, data: Buffer.alloc(16), characteristics: 0xc0000040 }], baseRelocs: [FN_ADDR + 1] }));
    assert.equal(compareFunction({ fn, addr: FN_ADDR, origSize: body.length, pe, symbols,
      resolve: name => lookup(qual(unit, name)) }).status, status);
  }
});
