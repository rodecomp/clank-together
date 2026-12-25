import { test } from 'node:test';
import assert from 'node:assert/strict';
import { fixture, buildCoff, buildDebugS, buildPe, FN_ADDR, CALLEE_ADDR, GLOBAL_ADDR } from './helpers.js';
import { PEImage } from '../src/shared/pe.js';
import { CoffObject } from '../src/shared/coff.js';
import { parseListing } from '../src/shared/listing.js';
import { parseAnnotations } from '../src/shared/annotations.js';
import { compareObject, compareFunction, compareLiteral, bindAnnotations, STATUS, lcsRatio, alignBytes, sameOriginal, isDeletingDestructor, resolvedEffectiveHash, sameTarget, withInlineCatches } from '../src/shared/compare.js';
import { reconcile } from '../src/shared/reconcile.js';

const FILE = 'src/player.cpp';

function symbols(extra = []) {
  return new Map(
    [
      { id: 'fn_00001', kind: 'function', addr: FN_ADDR, size: 15 },
      { id: 'fn_00002', kind: 'function', addr: CALLEE_ADDR, size: 1 },
      { id: 'gl_00001', kind: 'global', addr: GLOBAL_ADDR, size: 4 },
      ...extra,
    ].map((s) => [s.id, s]),
  );
}

function run({ objPatch, globalName, nameIndex = new Map(), syms = symbols(), relocsStripped = false } = {}) {
  const f = fixture({ objPatch, globalName, relocsStripped });
  const { annotations } = parseAnnotations(f.source, FILE);
  const result = compareObject({
    obj: new CoffObject(f.obj),
    listing: parseListing(f.listing),
    file: FILE,
    annotations,
    symbols: syms,
    nameIndex,
    pe: new PEImage(f.pe),
  });
  return { result, fn: result.functions[0] };
}

test('a mismatch names its references only when an exchanged base and index is all that differs', () => {
  const measure = (ours, original) => {
    const f = fixture({ objPatch: (code) => Buffer.from(ours, 'hex').copy(code, 0) });
    const image = Buffer.from(f.pe);
    Buffer.from(original, 'hex').copy(image, image.indexOf(Buffer.from('558bece8', 'hex')));
    return compareObject({ obj: new CoffObject(f.obj), listing: parseListing(f.listing), file: FILE, annotations: parseAnnotations(f.source, FILE).annotations, symbols: symbols(), pe: new PEImage(image) });
  };
  const swapped = measure('8b0439', '8b040f');
  assert.equal(swapped.functions[0].status, STATUS.MISMATCH);
  assert.equal(swapped.functions[0].namesReferences, true);
  assert.deepEqual(swapped.inferred.map((x) => x.addr).sort(), [CALLEE_ADDR, GLOBAL_ADDR].sort());
  const other = measure('8b0439', '8b040e');
  assert.equal(other.functions[0].status, STATUS.MISMATCH);
  assert.equal(other.functions[0].namesReferences, undefined);
  assert.deepEqual(other.inferred, []);
});

test('a linked copy of a function annotated in another file is compared by its known decorated name', () => {
  const f = fixture();
  // The annotation lives in a header this unit's listing never names (a template copy).
  const annotations = parseAnnotations(f.source, 'src/other.h').annotations;
  const measure = (syms, nameIndex) => compareObject({ obj: new CoffObject(f.obj), listing: parseListing(f.listing), file: 'src/user.cpp', annotations, symbols: syms, nameIndex, pe: new PEImage(f.pe) });
  const name = '?Update@Player@@QAEXXZ';
  const known = symbols([{ id: 'fn_00001', kind: 'function', addr: FN_ADDR, size: 15, decorated: name }]);
  const index = new Map([[name, 'fn_00001'], ['?Callee@@YAXXZ', 'fn_00002'], ['?g_val@@3HA', 'gl_00001']]);
  const fn = measure(known, index).functions.find((x) => x.id === 'fn_00001');
  assert.equal(fn?.status, STATUS.EXACT);
  assert.equal(fn.implicit, true);
  assert.equal(fn.symbol, name);
  // Without the recorded name, or with another ID behind it, nothing is claimed.
  assert.equal(measure(symbols(), index).functions.length, 0);
  assert.equal(measure(known, new Map([...index, [name, 'fn_00009']])).functions.length, 0);
});

test('FH3 exactness depends on linked metadata, catch and unwind actions, and the dispatcher', () => {
  const owner = '?Update@Player@@QAEXXZ';
  const sym = (name, section, value = 0, type = 0) => ({ name, section, value, type });
  const rel = (offset, symbolIndex, type = 6) => ({ offset, symbolIndex, type });
  const body = Buffer.from('558bec6aff6800000000c3', 'hex');
  const stub = Buffer.from('b800000000e900000000', 'hex');
  const meta = Buffer.alloc(80);
  meta.writeUInt32LE(0x19930522); meta.writeUInt32LE(1, 4); meta.writeUInt32LE(1, 12);
  meta.writeInt32LE(-1, 36); meta.writeUInt32LE(1, 56);
  const obj = new CoffObject(buildCoff({ sections: [
    { name: '.text', data: body, relocs: [rel(6, 1)] },
    { name: '.text$x', data: stub, relocs: [rel(1, 2), rel(6, 3, 20)] },
    { name: '.xdata$x', data: meta, characteristics: 0x40000040, relocs: [rel(8, 4), rel(16, 6), rel(40, 5), rel(60, 7), rel(76, 8)] },
    { name: '.text$x', data: Buffer.from('8b8104000000c390c3', 'hex'), relocs: [rel(2, 9, 0x0b)] },
    { name: '.tls$', data: Buffer.alloc(16), characteristics: 0xc0000040 },
  ], symbols: [sym(owner, 1, 0, 32), sym('__ehhandler$' + owner, 2, 0, 32), sym('__ehfuncinfo$' + owner, 3), sym('___CxxFrameHandler3', 0),
    sym('__unwindtable$' + owner, 3, 36), sym('__unwindfunclet$' + owner + '$1', 4, 0, 32), sym('__tryblocktable$' + owner, 3, 44),
    sym('__catchsym$' + owner + '$0', 3, 64), sym('__catch$' + owner + '$0', 4, 7, 32), sym('_guard', 5, 8)] }));
  const image = (patch, directory) => {
    const text = Buffer.alloc(0x110); body.copy(text); text.writeUInt32LE(FN_ADDR + 32, 6);
    stub.copy(text, 32); text.writeUInt32LE(GLOBAL_ADDR, 33); text.writeInt32LE(CALLEE_ADDR - (FN_ADDR + 42), 38);
    Buffer.from('8b810c000000c390c3', 'hex').copy(text, 48);
    const data = Buffer.from(meta);
    for (const [at, ptr] of [[8, GLOBAL_ADDR + 36], [16, GLOBAL_ADDR + 44], [40, FN_ADDR + 48], [60, GLOBAL_ADDR + 64], [76, FN_ADDR + 55]]) data.writeUInt32LE(ptr, at);
    patch?.(text, data);
    const tls = Buffer.alloc(64); tls.writeUInt32LE(0x403000, 32); tls.writeUInt32LE(0x403020, 36);
    return new PEImage(buildPe({ sections: [{ name: '.text', rva: 0x1000, data: text }, { name: '.rdata', rva: 0x5000, data, characteristics: 0x40000040 },
      { name: '.tls', rva: 0x3000, data: tls, characteristics: 0xc0000040 }], relocsStripped: true, tls: directory ? { rva: 0x3020, size: 24 } : null }));
  };
  const f = fixture();
  const check = (patch, known = true, size = body.length, directory = true) => compareObject({ obj, pe: image(patch, directory), file: FILE, listing: parseListing(f.listing),
    annotations: parseAnnotations(f.source, FILE).annotations, symbols: symbols([{ id: 'fn_00001', addr: FN_ADDR, size }, { id: 'gl_guard', addr: 0x403008 }]),
    nameIndex: new Map([['_guard', 'gl_guard'], ...(known ? [['___CxxFrameHandler3', 'fn_00002']] : [])]) });
  assert.equal(check().functions[0].status, STATUS.EXACT);
  assert.equal(check(undefined, true, body.length, false).functions[0].status, STATUS.UNRESOLVED, 'no TLS base to verify the cleanup');
  // Like a cleanup tail-calling a destructor, the handler tail-calls a known code target.
  // Redirect through an E9 thunk; only its exact destination is interchangeable.
  const throughThunk = destination => text => {
    text.writeInt32LE(64 - 42, 38);
    text[64] = 0xe9;
    text.writeInt32LE(destination - (FN_ADDR + 69), 65);
  };
  assert.equal(check(throughThunk(CALLEE_ADDR)).functions[0].status, STATUS.EXACT);
  assert.equal(check(throughThunk(CALLEE_ADDR + 1)).functions[0].status, STATUS.MISMATCH);
  for (const patch of [(t, d) => d.writeInt32LE(0, 36), t => t[48]++, t => t[50]++, t => t[56]++, t => t[38]++]) {
    assert.equal(check(patch).functions[0].status, STATUS.MISMATCH);
  }
  const unit = check(undefined, false);
  assert.equal(unit.functions[0].status, STATUS.UNRESOLVED);
  unit.inferred.push({ symbol: '__ehhandler$' + owner, addr: FN_ADDR + 32 });
  reconcile({ units: [unit] }, symbols([{ id: 'fn_00003', addr: FN_ADDR + 32 }]));
  assert.equal(unit.functions[0].status, STATUS.UNRESOLVED, 'learning an address cannot prove a handler');
  assert.equal(check((t, d) => d.writeUInt32LE(1, 8)).functions[0].status, STATUS.UNRESOLVED);
  assert.equal(check(undefined, true, body.length + 1).functions[0].status, STATUS.MISMATCH);
});

test('PE reader maps addresses and base relocations', () => {
  const pe = new PEImage(fixture().pe);
  assert.equal(pe.imageBase, 0x400000);
  assert.equal(pe.read(FN_ADDR, 3).toString('hex'), '558bec');
  assert.ok(pe.baseRelocations().has(FN_ADDR + 9));
  assert.ok(pe.isCode(FN_ADDR));
  assert.ok(!pe.isCode(GLOBAL_ADDR));
});

test('COFF reader extracts functions and relocations', () => {
  const fns = new CoffObject(fixture().obj).functions();
  assert.equal(fns.length, 1);
  assert.equal(fns[0].name, '?Update@Player@@QAEXXZ');
  assert.equal(fns[0].bytes.length, 15);
  assert.deepEqual(fns[0].relocs.map((r) => [r.offset, r.symbol.name]), [[4, '?Callee@@YAXXZ'], [9, '?g_val@@3HA']]);
});

test('exact match when every referenced symbol is known', () => {
  const { fn } = run({ nameIndex: new Map([['?Callee@@YAXXZ', 'fn_00002'], ['?g_val@@3HA', 'gl_00001']]) });
  assert.equal(fn.status, STATUS.EXACT);
  assert.equal(fn.score, 1);
  assert.equal(fn.differingBytes, 0);
  assert.equal(fn.symbol, '?Update@Player@@QAEXXZ');
  assert.equal(fn.demangled, 'Player::Update');
});

// A packer that strips the relocation table leaves every absolute pointer unmarked: its value is
// then the only evidence, and a correct one must count. With a table, a pointer the original does
// not relocate is not one (an immediate that happens to equal an address), and stays a failure.
test('absolute pointers are judged by value only when the original has no relocation table', () => {
  const known = new Map([['?Callee@@YAXXZ', 'fn_00002'], ['?g_val@@3HA', 'gl_00001']]);
  const stripped = run({ nameIndex: known, relocsStripped: true }).fn;
  assert.equal(stripped.status, STATUS.EXACT, 'right address, no table: exact');
  assert.equal(stripped.score, 1);

  const elsewhere = symbols([{ id: 'gl_00002', kind: 'global', addr: GLOBAL_ADDR + 8, size: 4 }]);
  const wrong = run({ nameIndex: new Map([['?Callee@@YAXXZ', 'fn_00002'], ['?g_val@@3HA', 'gl_00002']]), syms: elsewhere, relocsStripped: true }).fn;
  assert.equal(wrong.status, STATUS.MISMATCH, 'wrong address, no table: still a mismatch');
  assert.match(wrong.relocations[0].reason, /references gl_00002/);

  const pe = new PEImage(fixture({ relocsStripped: true }).pe);
  assert.equal(pe.relocsStripped, true);
  assert.equal(pe.baseRelocations().size, 0);
  assert.equal(new PEImage(fixture().pe).relocsStripped, false);
});

test('with a relocation table, an absolute pointer it does not mark is a mismatch', () => {
  // The original keeps its table, but has no fixup at +9: the field there is not a pointer.
  const f = fixture();
  const pe = new PEImage(f.pe);
  pe._relocs = new Set();
  const { annotations } = parseAnnotations(f.source, FILE);
  const known = new Map([['?Callee@@YAXXZ', 'fn_00002'], ['?g_val@@3HA', 'gl_00001']]);
  const fn = compareObject({ obj: new CoffObject(f.obj), listing: parseListing(f.listing), file: FILE, annotations, symbols: symbols(), nameIndex: known, pe }).functions[0];
  assert.equal(fn.status, STATUS.MISMATCH);
  assert.equal(fn.differingBytes, 0, 'a failed reference is not a byte difference');
  assert.equal(fn.relocations[0].reason, 'original has no absolute pointer at this offset');
});

test('effectiveHash ignores the per-unit tags MSVC gives anonymous namespaces and lambda closures', () => {
  // Unknown references hash by name; editing the unit rewrites these hex tags without changing code.
  const hash = (globalName) => run({ nameIndex: new Map([['?Callee@@YAXXZ', 'fn_00002']]), globalName }).fn.effectiveHash;
  assert.equal(hash('?v@?A0x0c4fce31@@3HA'), hash('?v@?A0x9d2e7710@@3HA'));
  assert.equal(hash('??<lambda_invoker_cdecl>@_Closure_wrapper_63e67006_4@@CAXXZ'), hash('??<lambda_invoker_cdecl>@_Closure_wrapper_f1ab2c9b_4@@CAXXZ'));
  // A different closure of the same unit, or a different name, is a different reference.
  assert.notEqual(hash('??<lambda_invoker_cdecl>@_Closure_wrapper_63e67006_4@@CAXXZ'), hash('??<lambda_invoker_cdecl>@_Closure_wrapper_63e67006_5@@CAXXZ'));
  assert.notEqual(hash('?v@?A0x0c4fce31@@3HA'), hash('?w@?A0x0c4fce31@@3HA'));
});

test('effectiveHash identifies a label of the function by where it lands, not by its unit-wide number', () => {
  // A jump table entry: the compiler numbers $LN labels across the unit, so an edit elsewhere renumbers them.
  const hash = (name, value, section = 1) => {
    const f = fixture();
    const obj = new CoffObject(f.obj);
    Object.assign(obj.symbols[3], { name, value, section });
    const { annotations } = parseAnnotations(f.source, FILE);
    return compareObject({ obj, listing: parseListing(f.listing), file: FILE, annotations, symbols: symbols(), nameIndex: new Map([['?Callee@@YAXXZ', 'fn_00002']]), pe: new PEImage(f.pe) }).functions[0].effectiveHash;
  };
  assert.equal(hash('$LN2792@Update', 13), hash('$LN2790@Update', 13));
  assert.notEqual(hash('$LN2792@Update', 13), hash('$LN2792@Update', 14), 'another target in the function is a change');
  assert.notEqual(hash('$LN2792@Update', 13, 0), hash('$LN2790@Update', 13, 0), 'a label outside the function still hashes by name');
});

test('a reference to a label of the function is checked by where the original points', () => {
  // A switch table's entry: nothing names the label, the place in the function is all there is.
  const known = new Map([['?Callee@@YAXXZ', 'fn_00002']]);
  const compare = (pointsTo) => {
    const f = fixture();
    f.pe.writeUInt32LE(pointsTo, f.pe.indexOf(Buffer.from('558bec', 'hex')) + 9);
    const obj = new CoffObject(f.obj);
    Object.assign(obj.symbols[3], { name: '$LN7@Update', value: 13, section: 1, storageClass: 6 });
    const { annotations } = parseAnnotations(f.source, FILE);
    return compareObject({ obj, listing: parseListing(f.listing), file: FILE, annotations, symbols: symbols(), nameIndex: known, pe: new PEImage(f.pe) }).functions[0];
  };
  const same = compare(FN_ADDR + 13);
  assert.equal(same.status, STATUS.EXACT, 'the same place in the function: nothing left unresolved');
  assert.deepEqual(same.relocations, []);
  const other = compare(FN_ADDR + 2);
  assert.equal(other.status, STATUS.MISMATCH, 'the original sends that case elsewhere');
  assert.match(other.relocations[0].reason, /refers to \+0xd of the function .* but original references 0x0*40\w+/);
});

test('a constant of zeroes is not matched by zero-filled storage', () => {
  // "" is one zero byte: any zero-filled address would hold it. A constant is in the file.
  const data = Buffer.alloc(0x10);
  const pe = new PEImage(buildPe({ sections: [{ name: '.text', rva: 0x1000, data: Buffer.alloc(0x10, 0xcc) }, { name: '.data', rva: 0x5000, data, virtualSize: 0x4000 }] }));
  const empty = Buffer.from([0]);
  assert.equal(compareLiteral(empty, GLOBAL_ADDR + 4, pe, '??_C@_00CNPNBAHC@?$AA@').ok, true);
  const beyond = compareLiteral(empty, GLOBAL_ADDR + 0x1000, pe, '??_C@_00CNPNBAHC@?$AA@');
  assert.deepEqual(beyond, { ok: false, reason: 'original points at uninitialized storage, not at a constant' });
});

test('a caller of a renamed function has the same effective code once the new name is bound', () => {
  const known = new Map([['?Callee@@YAXXZ', 'fn_00002'], ['?g_val@@3HA', 'gl_00001']]);
  const before = run({ nameIndex: known }).fn;
  // The callee is renamed in the same submission: the database does not know the new name yet.
  const renamed = run({ nameIndex: new Map([['?g_val@@3HA', 'gl_00001']]) }).fn;
  assert.notEqual(renamed.effectiveHash, before.effectiveHash, 'unresolved, the reference hashes by name');
  const bound = (name) => (name === '?Callee@@YAXXZ' ? CALLEE_ADDR : null);
  assert.equal(resolvedEffectiveHash(renamed, bound), resolvedEffectiveHash(before, bound), 'bound to the same address it is the same code');
  const elsewhere = (name) => (name === '?Callee@@YAXXZ' ? CALLEE_ADDR + 0x10 : null);
  assert.notEqual(resolvedEffectiveHash(renamed, elsewhere), resolvedEffectiveHash(before, bound), 'a call to another function is a change');
});

test('unknown references are resolved through the symbol database addresses', () => {
  const { result, fn } = run();
  assert.equal(fn.status, STATUS.UNRESOLVED);
  const check = { units: [result], annotationErrors: [] };
  const rec = reconcile(check, symbols());
  assert.equal(result.functions[0].status, STATUS.EXACT);
  assert.deepEqual(rec.learned.map((l) => [l.decorated, l.id]).sort(), [['?Callee@@YAXXZ', 'fn_00002'], ['?Update@Player@@QAEXXZ', 'fn_00001'], ['?g_val@@3HA', 'gl_00001']]);
  assert.deepEqual(rec.conflicts, []);
});

test('a reference to data with no symbol stays unresolved and is reported', () => {
  const syms = symbols();
  syms.delete('gl_00001');
  const { result } = run({ syms });
  const rec = reconcile({ units: [result], annotationErrors: [] }, syms);
  assert.equal(result.functions[0].status, STATUS.UNRESOLVED);
  assert.deepEqual(rec.unknown, [{ decorated: '?g_val@@3HA', addr: GLOBAL_ADDR }]);
});

// `mov eax, [ecx + t_count@SECREL]; ret` at 0x401000, with the TLS template in .tls at 0x403000:
// the field holds the variable's offset in the template.
function tlsCase({ field, directory = true, known = true }) {
  const code = Buffer.from([0x8b, 0x81, 0, 0, 0, 0, 0xc3]);
  const text = Buffer.alloc(0x20, 0xcc);
  code.copy(text);
  text.writeUInt32LE(field, 2);
  const tls = Buffer.alloc(0x40);
  tls.writeUInt32LE(0x403000, 0x20); // the directory: where the template starts and ends
  tls.writeUInt32LE(0x403020, 0x24);
  const pe = new PEImage(buildPe({
    sections: [{ name: '.text', rva: 0x1000, data: text }, { name: '.tls', rva: 0x3000, data: tls, characteristics: 0xc0000040 }],
    relocsStripped: true,
    tls: directory ? { rva: 0x3020, size: 24 } : null,
  }));
  const obj = new CoffObject(buildCoff({
    sections: [{ name: '.text$mn', data: code, relocs: [{ offset: 2, symbolIndex: 1, type: 0x0b }] }],
    symbols: [{ name: '?Get@@YAHXZ', section: 1, type: 0x20 }, { name: '?t_count@@3HA', section: 0 }],
  }));
  const syms = new Map([['gl_00007', { id: 'gl_00007', kind: 'global', addr: 0x403008, size: 4 }]]);
  return compareFunction({ fn: obj.functions()[0], addr: 0x401000, origSize: 7, pe, resolve: (name) => (known && name === '?t_count@@3HA' ? 'gl_00007' : null), symbols: syms });
}

test('a thread-local variable is checked by its offset in the TLS template', () => {
  const pe = new PEImage(fixture().pe);
  assert.equal(pe.tlsBase(), null, 'an image without thread-local data');

  const right = tlsCase({ field: 8 });
  assert.equal(right.status, STATUS.EXACT);
  const wrong = tlsCase({ field: 0xc });
  assert.equal(wrong.status, STATUS.MISMATCH, 'the original reads another thread-local variable');
  assert.match(wrong.relocations[0].reason, /references gl_00007 \(0x00403008\) but original references 0x0040300c/);
  assert.notEqual(right.effectiveHash, tlsCase({ field: 8, known: false }).effectiveHash);

  // A name the database does not know yet is learned from where the original points, like any other.
  const unknown = tlsCase({ field: 8, known: false });
  assert.equal(unknown.status, STATUS.UNRESOLVED);
  assert.deepEqual(unknown.inferred, [{ symbol: '?t_count@@3HA', addr: 0x403008 }]);

  // Without a TLS directory there is nothing to measure the offset from: masked, as before.
  assert.equal(tlsCase({ field: 0xc, directory: false }).status, STATUS.EXACT);
});

// `push offset literal; ret`: the same instruction bytes whatever the constant holds.
function literalCase(content, name = '??_C@_05A@hello@') {
  const code = Buffer.from([0x68, 0, 0, 0, 0, 0xc3]);
  const text = Buffer.alloc(0x20, 0xcc);
  code.copy(text);
  text.writeUInt32LE(0x402000, 1);
  const rdata = Buffer.alloc(0x40);
  rdata.write('hello\0', 'latin1');
  const pe = new PEImage(buildPe({ sections: [{ name: '.text', rva: 0x1000, data: text }, { name: '.rdata', rva: 0x2000, data: rdata, characteristics: 0x40000040 }], relocsStripped: true }));
  const obj = new CoffObject(buildCoff({
    sections: [
      { name: '.text$mn', data: code, relocs: [{ offset: 1, symbolIndex: 1, type: 0x06 }] },
      { name: '.rdata', data: Buffer.from(content, 'latin1'), characteristics: 0x40301040 },
    ],
    symbols: [{ name: '?Name@@YAPBDXZ', section: 1, type: 0x20 }, { name, section: 2 }],
  }));
  return compareFunction({ fn: obj.functions()[0], addr: 0x401000, origSize: 6, pe, resolve: () => null, symbols: new Map(), literalOf: (s) => obj.literal(s) });
}

test('effectiveHash tells which constant a function refers to', () => {
  const hello = literalCase('hello\0');
  assert.equal(hello.status, STATUS.EXACT);
  const other = literalCase('jello\0');
  assert.equal(other.status, STATUS.MISMATCH);
  assert.equal(hello.codeHash, other.codeHash, 'the instructions are the same bytes');
  assert.notEqual(hello.effectiveHash, other.effectiveHash, 'another string is other code');
  assert.equal(hello.effectiveHash, literalCase('hello\0', '??_C@_05B@hello@').effectiveHash, 'the same string under another symbol name');
  // __FILE__ holds the build machine's path: the file name is what counts, as it does when compared.
  assert.equal(literalCase('z:\\job\\src\\player.cpp\0').effectiveHash, literalCase('d:\\work\\src\\player.cpp\0').effectiveHash);
  assert.notEqual(literalCase('z:\\job\\src\\player.cpp\0').effectiveHash, literalCase('z:\\job\\src\\enemy.cpp\0').effectiveHash);
});

test('calling the wrong function is a mismatch', () => {
  const syms = symbols([{ id: 'fn_00003', kind: 'function', addr: 0x401200, size: 1, decorated: '?Callee@@YAXXZ' }]);
  const { fn } = run({ syms, nameIndex: new Map([['?Callee@@YAXXZ', 'fn_00003']]) });
  assert.equal(fn.status, STATUS.MISMATCH);
  assert.match(fn.relocations[0].reason, /fn_00003/);
});

test('reconcile flags a decorated name that is already bound elsewhere', () => {
  const syms = symbols([{ id: 'fn_00003', kind: 'function', addr: 0x401200, size: 1, decorated: '?Callee@@YAXXZ' }]);
  const { result } = run({ syms });
  const rec = reconcile({ units: [result], annotationErrors: [] }, syms);
  assert.equal(rec.conflicts.length, 1);
  assert.equal(result.functions[0].status, STATUS.MISMATCH);
});

// A function with the x86 EH prologue and its handler stub, as MSVC emits them.
function ehImage({ copyDiffers = false } = {}) {
  const text = Buffer.alloc(0x400, 0xcc);
  const FN = 0x401000, COPY = 0x401080, THUNK = 0x401100, STUB_A = 0x401200, STUB_B = 0x401220, HANDLER = 0x401300, CALLEE = 0x401340;
  const put = (va, bytes) => Buffer.from(bytes).copy(text, va - 0x401000);
  const rel = (va, at, target) => text.writeInt32LE(target - (va + at + 4), va - 0x401000 + at);
  const body = (va, stub) => {
    put(va, [0x55, 0x8b, 0xec, 0x6a, 0xff, 0x68, 0, 0, 0, 0, 0xe8, 0, 0, 0, 0, 0x5d, 0xc3]);
    text.writeUInt32LE(stub, va - 0x401000 + 6);
    rel(va, 11, CALLEE);
  };
  body(FN, STUB_A);
  body(COPY, STUB_B);
  if (copyDiffers) put(COPY + 15, [0x90]);
  put(THUNK, [0xe9, 0, 0, 0, 0]);
  rel(THUNK, 1, FN);
  for (const [stub, info] of [[STUB_A, 0x405000], [STUB_B, 0x405040]]) {
    put(stub, [0xb8, 0, 0, 0, 0, 0xe9, 0, 0, 0, 0]);
    text.writeUInt32LE(info, stub - 0x401000 + 1);
    rel(stub, 6, HANDLER);
  }
  put(CALLEE, [0xc3]);
  const pe = new PEImage(buildPe({
    sections: [{ name: '.text', rva: 0x1000, data: text }, { name: '.data', rva: 0x5000, data: Buffer.alloc(0x100), characteristics: 0xc0000040 }],
    baseRelocs: [FN + 6, COPY + 6, STUB_A + 1, STUB_B + 1],
  }));
  return { pe, target: { addr: FN, size: 17 }, COPY, THUNK, CALLEE };
}

test('only a direct branch may bypass a known five-byte x86 jump thunk', () => {
  const { pe, target, THUNK, CALLEE } = ehImage();
  // The first call in the fixture reaches CALLEE. Redirect the catalogued thunk there.
  const sec = pe.sectionForVa(THUNK);
  pe.buf.writeInt32LE(CALLEE - THUNK - 5, sec.rawPtr + THUNK - pe.imageBase - sec.rva + 1);
  const addr = target.addr + 10;
  const compare = (size, kind) => compareFunction({ addr, origSize: 5, pe,
    fn: { bytes: Buffer.from('e800000000', 'hex'), relocs: [{ kind: 'rel', width: 4, offset: 1, bias: 0, symbol: { name: '_callee' } }] },
    resolve: () => 'fn', symbols: new Map([['fn', { addr: THUNK, kind, size }]]) }).status;
  assert.equal(compare(5, 'function'), STATUS.EXACT);
  assert.equal(compare(6, 'function'), STATUS.MISMATCH);
  assert.equal(compare(5, 'global'), STATUS.MISMATCH);
});

test('a thunk or an EH-only copy of a named function reaches the same code', () => {
  const { pe, target, COPY, THUNK, CALLEE } = ehImage();
  assert.ok(sameTarget(pe, target, THUNK), 'jmp thunk to the function');
  assert.ok(sameTarget(pe, target, COPY), 'copy differing only in its EH FuncInfo');
  assert.ok(!sameTarget(pe, target, CALLEE), 'another function');
  assert.ok(!sameTarget(pe, target, COPY + 1), 'not a function start');
  const changed = ehImage({ copyDiffers: true });
  assert.ok(!sameTarget(changed.pe, changed.target, changed.COPY), 'a copy with other code');
});

// Two template copies (no EH prologue) whose only difference is a call to each one's own copy of
// a helper; the helper copies are byte-identical but for a rel32 call to one shared target.
function nestedCopyImage({ helpersDiffer = false } = {}) {
  const text = Buffer.alloc(0x200, 0xcc);
  const BASE = 0x401000, FN = BASE, COPY = BASE + 0x40, H1 = BASE + 0x80, H2 = BASE + 0xa0, SHARED = BASE + 0xc0, OTHER = BASE + 0xd0;
  const put = (va, hex) => Buffer.from(hex, 'hex').copy(text, va - BASE);
  const call = (from, to) => put(from, 'e8' + Buffer.from(Int32Array.of(to - from - 5).buffer).toString('hex'));
  for (const [fn, helper] of [[FN, H1], [COPY, H2]]) {
    put(fn, '558bec');
    call(fn + 3, helper);
    put(fn + 8, '5dc3');
  }
  for (const helper of [H1, H2]) {
    put(helper, '6a01');
    call(helper + 2, SHARED);
    put(helper + 7, '59c3');
  }
  if (helpersDiffer) put(H2, '6a02');
  put(SHARED, 'c3');
  put(OTHER, '558bec90905dc3cccccc');
  const pe = new PEImage(buildPe({ sections: [{ name: '.text', rva: 0x1000, data: text }] }));
  const sizes = new Map([[FN, 10], [COPY, 10], [H1, 9], [H2, 9], [SHARED, 1], [OTHER, 10]]);
  return { pe, target: { addr: FN, size: 10 }, COPY, OTHER, sizeAt: (a) => sizes.get(a) ?? null };
}

test('a copy whose calls reach copies of the same helpers is the same code, given the symbol sizes', () => {
  const { pe, target, COPY, OTHER, sizeAt } = nestedCopyImage();
  assert.ok(sameTarget(pe, target, COPY, sizeAt), 'helpers are copies of each other');
  assert.ok(!sameTarget(pe, target, COPY), 'without symbol sizes nothing is claimed');
  assert.ok(!sameTarget(pe, target, OTHER, sizeAt), 'same size, other code');
  assert.ok(!sameTarget(pe, target, COPY, (a) => (a === COPY ? 11 : sizeAt(a))), 'the copy has another size');
  const differ = nestedCopyImage({ helpersDiffer: true });
  assert.ok(!sameTarget(differ.pe, differ.target, differ.COPY, differ.sizeAt), 'helpers differ in an immediate');
});

test('a byte-identical copy without an EH prologue is the same code, given the symbol sizes', () => {
  const text = Buffer.alloc(0x100, 0xcc);
  const BASE = 0x401000, A = BASE, B = BASE + 0x40, SHARED = BASE + 0x80, OTHER = BASE + 0xc0;
  const put = (va, hex) => Buffer.from(hex, 'hex').copy(text, va - BASE);
  const call = (from, to) => put(from, 'e8' + Buffer.from(Int32Array.of(to - from - 5).buffer).toString('hex'));
  for (const fn of [A, B]) {
    put(fn, '558bec6a01');
    call(fn + 5, SHARED);
    put(fn + 10, '5dc3');
  }
  put(SHARED, 'c3');
  put(OTHER, '558bec6a02');
  call(OTHER + 5, SHARED);
  put(OTHER + 10, '5dc3');
  const pe = new PEImage(buildPe({ sections: [{ name: '.text', rva: 0x1000, data: text }] }));
  const sizes = new Map([[A, 12], [B, 12], [SHARED, 1], [OTHER, 12]]);
  const sizeAt = (a) => sizes.get(a) ?? null;
  const target = { addr: A, size: 12 };
  assert.ok(sameTarget(pe, target, B, sizeAt), 'copies differ only by a relative reference to one target');
  assert.ok(!sameTarget(pe, target, B), 'without symbol sizes nothing is claimed');
  assert.ok(!sameTarget(pe, target, B, (a) => (a === B ? 13 : sizeAt(a))), 'the copy has another size');
  assert.ok(!sameTarget(pe, target, OTHER, sizeAt), 'copies differ in an immediate');
});

// .idata at RVA 0x2000: one descriptor for sdk.dll whose IAT holds Foo twice and Bar once.
function importImage() {
  const idata = Buffer.alloc(0x100);
  const RVA = 0x2000, ILT = 0x40, IAT = 0x60, DLL = 0x80, FOO = 0x90, BAR = 0xa0;
  idata.writeUInt32LE(RVA + ILT, 0);
  idata.writeUInt32LE(RVA + DLL, 12);
  idata.writeUInt32LE(RVA + IAT, 16);
  [FOO, FOO, BAR].forEach((name, i) => {
    idata.writeUInt32LE(RVA + name, ILT + i * 4);
    idata.writeUInt32LE(RVA + name, IAT + i * 4);
  });
  idata.write('SDK.dll', DLL, 'latin1');
  idata.write('Foo', FOO + 2, 'latin1');
  idata.write('Bar', BAR + 2, 'latin1');
  const pe = new PEImage(buildPe({
    sections: [{ name: '.text', rva: 0x1000, data: Buffer.alloc(0x10, 0xc3) }, { name: '.idata', rva: RVA, data: idata, characteristics: 0x40000040 }],
    imports: { rva: RVA, size: 40 },
  }));
  const slot = (i) => 0x400000 + RVA + IAT + i * 4;
  return { pe, slot };
}

test('two import slots of the same DLL export are the same target', () => {
  const { pe, slot } = importImage();
  assert.equal(pe.imports().get(slot(0)), 'sdk.dll!Foo');
  assert.ok(sameTarget(pe, { addr: slot(0), size: 4 }, slot(1)), 'Foo imported twice');
  assert.ok(!sameTarget(pe, { addr: slot(0), size: 4 }, slot(2)), 'Foo is not Bar');
});

test('reconcile accepts a known name the original reaches through an equivalent copy', () => {
  const { pe, target, COPY } = ehImage();
  const syms = new Map([['fn_00009', { id: 'fn_00009', kind: 'function', ...target, decorated: '?Tidy@@YAXXZ' }]]);
  const check = { units: [{ bindings: {}, inferred: [{ symbol: '?Tidy@@YAXXZ', addr: COPY }], functions: [] }], annotationErrors: [] };
  assert.equal(reconcile(check, syms, pe).conflicts.length, 0);
  assert.equal(reconcile(check, syms).conflicts.length, 1, 'without the image it stays a conflict');
});

test('byte differences are reported with the instruction at that offset', () => {
  const { fn } = run({ objPatch: (b) => (b[13] = 0x90) });
  assert.equal(fn.status, STATUS.MISMATCH);
  assert.equal(fn.differingBytes, 1);
  assert.equal(fn.diffRegions.length, 1);
  assert.equal(fn.diffRegions[0].offset, 13);
  assert.equal(fn.diffRegions[0].ours, '90');
  assert.equal(fn.diffRegions[0].original, '5d');
  assert.match(fn.diffRegions[0].ourInstruction, /pop ebp/);
  assert.equal(fn.diffRegions[0].sourceLine, 8);
  assert.ok(fn.score > 0.9 && fn.score < 1);
});

test('differingBytes counts positions, not merged or capped display regions', () => {
  const bytes = Buffer.alloc(128);
  for (let i = 0; i < 26; i++) bytes[i * 4] = 1;
  bytes[2] = 1; // joins the first two runs without making the intervening bytes different
  const fn = { bytes, relocs: [] };
  const pe = { read: () => Buffer.alloc(bytes.length), baseRelocations: () => new Set(), tlsBase: () => null };
  const result = compareFunction({ fn, addr: FN_ADDR, origSize: bytes.length, pe });
  assert.equal(result.differingBytes, 27);
  assert.equal(result.diffRegions.length, 24);
  assert.equal(result.diffRegions[0].length, 5);
});

test('size mismatches fall back to a similarity score', () => {
  const syms = symbols();
  syms.get('fn_00001').size = 20;
  const { fn } = run({ syms });
  assert.equal(fn.status, STATUS.MISMATCH);
  assert.equal(fn.differingBytes, null);
  assert.ok(fn.score > 0.5 && fn.score < 1);
});

// The fixture's function with one instruction more in front of its call: `push ebp; mov ebp, esp;
// nop; call Callee; mov eax, [g_val]; pop ebp; ret`, 16 bytes against the original's 15.
function shiftedCase({ callee = 'fn_00002', label = null, code = Buffer.from([0x55, 0x8b, 0xec, 0x90, 0xe8, 0, 0, 0, 0, 0xa1, 0, 0, 0, 0, 0x5d, 0xc3]) } = {}) {
  const call = code.indexOf(0xe8) + 1;
  const obj = new CoffObject(buildCoff({
    sections: [{ name: '.text$mn', data: code, relocs: [{ offset: call, symbolIndex: 1, type: 0x14 }, { offset: code.indexOf(0xa1) + 1, symbolIndex: 2, type: 0x06 }] }],
    symbols: [{ name: '?Update@Player@@QAEXXZ', section: 1, type: 0x20 }, { name: '?Callee@@YAXXZ', section: 0, type: 0x20 },
      label ? { name: '$LN7@Update', section: 1, value: label, storageClass: 6 } : { name: '?g_val@@3HA', section: 0 }],
  }));
  const f = fixture();
  if (label) f.pe.writeUInt32LE(FN_ADDR + 13, f.pe.indexOf(Buffer.from('558bec', 'hex')) + 9);
  const syms = symbols([{ id: 'fn_00003', kind: 'function', addr: CALLEE_ADDR + 0x20, size: 1 }]);
  const ids = new Map([['?Callee@@YAXXZ', callee], ['?g_val@@3HA', 'gl_00001']]);
  return compareFunction({ fn: obj.functions()[0], addr: FN_ADDR, origSize: 15, pe: new PEImage(f.pe), resolve: (name) => ids.get(name) ?? null, symbols: syms });
}

test('a function of another size has its references checked where the original has that code', () => {
  // Read at our offsets, the call's field would be the original's `00 00 a1 00`: a wrong reference.
  const shifted = shiftedCase();
  assert.equal(shifted.status, STATUS.MISMATCH);
  assert.deepEqual(shifted.size, { ours: 16, original: 15 });
  assert.deepEqual(shifted.relocations, [], 'the call and the global after the extra instruction reach the same targets');
  assert.equal(shifted.score, Math.round((2 * 15 / 31) * 10000) / 10000, 'every byte of the original is there');

  const wrong = shiftedCase({ callee: 'fn_00003' });
  assert.equal(wrong.relocations.length, 1, 'only the reference that is wrong');
  assert.equal(wrong.relocations[0].offset, 5);
  assert.match(wrong.relocations[0].reason, /references fn_00003 \(0x00401120\) but original references 0x00401100/);
  assert.ok(wrong.score < shifted.score);

  // A switch table's entry: our `pop ebp` at +14 is the original's at +13.
  assert.deepEqual(shiftedCase({ label: 14 }).relocations, []);
  assert.match(shiftedCase({ label: 15 }).relocations[0].reason, /refers to \+0xf of the function \(0x0040100e\) but original references 0x0040100d/);
});

test('a reference whose only common code with the original is its opcode is not compared', () => {
  // `nop` on both sides of the call: it lines up with the original's call by its `e8` alone, as
  // any call would. What the original calls there says nothing about this one.
  const lone = shiftedCase({ callee: 'fn_00003', code: Buffer.from([0x55, 0x8b, 0xec, 0x90, 0xe8, 0, 0, 0, 0, 0x90, 0xa1, 0, 0, 0, 0, 0x5d, 0xc3]) });
  assert.equal(lone.status, STATUS.MISMATCH);
  assert.deepEqual(lone.relocations, [], 'not reported as a wrong reference');
  assert.equal(lone.score, Math.round((2 * 11 / 32) * 10000) / 10000, 'its bytes count as different');
});

test('alignBytes maps each byte to the original byte it stands for', () => {
  const none = new Uint8Array(8);
  assert.deepEqual([...alignBytes(Buffer.from('abXcd'), none, Buffer.from('abcd'))], [0, 1, -1, 2, 3]);
  assert.deepEqual([...alignBytes(Buffer.from('acd'), none, Buffer.from('abcd'))], [0, 2, 3]);
  assert.deepEqual([...alignBytes(Buffer.from('a\0\0d'), Uint8Array.from([0, 1, 1, 0]), Buffer.from('xabcd'))], [1, 2, 3, 4], 'a relocated field stands for any bytes');
  assert.deepEqual([...alignBytes(Buffer.alloc(0), none, Buffer.from('ab'))], []);
});

test('unknown original size retains provisional status but has no byte count', () => {
  const syms = symbols();
  syms.get('fn_00001').size = null;
  const { fn } = run({ syms, objPatch: (b) => (b[13] = 0x90) });
  assert.equal(fn.status, STATUS.MISMATCH);
  assert.equal(fn.size.original, null);
  assert.equal(fn.differingBytes, null);
  assert.equal(fn.diffRegions.length, 1);
});

test('annotation with an ID that has no address in this version', () => {
  const syms = symbols();
  syms.get('fn_00001').addr = null;
  const { fn } = run({ syms });
  assert.equal(fn.status, STATUS.NO_ADDRESS);
});

// The optimizer may schedule code inlined from a header first: the listing then shows the
// header's line before the function's own. Where the function is defined comes from its debug info.
function inlinedHeaderFirst() {
  const listing = parseListing(
    [
      '; File z:\\job\\src\\player.cpp',
      '?Update@Player@@QAEXXZ PROC\t\t\t\t; Player::Update, COMDAT',
      '; File z:\\toolchain\\include\\xtree',
      '; 1597 :         _Tree_find_result<_Nodeptr> _Result{};',
      '  00000\t8b 49 04\t mov\t ecx, DWORD PTR [ecx+4]',
      '; File z:\\job\\src\\player.cpp',
      '; 5    : {',
      '  00003\tc3\t\t ret\t 0',
      '?Update@Player@@QAEXXZ ENDP\t\t\t\t; Player::Update',
      'END',
    ].join('\r\n'),
  );
  const { annotations } = parseAnnotations(fixture().source, FILE);
  return { listing, annotations };
}

test('an annotation binds to its function when inlined header code comes first', () => {
  const { listing, annotations } = inlinedHeaderFirst();
  const bind = (locations) => bindAnnotations({ listing, file: FILE, annotations, locations });
  assert.equal(bind(new Map()).byAnn.size, 0, 'the listing alone puts the function in xtree');
  const { byAnn, errors } = bind(new Map([['?Update@Player@@QAEXXZ', { file: 'z:\\job\\src\\player.cpp', line: 4 }]]));
  assert.deepEqual(errors, []);
  assert.deepEqual([...byAnn.values()], ['?Update@Player@@QAEXXZ']);
});

test('a function inlining code of the annotated file does not take its annotation', () => {
  const { listing, annotations } = inlinedHeaderFirst();
  // Defined in a header, it contains player.cpp's line 4 only through inlining.
  const { byAnn } = bindAnnotations({ listing, file: FILE, annotations, locations: new Map([['?Update@Player@@QAEXXZ', { file: 'z:\\job\\src\\player.h', line: 30 }]]) });
  assert.equal(byAnn.size, 0);
});

test('a deleting destructor with no line table binds where its class destructor is defined', () => {
  // VC9 lists the scalar deleting destructor without source lines; its body inlines the destructor.
  const listing = parseListing(
    [
      '; File z:\\job\\src\\gghash.cpp',
      '??1CGGHash@@UAE@XZ PROC\t\t\t\t\t; CGGHash::~CGGHash, COMDAT',
      '; 4    : {',
      '  00000\tc3\t\t ret\t 0',
      '??1CGGHash@@UAE@XZ ENDP\t\t\t\t\t; CGGHash::~CGGHash',
      '??_GCGGHash@@UAEPAXI@Z PROC\t\t\t\t; CGGHash::`scalar deleting destructor\', COMDAT',
      '  00000\tc2 04 00\t ret\t 4',
      '??_GCGGHash@@UAEPAXI@Z ENDP\t\t\t\t; CGGHash::`scalar deleting destructor\'',
      'END',
    ].join('\r\n'),
  );
  const { annotations } = parseAnnotations(['// FUNCTION: fn_00118', 'CGGHash::~CGGHash()', '{', '}', ''].join('\n'), 'src/gghash.cpp');
  const locations = new Map([['??1CGGHash@@UAE@XZ', { file: 'z:\\job\\src\\gghash.cpp', line: 2 }]]);
  const bind = (decorated, size = 3) =>
    bindAnnotations({ listing, file: 'src/gghash.cpp', annotations, locations, symbols: new Map([['fn_00118', { id: 'fn_00118', addr: 0x401ac0, size, decorated }]]), sizes: new Map([['??1CGGHash@@UAE@XZ', 1], ['??_GCGGHash@@UAEPAXI@Z', 3]]) });
  assert.deepEqual([...bind('??_GCGGHash@@UAEPAXI@Z').byAnn.values()], ['??_GCGGHash@@UAEPAXI@Z']);
  assert.deepEqual([...bind(null).byAnn.values()], ['??_GCGGHash@@UAEPAXI@Z'], 'by the original size');
  assert.deepEqual([...bind('??1CGGHash@@UAE@XZ').byAnn.values()], ['??1CGGHash@@UAE@XZ'], 'the destructor keeps its own ID');
  assert.deepEqual([...bind(null, 99).byAnn.values()], ['??1CGGHash@@UAE@XZ'], 'with nothing else to go by, the definition comes first');
});

test('COFF reader takes each function\'s definition line from its CodeView line table', () => {
  const debug = buildDebugS([
    { symbolIndex: 1, file: 'z:\\job\\src\\player.cpp', lines: [[0, 4], [3, 6], [8, 7]] },
    { symbolIndex: 2, file: 'z:\\job\\src\\other.cpp', lines: [[0, 12]] },
  ]);
  const obj = new CoffObject(
    buildCoff({
      sections: [
        { name: '.text$mn', data: Buffer.alloc(16, 0xc3), characteristics: 0x60501020 },
        { name: '.debug$S', data: debug.data, relocs: debug.relocs, characteristics: 0x42100040 },
      ],
      symbols: [
        { name: '.text$mn', section: 1, storageClass: 3 },
        { name: '?Update@Player@@QAEXXZ', section: 1, type: 0x20, storageClass: 2 },
        { name: '?Other@@YAXXZ', section: 1, value: 8, type: 0x20, storageClass: 2 },
      ],
    }),
  );
  assert.deepEqual(Object.fromEntries(obj.functionLines()), {
    '?Update@Player@@QAEXXZ': { file: 'z:\\job\\src\\player.cpp', line: 4 },
    '?Other@@YAXXZ': { file: 'z:\\job\\src\\other.cpp', line: 12 },
  });
  assert.equal(new CoffObject(fixture().obj).functionLines().size, 0, 'no debug info, no locations');
});

test('lcsRatio', () => {
  assert.equal(lcsRatio(Buffer.from('abcd'), Buffer.from('abcd')), 1);
  assert.equal(lcsRatio(Buffer.from('abcd'), Buffer.from('abxd')), 0.75);
  assert.equal(lcsRatio(Buffer.alloc(0), Buffer.alloc(0)), 1);
});

// Every unit's s_ScriptFunctions is its own table: a file-local static is known by object and name.
test('a file-local static resolves by its unit, never by the bare name', () => {
  const f = fixture();
  const { annotations } = parseAnnotations(f.source, FILE);
  const obj = new CoffObject(f.obj);
  const real = obj.dataSymbols.bind(obj);
  obj.dataSymbols = () => [...real(), { name: '?g_val@@3HA', section: 2, storageClass: 3 }];
  const syms = symbols([{ id: 'gl_09999', kind: 'global', addr: 0x405000, size: 4, decorated: '?g_val@@3HA' }]);
  const compare = (nameIndex) =>
    compareObject({ obj, listing: parseListing(f.listing), file: FILE, annotations, symbols: syms, nameIndex, pe: new PEImage(f.pe) }).functions[0];
  // Another unit's static of the same name (at another address) does not make this one wrong.
  const other = compare(new Map([['?Callee@@YAXXZ', 'fn_00002'], ['?g_val@@3HA', 'gl_09999']]));
  assert.notEqual(other.status, STATUS.MISMATCH);
  const own = compare(new Map([['?Callee@@YAXXZ', 'fn_00002'], ['?g_val@@3HA', 'gl_09999'], ['src/player.obj|?g_val@@3HA', 'gl_00001']]));
  assert.equal(own.status, STATUS.EXACT);
});

test('sameOriginal: two copies of a function match when their calls reach the same target', () => {
  // Two 12-byte copies at 0x1000 and 0x1100: mov ecx, 1; call 0x2000; ret; nop; nop.
  const image = Buffer.alloc(0x200, 0xcc);
  const copy = (at, target) => {
    const off = at - 0x1000;
    image.set([0xb9, 1, 0, 0, 0, 0xe8], off);
    image.writeInt32LE(target - (at + 10), off + 6);
    image.set([0xc3, 0x90], off + 10);
  };
  copy(0x1000, 0x2000);
  copy(0x1100, 0x2000);
  copy(0x1180, 0x2040);
  const pe = { read: (va, len) => image.subarray(va - 0x1000, va - 0x1000 + len) };
  assert.equal(sameOriginal(pe, 0x1000, 0x1100, 12), true, 'same call target from two places');
  assert.equal(sameOriginal(pe, 0x1000, 0x1180, 12), false, 'calls another function');
  image[0x101] = 2; // mov ecx, 2
  assert.equal(sameOriginal(pe, 0x1000, 0x1100, 12), false, 'an immediate differs');
  assert.equal(sameOriginal(pe, 0x1000, 0x1100, 0), false, 'no size, no claim');
});

test('isDeletingDestructor tells scalar deleting destructors from plain ones', () => {
  const at = (hexBytes) => {
    const bytes = Buffer.from(hexBytes, 'hex');
    return { pe: { read: (va, len) => bytes.subarray(va - 0x1000, va - 0x1000 + len) }, size: bytes.length };
  };
  // CSurfaceDX9 at 0x5708F0: test [ebp+8], 1 / operator delete / retn 4.
  const deleting = at('558bec6aff689de2eb0064a100000000505156a1981b360133c5508d45f464a3000000008bf18975f0c70634d60d01c745fc000000008b4e1085c9740d8b0151ff5008c7461000000000c745fcffffffff8bcee8281a0000f6450801740b6a1456e829198f0083c4088bc68b4df464890d00000000595e8be55dc20400');
  assert.equal(isDeletingDestructor(deleting.pe, 0x1000, deleting.size), true);
  // ??1CFile@@UAE@XZ: a plain destructor (no flags argument).
  const plain = at('558bec6aff68c096eb0064a100000000505156a1981b360133c5508d45f464a3000000008bf18975f0c70604960d01c745fc00000000e8d5960500c745fcffffffff8d4e14e82676fdff8b4df464890d00000000595e8be55dc3');
  assert.equal(isDeletingDestructor(plain.pe, 0x1000, plain.size), false);
  assert.equal(isDeletingDestructor(deleting.pe, 0x1000, 0), false, 'unknown size');
});

test('a float global binds by its name, not the value the listing shows before it', () => {
  const listing = parseListing(['PUBLIC\t?g_scale@@3MA\t\t; g_scale', '?g_scale@@3MA DD 03f333333r\t; 0.7\t; g_scale', 'END'].join('\r\n'));
  assert.deepEqual(listing.data, [{ symbol: '?g_scale@@3MA', demangled: 'g_scale' }]);
  const { annotations } = parseAnnotations(['// GLOBAL: gl_00045', 'float g_scale = 0.7f;', ''].join('\n'), FILE);
  const { bindings } = bindAnnotations({ listing, file: FILE, annotations });
  assert.equal(bindings.get('?g_scale@@3MA'), 'gl_00045');
});

// owner (5 bytes), then two funclets in its section; the first funclet calls ?Callee@@YAXXZ.
function inlineCatchCase(firstFunclet, secondFunclet = '__catch$_other$0') {
  const owner = Buffer.from('558bec5dc3', 'hex');
  const funclet = Buffer.from('e800000000c3', 'hex');
  const obj = new CoffObject(buildCoff({
    sections: [{ name: '.text$mn', data: Buffer.concat([owner, funclet, Buffer.from([0xc3])]), relocs: [{ offset: 6, symbolIndex: 4, type: 0x14 }] }],
    symbols: [
      { name: '.text$mn', section: 1, storageClass: 3 },
      { name: '_owner', section: 1, type: 0x20 },
      { name: firstFunclet, section: 1, value: 5, type: 0x20, storageClass: 3 },
      { name: secondFunclet, section: 1, value: 11, type: 0x20, storageClass: 3 },
      { name: '?Callee@@YAXXZ', section: 0, type: 0x20 },
    ],
  }));
  const text = Buffer.alloc(0x200, 0xcc);
  Buffer.concat([owner, funclet]).copy(text);
  text.writeInt32LE(CALLEE_ADDR - (FN_ADDR + 10), 6);
  text[CALLEE_ADDR - FN_ADDR] = 0xc3;
  const pe = new PEImage(buildPe({ sections: [{ name: '.text', rva: 0x1000, data: text }] }));
  const objFns = new Map(obj.functions().map((f) => [f.name, f]));
  const syms = symbols();
  const compare = (origSize) => compareFunction({ fn: withInlineCatches(obj, objFns, objFns.get('_owner'), origSize), addr: FN_ADDR, origSize, pe,
    resolve: (n) => (n === '?Callee@@YAXXZ' ? 'fn_00002' : null), symbols: syms, literalOf: () => null });
  return { objFns, compare };
}

test('an owner whose original extent includes its inline catch funclet is compared with it', () => {
  const { objFns, compare } = inlineCatchCase('__catch$_owner$0');
  const r = compare(11);
  assert.equal(r.status, STATUS.EXACT);
  assert.equal(r.score, 1);
  assert.deepEqual(r.size, { ours: 11, original: 11 });
  // The funclet stays a function of its own.
  assert.equal(objFns.get('_owner').bytes.length, 5);
  assert.equal(objFns.get('__catch$_owner$0').bytes.length, 6);
});

test('inline catch funclets are not absorbed when the original extent does not line up', () => {
  const { compare } = inlineCatchCase('__catch$_owner$0');
  for (const size of [8, 12]) {
    const r = compare(size);
    assert.equal(r.status, STATUS.MISMATCH);
    assert.equal(r.size.ours, 5);
  }
});

test("a following catch funclet of another function is never absorbed", () => {
  const { compare } = inlineCatchCase('__catch$_other$0', '__catch$_owner$0');
  const r = compare(11);
  assert.equal(r.status, STATUS.MISMATCH);
  assert.equal(r.size.ours, 5);
});
