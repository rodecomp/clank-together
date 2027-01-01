import { test } from 'node:test';
import assert from 'node:assert/strict';
import { parseAnnotations, lintAnnotations, declaredName } from '../src/shared/annotations.js';
import { lintSubmission, lintPreprocessed, normalizeRepoPath, globToRegExp, movedFrom } from '../src/shared/lint.js';

test('annotations bind to the next code line and use stable IDs', () => {
  const src = ['// FUNCTION: fn_00012', '// comment', '', 'void Foo::Bar()', '{', '}', '// GLOBAL: gl_00003', 'static int g_count = 0;', '// SIZE: 0x24', '// VTABLE: vt_00001', 'class Foo {'].join('\n');
  const { annotations, errors } = parseAnnotations(src, 'src/foo.cpp');
  assert.deepEqual(errors, []);
  assert.deepEqual(annotations.map((a) => [a.kind, a.id ?? a.size, a.targetLine]), [['FUNCTION', 'fn_00012', 4], ['GLOBAL', 'gl_00003', 8], ['SIZE', 0x24, 11], ['VTABLE', 'vt_00001', 11]]);
  assert.equal(annotations[1].name, 'g_count');
});

test('addresses in annotations are rejected', () => {
  const { errors } = parseAnnotations('// FUNCTION: GAME 0x401000\nvoid f() {}\n', 'a.cpp');
  assert.equal(errors.length, 1);
  assert.match(errors[0].message, /symbol ID, not an address/);
});

test('wrong prefix and typos are reported', () => {
  assert.equal(parseAnnotations('// GLOBAL: fn_00001\nint x;\n').errors.length, 1);
  assert.equal(parseAnnotations('// Function: fn_00001\nvoid f();\n').errors.length, 1);
  assert.equal(parseAnnotations('// FUNCTION: fn_00001\n').errors.length, 1);
});

test('annotation lint: folded functions allowed, duplicate data warned, unknown IDs and library code rejected', () => {
  const src = '// FUNCTION: fn_00001\nvoid a(){}\n// FUNCTION: fn_00001\nvoid b(){}\n// FUNCTION: fn_00002\nvoid c(){}\n// FUNCTION: fn_00009\nvoid d(){}\n// GLOBAL: gl_00001\nint x;\n// GLOBAL: gl_00001\nint y;\n';
  const { annotations } = parseAnnotations(src, 'x.cpp');
  const syms = new Map([['fn_00001', { kind: 'function' }], ['fn_00002', { kind: 'function', library: true }], ['gl_00001', { kind: 'global' }]]);
  const res = lintAnnotations(annotations, syms);
  const errors = res.filter((e) => e.severity !== 'warning').map((e) => e.message);
  const warnings = res.filter((e) => e.severity === 'warning').map((e) => e.message);
  assert.equal(errors.length, 2);
  assert.ok(errors.some((m) => m.includes('library')));
  assert.ok(errors.some((m) => m.includes('fn_00009')));
  assert.equal(warnings.length, 1);
  assert.match(warnings[0], /gl_00001 is also annotated/);
});

test('annotation details and stacking', () => {
  const { annotations } = parseAnnotations('// FUNCTION: fn_00010 <CAnimKitInst>\n// FUNCTION: fn_00011 <int, float>\ntemplate <class T> void f() {}\n', 'x.h');
  assert.deepEqual(annotations.map((a) => [a.id, a.detail, a.targetLine]), [['fn_00010', '<CAnimKitInst>', 3], ['fn_00011', '<int, float>', 3]]);
});

test('declaredName', () => {
  assert.equal(declaredName('static int g_count = 0;'), 'g_count');
  assert.equal(declaredName('const char* Foo::s_names[4] = {'), 'Foo::s_names');
  assert.equal(declaredName('MyType g_obj;'), 'g_obj');
});

test('repo paths are normalized strictly', () => {
  assert.equal(normalizeRepoPath('src/a.cpp'), 'src/a.cpp');
  for (const bad of ['../x.cpp', '/etc/passwd', 'src/../../x', 'C:/x.cpp', 'src\\a.cpp', 'src/.hidden.cpp', 'src//a.cpp']) assert.equal(normalizeRepoPath(bad), null, bad);
});

test('globs', () => {
  assert.ok(globToRegExp('include/**').test('include/a/b.h'));
  assert.ok(globToRegExp('src/**').test('src/x.cpp'));
  assert.ok(!globToRegExp('src/*.cpp').test('src/a/x.cpp'));
});

const allowed = { allowedPaths: ['src/player.cpp', 'include/**'] };

test('clean submissions pass', () => {
  const errors = lintSubmission({ 'src/player.cpp': '#include "player.h"\n#pragma once\nint f() { return 1; }\n// __asm in a comment is fine\nconst char* s = "__asm";\n' }, allowed);
  assert.deepEqual(errors, []);
});

test('banned constructs and paths are rejected', () => {
  const cases = {
    'inline asm': 'void f() { __asm { int 3 } }',
    'short asm': 'void f() { _asm nop }',
    emit: 'void f() { __emit 0x90; }',
    'pragma comment': '#pragma comment(linker, "/foo")',
    'code_seg': '#pragma code_seg(".text")',
    'unknown pragma': '#pragma bogus',
    'line directive': '#line 1 "x.cpp"',
    naked: '__declspec(naked) void f() {}',
    'naked after another modifier': '__declspec(noinline naked) void f() {}',
    'naked after a modifier with arguments': '__declspec(align(16) naked) void f() {}',
    '_declspec': '_declspec(naked) void f() {}',
    'declspec code_seg': '__declspec(code_seg(".text$x")) int f() { return 1; }',
    'digraph pragma': '%:pragma code_seg(".text")',
    'absolute include': '#include "/etc/passwd"',
    'parent include': '#include "../../secret.h"',
    'macro include': '#include MACRO',
    '__pragma': '__pragma(code_seg(".x")) void f(){}',
  };
  for (const [name, code] of Object.entries(cases)) {
    assert.ok(lintSubmission({ 'src/player.cpp': code }, allowed).length > 0, name);
  }
  assert.ok(lintSubmission({ 'src/other.cpp': 'int x;' }, allowed).length > 0, 'path outside task');
  assert.ok(lintSubmission({ 'src/player.txt': 'int x;' }, { allowedPaths: ['src/**'] }).length > 0, 'extension');
  assert.deepEqual(lintSubmission({ 'src/table.inc': '  {0, 7, 7, 1079},\n' }, { allowedPaths: ['src/**'] }), [], 'an #included table fragment is source');
  assert.ok(lintSubmission({}, allowed).length > 0, 'empty');
});

test('invisible characters a submission adds are rejected, those on main stay', () => {
  for (const ch of ['\uFEFF', '\u200B', '\u202E', '\u2066', '\u00A0', '\u3164', '\u{E0041}', '\x0C']) {
    const errors = lintSubmission({ 'src/player.cpp': `int x;\nint ${ch}y;\n` }, allowed);
    assert.ok(errors.some((e) => /invisible character/.test(e.message) && e.line === 2), JSON.stringify(ch));
  }
  assert.match(lintSubmission({ 'src/player.cpp': '\uFEFF#include <algorithm>\n' }, allowed)[0].message, /U\+FEFF \(byte order mark/);
  assert.deepEqual(lintSubmission({ 'src/player.cpp': 'const char* s = "\uC548\uB155";\n\tint x;\r\n' }, allowed), [], 'Korean text, tab and CRLF are visible');
  const base = '\uFEFF// upstream\nint x;\n';
  assert.deepEqual(lintSubmission({ 'src/player.cpp': base + 'int y;\n' }, { ...allowed, baseText: () => base }), [], 'a BOM main already has');
  assert.equal(lintSubmission({ 'src/player.cpp': base + 'int \u200By;\n' }, { ...allowed, baseText: () => base }).length, 1);
});

// Both compile with the pinned MSVC and reached the compiler unseen: the apostrophes of two numbers
// read as one character literal, and the quote inside a raw string as its end, with the banned
// code between them taken for literal text. The /P output keeps both spellings, so the second
// lint was blind to them too.
test('digit separators and raw strings do not hide the code after them', () => {
  const hidden = {
    'digit separators': "int f(int x) { int a = 0'0; __asm { mov eax, 0x1234 } int b = 0'0; return a + b + x; }",
    'hex and binary separators': "int a = 0xFF'FF; __asm nop; int b = 0b1'0;",
    'raw string': 'const char* g = R"(")"; __declspec(naked) void f() { __asm _emit 0x90 __asm ret }  //"',
    'raw string with a delimiter': 'const char* g = u8R"x(a)" b)x"; void f() { __asm nop } const char* h = "";',
    'raw string over several lines': 'const char* g = R"(\n"\n)"; void f() { __asm nop } //"',
  };
  for (const [name, code] of Object.entries(hidden)) {
    assert.ok(lintSubmission({ 'src/player.cpp': code }, allowed).some((e) => /inline assembly/.test(e.message)), name);
    const pre = ['#line 1 "z:\\\\job\\\\src\\\\player.cpp"', code.replace(/\s*\/\/"$/, '')].join('\n');
    assert.ok(lintPreprocessed(pre, (f) => f.includes('/src/')).some((e) => /inline assembly/.test(e.message)), `${name}, after preprocessing`);
  }
  const clean = [
    "int big = 1'000'000; char q = '\\''; wchar_t w = L'x'; char8_t c = u8'a'; int hex = 0xDEAD'BEEF;",
    'const char* a = R"(__asm "quoted" )"; const wchar_t* b = LR"x()" __asm)x";',
    'const char* c = "__asm"; double d = 1.5e+3; float e = .5f;',
  ].join('\n');
  assert.deepEqual(lintSubmission({ 'src/player.cpp': clean }, allowed), []);
  // Lines after a raw string that spans several keep their numbers.
  const [e] = lintSubmission({ 'src/player.cpp': 'const char* g = R"(\n\n)";\nvoid f() { __asm nop }\n' }, allowed);
  assert.equal(e.line, 4);
});

test('large numeric initializers are rejected', () => {
  const blob = 'unsigned char code[] = {' + Array.from({ length: 300 }, (_, i) => `0x${(i & 0xff).toString(16)}`).join(',') + '};';
  assert.ok(lintSubmission({ 'src/player.cpp': blob }, allowed).some((e) => e.message.includes('initializer')));
});

test('single files have no size limit; only what a submission adds beyond main counts', () => {
  const big = (kb) => 'int x;\n'.repeat(Math.ceil((kb * 1024) / 7));
  const tooLarge = (files, sizes) => lintSubmission(files, { ...allowed, baseSize: (f) => sizes[f] ?? null }).filter((e) => /too large/.test(e.message));
  assert.equal(tooLarge({ 'src/unit.cpp': big(300) }, {}).length, 0, 'a new 300 KB file');
  assert.equal(tooLarge({ 'src/unit.cpp': big(1000) }, { 'src/unit.cpp': 800 * 1024 }).length, 0, 'grows by 200 KB');
  assert.equal(tooLarge({ 'src/unit.cpp': big(1300) }, { 'src/unit.cpp': 200 * 1024 }).length, 1, 'adds more than maxTotalBytes');
  assert.equal(tooLarge({ 'src/unit.cpp': big(800), 'src/player.cpp': big(500) }, { 'src/unit.cpp': 800 * 1024, 'src/player.cpp': 500 * 1024 }).length, 0, 'two big files count only what they add');
});

test('a moved file counts against the file it replaces, not as new bytes', () => {
  const big = (kb) => 'int x;\n'.repeat(Math.ceil((kb * 1024) / 7));
  const opts = (sizes) => ({ ...allowed, allowDeletions: true, trackedPaths: Object.keys(sizes), baseSize: (f) => sizes[f] ?? null });
  const tooLarge = (files, sizes) => lintSubmission(files, opts(sizes)).filter((e) => /too large/.test(e.message));
  assert.equal(tooLarge({ 'src/a/unit.cpp': big(1300), 'src/unit.cpp': null }, { 'src/unit.cpp': 1300 * 1024 }).length, 0, 'moved, same size');
  assert.equal(tooLarge({ 'src/a/unit.cpp': big(1300), 'src/other.cpp': null }, { 'src/other.cpp': 1300 * 1024 }).length, 1, 'a different name is new code');
  assert.equal(tooLarge({ 'src/a/unit.cpp': big(1300), 'src/b/unit.cpp': null, 'src/c/unit.cpp': null }, { 'src/b/unit.cpp': 1300 * 1024, 'src/c/unit.cpp': 1300 * 1024 }).length, 1, 'ambiguous source counts as new');
});

test('movedFrom pairs an added file with the one deletion of the same name', () => {
  const isNew = (f) => !['src/u.cpp', 'src/b/v.h', 'src/c/v.h', 'src/keep.cpp'].includes(f);
  const files = { 'src/a/u.cpp': 'x', 'src/u.cpp': null, 'src/a/v.h': 'x', 'src/b/v.h': null, 'src/c/v.h': null, 'src/keep.cpp': 'x', 'src/a/w.cpp': 'x' };
  assert.deepEqual([...movedFrom(files, isNew)], [['src/a/u.cpp', 'src/u.cpp']]);
});

test('preprocessed output catches asm hidden behind macros, ignoring compiler headers', () => {
  const pre = ['#line 1 "C:\\\\vc\\\\include\\\\intrin.h"', 'void sys() { __asm int 3 }', '#line 1 "z:\\\\job\\\\src\\\\player.cpp"', 'void f() { __asm { nop } }'].join('\n');
  const errors = lintPreprocessed(pre, (f) => f.includes('/src/'));
  assert.equal(errors.length, 1);
  assert.match(errors[0].message, /inline assembly/);
  assert.match(errors[0].file, /player\.cpp/);
});

test('the UCRT _malloca expansion passes; other __pragma in project code does not', () => {
  const malloca = '__pragma(warning(suppress: 6255 6386)) (_MallocaComputeSize(n) != 0 ? 0 : 0)';
  const pre = (code) => ['#line 1 "z:\\\\job\\\\src\\\\player.cpp"', `void f(unsigned n) { void* p = ${code}; }`].join('\n');
  assert.deepEqual(lintPreprocessed(pre(malloca), (f) => f.includes('/src/')), []);
  assert.ok(lintPreprocessed(pre('__pragma(code_seg(".x")) 0'), (f) => f.includes('/src/')).some((e) => /__pragma/.test(e.message)));
  assert.ok(lintPreprocessed(pre(`${malloca} + __pragma(warning(disable: 4996)) 0`), (f) => f.includes('/src/')).some((e) => /__pragma/.test(e.message)));
  assert.ok(lintSubmission({ 'src/player.cpp': `void f(unsigned n) { void* p = ${malloca}; }` }, allowed).some((e) => /__pragma/.test(e.message)), 'written by hand in the source');
});

test('new placeholder paths are rejected; ones main tracks can still be edited and deleted', () => {
  const opts = { allowedPaths: ['src/**'] };
  for (const file of ['src/Unplaced/Foo.cpp', 'src/unplaced.cpp', 'src/net/Range_422566.cpp', 'src/net/Range_422566.h', 'src/range_0x422566_0x422989.cpp', 'src/Linkage/src/Range_422566.cpp.h']) {
    const errors = lintSubmission({ [file]: 'int x;\n' }, opts);
    assert.equal(errors.length, 1, file);
    assert.match(errors[0].message, /placeholder path/, file);
  }
  for (const file of ['src/Range.cpp', 'src/Range_Check.cpp', 'src/Range_facade.cpp', 'src/Range_10.cpp', 'src/UnplacedItem.cpp', 'src/IpRange_422566.cpp']) {
    assert.deepEqual(lintSubmission({ [file]: 'int x;\n' }, opts), [], file);
  }
  const old = 'src/Unplaced/Range_422566.cpp';
  const tracked = { ...opts, trackedPaths: [old], allowDeletions: true };
  assert.deepEqual(lintSubmission({ [old]: 'int x;\n' }, tracked), []);
  assert.deepEqual(lintSubmission({ [old]: null }, tracked), []);
});

test('paths that differ from main or each other only by letter case are rejected', () => {
  const opts = { allowedPaths: ['src/**'], trackedPaths: ['src/Utility/MD5.cpp', 'src/Utility/MD5.h'] };
  const clash = lintSubmission({ 'src/Utility/Md5.cpp': 'int x;\n' }, opts);
  assert.equal(clash.length, 1);
  assert.match(clash[0].message, /only by letter case from src\/Utility\/MD5\.cpp/);
  assert.deepEqual(lintSubmission({ 'src/Utility/MD5.cpp': 'int x;\n' }, opts), [], 'the tracked spelling itself is fine');
  assert.deepEqual(lintSubmission({ 'src/Utility/Md5State.cpp': 'int x;\n' }, opts), [], 'a distinct name is fine');
  const twins = lintSubmission({ 'src/a/Foo.cpp': 'int x;\n', 'src/a/foo.cpp': 'int y;\n' }, { allowedPaths: ['src/**'] });
  assert.equal(twins.length, 1);
  assert.match(twins[0].message, /in the same submission/);
});

test('a large table main already holds does not block editing other code in the file', () => {
  const table = `static const unsigned t[300] = { ${Array.from({ length: 300 }, (_, i) => i).join(', ')} };`;
  const base = `${table}\nint f() { return 1; }\n`;
  const big = (errs) => errs.some((e) => /initializer with/.test(e.message));
  const opts = { allowedPaths: ['src/**'], baseText: () => base };
  assert.ok(!big(lintSubmission({ 'src/a.cpp': base.replace('return 1', 'return 2') }, opts)), 'unchanged table passes');
  assert.ok(big(lintSubmission({ 'src/a.cpp': base.replace('299 }', '299, 7 }') }, opts)), 'a changed table is checked');
  assert.ok(big(lintSubmission({ 'src/a.cpp': base + table.replace('t[300]', 'u[300]').replace('0, 1,', '9, 1,') }, opts)), 'a new table is checked');
  assert.ok(big(lintSubmission({ 'src/b.cpp': base }, { ...opts, baseText: () => null })), 'a new file is checked');
});

test('allowedAsm exempts exactly the approved __asm blocks, in source and preprocessed output', () => {
  const allowedAsm = [['fld value', 'fsqrt', 'fstp value']];
  const ok = 'float f(float value) {\n  __asm {\n    fld   value\n    fsqrt\n    fstp value\n  }\n  return value;\n}\n';
  const asmErrors = (src, opts) => lintSubmission({ 'src/player.cpp': src }, { ...allowed, ...opts }).filter((e) => /inline assembly/.test(e.message));
  assert.deepEqual(asmErrors(ok, { allowedAsm }), []);
  assert.equal(asmErrors(ok, {}).length, 1, 'no allow-list: still banned');
  assert.equal(asmErrors(ok.replace('fsqrt', 'fsqrt\n    int 3'), { allowedAsm }).length, 1, 'an extra instruction');
  assert.equal(asmErrors(ok.replace('fsqrt', 'fsqrt ; x'), { allowedAsm }).length, 1, 'an asm comment');
  assert.equal(asmErrors('void f(float value) { __asm fld value }', { allowedAsm }).length, 1, 'single-line form');
  assert.equal(asmErrors(ok + 'void g() { __asm { int 3 } }\n', { allowedAsm }).length, 1, 'another block in the same file');
  const pre = `#line 1 "c:/r/src/a.cpp"\n${ok}`;
  assert.deepEqual(lintPreprocessed(pre, () => true, allowedAsm), []);
  assert.equal(lintPreprocessed(pre, () => true).length, 1);
});
