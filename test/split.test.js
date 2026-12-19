import { test } from 'node:test';
import assert from 'node:assert/strict';
import { functionRegions, withoutFunctions } from '../src/server/split.js';

const file = `#include "a.h"

// FUNCTION: fn_00001
int a() {
  const char* s = "}";
  return 1; // }
}

// FUNCTION: fn_00002
// FUNCTION: fn_00003
int folded() { /* { */ return 2; }

// FUNCTION: fn_00004
int b() {
  return 4;
}
`;

test('function regions run from the annotations to the closing brace', () => {
  const r = functionRegions(file);
  assert.deepEqual([r.get('fn_00001').start, r.get('fn_00001').end], [2, 7]);
  assert.equal(r.get('fn_00002'), r.get('fn_00003'));
  assert.deepEqual([r.get('fn_00004').start, r.get('fn_00004').end], [12, 16]);
});

test('withoutFunctions restores pending functions from the base, or drops new ones', () => {
  const base = file.replace('return 4;', 'return 0; // old');
  const out = withoutFunctions({ 'a.cpp': file }, ['fn_00004'], () => base);
  assert.equal(out['a.cpp'], base);
  const dropped = withoutFunctions({ 'a.cpp': file }, ['fn_00004'], () => null);
  assert.doesNotMatch(dropped['a.cpp'], /int b\(\)/);
  assert.match(dropped['a.cpp'], /int folded\(\)/);
  // One body shared by a pending and a finished function: only the pending annotation goes.
  const kept = withoutFunctions({ 'a.cpp': file }, ['fn_00002'], () => null)['a.cpp'];
  assert.doesNotMatch(kept, /fn_00002/);
  assert.match(kept, /\/\/ FUNCTION: fn_00003\nint folded\(\)/);
});

test('an annotated declaration is a region of its own instead of stopping the split', () => {
  const text = '// STUB: fn_00010\nvoid declared(int a);\n\n// FUNCTION: fn_00011\nint defined() {\n  return 1;\n}\n';
  const r = functionRegions(text);
  assert.deepEqual([r.get('fn_00010').start, r.get('fn_00010').end], [0, 2]);
  assert.deepEqual([r.get('fn_00011').start, r.get('fn_00011').end], [3, 7]);
  const out = withoutFunctions({ 'a.cpp': text }, ['fn_00011'], () => null);
  assert.equal(out['a.cpp'], '// STUB: fn_00010\nvoid declared(int a);\n\n');
});

test('a split restores a pending revision and removes rejected helpers alongside an approved function', () => {
  const base = '// FUNCTION: fn_00001\nint f() { return 1; }\n';
  const helper = '// FUNCTION: fn_00002\nint helper() { return 2; }\n';
  const approved = '// FUNCTION: fn_00003\nint approved() { return 3; }\n';
  const text = helper + base.replace('return 1;', 'return helper();') + approved;
  const out = withoutFunctions({ 'a.cpp': text }, ['fn_00001', 'fn_00002'], () => base);
  assert.equal(out['a.cpp'], base + approved);
});

test('an OFFSET line goes with the annotation it belongs to when a split drops it', () => {
  const text = 'int a() {\n  return 1;\n}\n\n// OFFSET: 0x00D51E60\n// FUNCTION: fn_00002\nint b() {\n  return 2;\n}\n';
  assert.equal(withoutFunctions({ 'a.cpp': text }, ['fn_00002'], () => null)['a.cpp'], 'int a() {\n  return 1;\n}\n\n');
});
