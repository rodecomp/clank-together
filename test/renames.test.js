import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { sourceRenames, renamedSymbols, confirmedRenames, withRenames } from '../src/shared/renames.js';

const symbols = (names) => new Map(Object.entries(names).map(([id, decorated]) => [id, { id, kind: 'function', decorated }]));
const renamed = (names, before, after) => Object.fromEntries(renamedSymbols(symbols(names), sourceRenames({ 'src/a.cpp': before }, { 'src/a.cpp': after })));

test('two functions trading names each get the other name, also in the names of their helpers', () => {
  const source = (a, b) => `// OFFSET: 0x1\n// FUNCTION: fn_1\nvoid C::${a}(int x)\n{\n  ${b}(x);\n}\n// FUNCTION: fn_2\nvoid C::${b}(int x) { }\n`;
  assert.deepEqual(renamed({
    fn_1: '?Enc@C@@QAEXH@Z', fn_2: '?Dec@C@@QAEXH@Z', gl_1: '__ehhandler$?Enc@C@@QAEXH@Z', gl_2: '?table@?1??Dec@C@@QAEXH@Z@4HA', fn_3: '?Enc@Other@@QAEXH@Z',
  }, source('Enc', 'Dec'), source('Dec', 'Enc')), {
    fn_1: '?Dec@C@@QAEXH@Z', fn_2: '?Enc@C@@QAEXH@Z', gl_1: '__ehhandler$?Dec@C@@QAEXH@Z', gl_2: '?table@?1??Enc@C@@QAEXH@Z@4HA',
  });
});

test('a renamed type is respelled in template instances and members, not inside longer names', () => {
  const source = (t) => `struct ${t} { int a; };\nstd::vector<${t}> list;\n`;
  assert.deepEqual(renamed({
    fn_1: '?_Destroy@?$vector@URec@@V?$allocator@URec@@@std@@@std@@IAEXPAURec@@0@Z', fn_2: '??0Rec@@QAE@XZ', fn_3: '?Load@Rec@@QAEXXZ', fn_4: '?Load@MyRec@@QAEXABUMyRec@@@Z', fn_5: '??RRec@@QBE_NHH@Z',
  }, source('Rec'), source('Goal')), {
    fn_1: '?_Destroy@?$vector@UGoal@@V?$allocator@UGoal@@@std@@@std@@IAEXPAUGoal@@0@Z', fn_2: '??0Goal@@QAE@XZ', fn_3: '?Load@Goal@@QAEXXZ', fn_5: '??RGoal@@QBE_NHH@Z',
  });
});

test('an annotated variable gets its new name, also one known by its object', () => {
  const source = (a, b) => `// STRING: st_1\nchar ${a}[256];\n// GLOBAL: gl_1\nstatic const std::string ${b} = "<NR>";\n`;
  assert.deepEqual(renamed({ st_1: '?g_a@@3PADA', gl_1: 'src/a.obj|?g_b@@3HA' }, source('g_a', 'g_b'), source('g_x', 'g_y')), { st_1: '?g_x@@3PADA', gl_1: 'src/a.obj|?g_y@@3HA' });
});

test('a file that changes more than identifiers renames nothing', () => {
  const before = '// FUNCTION: fn_1\nvoid A() { x = 1; }\n';
  assert.deepEqual(renamed({ fn_1: '?A@@YAXXZ' }, before, '// FUNCTION: fn_1\nvoid B() { x = 2; }\n'), {});
  assert.deepEqual(renamed({ fn_1: '?A@@YAXXZ' }, before, '// FUNCTION: fn_1\nvoid B() { x = 1; y(); }\n'), {});
  assert.deepEqual(renamed({ fn_1: '?A@@YAXXZ' }, before, before.replace('A()', 'B()')), { fn_1: '?B@@YAXXZ' });
});

test('a name another symbol keeps is not given away', () => {
  const before = '// FUNCTION: fn_1\nvoid A() { }\n';
  assert.deepEqual(renamed({ fn_1: '?A@@YAXXZ', fn_2: '?B@@YAXXZ' }, before, before.replace('A()', 'B()')), {});
});

test('only names the compiled code uses are learned', () => {
  const s = symbols({ fn_1: '?A@@YAXXZ', fn_2: '?B@@YAXXZ', fn_3: '?C@@YAXXZ', fn_4: '?E@@YAXXZ' });
  const renames = new Map([['fn_1', '?B@@YAXXZ'], ['fn_2', '?A@@YAXXZ'], ['fn_3', '?D@@YAXXZ'], ['fn_4', '?F@@YAXXZ']]);
  const check = { units: [{ inputs: { names: [['?A@@YAXXZ', 'fn_2'], ['?F@@YAXXZ', 'fn_4'], ['?E@@YAXXZ', null]] }, bindings: { '?B@@YAXXZ': 'fn_1' } }] };
  assert.deepEqual([...confirmedRenames(renames, check, s).keys()], ['fn_1', 'fn_2']);
});

test('withRenames leaves the database map untouched', () => {
  const s = symbols({ fn_1: '?A@@YAXXZ' });
  assert.equal(withRenames(s, new Map([['fn_1', '?B@@YAXXZ']])).get('fn_1').decorated, '?B@@YAXXZ');
  assert.equal(s.get('fn_1').decorated, '?A@@YAXXZ');
});

test('td config <key> shows the value and keeps it', (t) => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'td-config-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  fs.mkdirSync(path.join(dir, '.td'));
  const file = path.join(dir, '.td', 'config.json');
  fs.writeFileSync(file, JSON.stringify({ server: 'http://127.0.0.1:9', token: null }));
  const td = (...args) => execFileSync(process.execPath, [path.resolve('src/client/cli.js'), 'config', ...args], { cwd: dir, encoding: 'utf8', env: { ...process.env, TD_NO_UPDATE: '1' } });
  assert.match(td('server'), /server = http:\/\/127\.0\.0\.1:9/);
  assert.equal(JSON.parse(fs.readFileSync(file, 'utf8')).server, 'http://127.0.0.1:9');
  td('server', 'http://127.0.0.1:8');
  assert.equal(JSON.parse(fs.readFileSync(file, 'utf8')).server, 'http://127.0.0.1:8');
});
