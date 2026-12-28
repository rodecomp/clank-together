import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { Store } from '../src/server/db.js';
import { Accounts } from '../src/server/accounts.js';
import { Credits } from '../src/server/credits.js';
import { SharedAccounts, joinAccounts } from '../src/server/shared-accounts.js';

const PW = 'correct horse battery';

/** Two sites with their own histories; "sam" exists on both, under different ids. */
async function sites(t) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'td-shared-'));
  const file = path.join(dir, 'accounts.sqlite');
  const open = [];
  t.after(() => {
    for (const s of open) s.db.close();
    fs.rmSync(dir, { recursive: true, force: true });
  });
  const track = (s) => (open.push(s), s);
  const store = (name) => track(new Store(path.join(dir, `${name}.sqlite`)));
  const a = store('a');
  const b = store('b');
  const onA = new Accounts(a);
  const onB = new Accounts(b);
  await onA.createUser('root', 'admin', PW);
  await onA.createUser('sam', 'contributor', PW);
  await onB.createUser('sam', 'admin', 'another password');
  await onB.createUser('zoe', 'contributor', PW);
  const tokens = { a: onA.createApiToken(2, 'a').token, b: onB.createApiToken(1, 'b').token, zoe: onB.createApiToken(2, 'z').token };
  new Credits({ store: a }).grant(2, 100);
  new Credits({ store: b }).grant(1, 7);
  b.run(`INSERT INTO symbols (id, kind, created_by, created_at) VALUES ('fn_1', 'function', 1, 1), ('fn_2', 'function', 2, 1)`);
  b.run(`INSERT INTO tasks (symbol_id, state, lease_user, preferred_user, updated_at) VALUES ('fn_1', 'leased', 1, 2, 1), ('fn_2', 'leased', 2, 1, 1)`);
  b.run(`INSERT INTO region_claims (user_id, kind, key, created_at, expires_at, token_id) VALUES (1, 'unit', 'x', 1, 9e15, 1)`);
  const join = (s, site) => {
    const shared = track(new SharedAccounts({ file, site }, { create: true }));
    const result = joinAccounts(s, shared);
    const accounts = new Accounts(s, shared);
    accounts.pull();
    return { store: s, shared, result, accounts, credits: new Credits({ store: s, shared }) };
  };
  return { dir, file, tokens, a: join(a, 'a'), b: join(b, 'b') };
}

test('joining matches accounts by name and carries every reference to the shared ids', async (t) => {
  const { a, b, tokens } = await sites(t);
  assert.deepEqual([a.result.renumbered, b.result.matched], [0, 1]);
  assert.equal(b.accounts.byName('sam').id, 2);
  const zoe = b.accounts.byName('zoe').id;
  assert.ok(zoe > 2);
  assert.deepEqual(b.store.all('SELECT lease_user, preferred_user FROM tasks ORDER BY id').map((r) => [r.lease_user, r.preferred_user]), [[2, zoe], [zoe, 2]]);
  assert.deepEqual(b.store.all('SELECT created_by AS u FROM symbols ORDER BY id').map((r) => r.u), [2, zoe]);
  const claim = b.store.get('SELECT user_id, token_id FROM region_claims');
  assert.deepEqual([claim.user_id, b.store.get('SELECT label FROM api_tokens WHERE id = ?', claim.token_id).label], [2, 'b']);
  assert.equal(b.store.all('PRAGMA foreign_key_check').length, 0);

  for (const site of [a, b]) {
    for (const [token, name] of [[tokens.a, 'sam'], [tokens.b, 'sam'], [tokens.zoe, 'zoe']]) assert.equal(site.accounts.userByApiToken(token).name, name);
    assert.equal(site.accounts.byName('sam').role, 'contributor', 'the first site decides role and password');
    assert.equal(site.store.get('SELECT COUNT(*) AS n FROM users WHERE password_hash IS NOT NULL').n, 0);
  }
  await b.accounts.login('sam', PW);
  await assert.rejects(b.accounts.login('sam', 'another password'), (e) => e.status === 401);
  assert.throws(() => joinAccounts(b.store, b.shared), /already joined/);
});

test('account changes on one site apply on the other at once, and release what was held there', async (t) => {
  const { a, b, tokens } = await sites(t);
  const { token } = await b.accounts.login('sam', PW);
  assert.equal(a.accounts.userBySession(token).name, 'sam');
  a.accounts.rename('sam', 'swap', 1);
  a.accounts.rename('zoe', 'sam', 1);
  a.accounts.rename('swap', 'zoe', 1);
  assert.equal(b.accounts.userByApiToken(tokens.b).name, 'zoe');
  assert.equal(b.store.get('SELECT name FROM users WHERE id = 2').name, 'zoe');

  a.accounts.revoke('zoe', 1);
  assert.equal(b.accounts.userByApiToken(tokens.b), null);
  assert.equal(b.accounts.userBySession(token), null);
  b.accounts.pull();
  assert.equal(b.store.get('SELECT COUNT(*) AS n FROM tasks WHERE lease_user = 2').n, 0);
  assert.equal(b.store.get('SELECT COUNT(*) AS n FROM region_claims').n, 0);

  await a.accounts.register('newcomer', PW);
  a.accounts.approve('newcomer', 1);
  b.accounts.pull();
  const id = b.accounts.byName('newcomer').id;
  assert.equal(b.store.get('SELECT status FROM users WHERE id = ?', id).status, 'active');
  b.accounts.deleteUser('newcomer', 1);
  a.accounts.pull();
  assert.equal(a.store.get('SELECT status FROM users WHERE id = ?', id).status, 'revoked');
  assert.throws(() => b.accounts.revoke('root', null), /last active admin/);
});

test('credits are one balance: both histories, new earnings of either site, games and the bailout', async (t) => {
  const { a, b } = await sites(t);
  assert.deepEqual([a.credits.balance(2), b.credits.balance(2)], [107, 107]);
  // The same reference on both sites is two different pieces of work.
  for (const s of [a, b]) {
    s.credits.book(2, 10, 'identical', 'attempt:1', s.store);
    s.credits.push();
    s.credits.push();
  }
  assert.deepEqual([a.credits.balance(2), b.credits.balance(2)], [127, 127]);
  const round = b.credits.play(2, 'coinflip', { bet: 100, side: 'heads' });
  assert.equal(a.credits.balance(2), round.balance);
  assert.equal(a.credits.wallet(2).recent.length, 1);
  a.credits.grant(2, -round.balance);
  a.credits.bailout(2);
  b.credits.grant(2, -25);
  assert.throws(() => b.credits.bailout(2), /already taken today/);
});

test('a missing shared database or a site that has not joined is refused', async (t) => {
  const { dir, file } = await sites(t);
  assert.throws(() => new SharedAccounts({ file: path.join(dir, 'absent.sqlite'), site: 'a' }), /does not exist/);
  assert.throws(() => new SharedAccounts({ file, site: 'c' }), /has not joined/);
});
