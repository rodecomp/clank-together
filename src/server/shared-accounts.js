// Accounts and credits shared by several sites (server.json: accounts: { file, site }).
//
// One SQLite file, on a volume every site mounts, is the authority for accounts, passwords,
// sessions, API tokens, credits and games. It has its own connection: attaching it to td.sqlite
// would make every write transaction of one site lock the others out, and foreign keys cannot
// cross files. Each site keeps a mirror of users and api_tokens under the same ids, so its
// history joins and references them as before. What an admin or the track record decides about an
// account's work (submit_mode, review_weight, ...) exists only in the site's own rows.
//
// Earnings are booked in the site's ledger and copied from there (credits.js push).

import fs from 'node:fs';
import { Db } from './db.js';

const SCHEMA = `
CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT);
CREATE TABLE IF NOT EXISTS sites (name TEXT PRIMARY KEY, joined_at INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS users (
  id INTEGER PRIMARY KEY,
  name TEXT UNIQUE NOT NULL COLLATE NOCASE,
  password_hash TEXT,
  role TEXT NOT NULL CHECK (role IN ('contributor','reviewer','maintainer','admin')),
  status TEXT NOT NULL CHECK (status IN ('pending','active','revoked')),
  created_at INTEGER NOT NULL,
  approved_by INTEGER,
  approved_at INTEGER,
  revoked_at INTEGER,
  rev INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS users_rev ON users(rev);
CREATE TABLE IF NOT EXISTS api_tokens (
  id INTEGER PRIMARY KEY,
  user_id INTEGER NOT NULL REFERENCES users(id),
  token_hash TEXT UNIQUE NOT NULL,
  label TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  revoked_at INTEGER,
  rev INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS api_tokens_user ON api_tokens(user_id);
CREATE INDEX IF NOT EXISTS api_tokens_rev ON api_tokens(rev);
CREATE TABLE IF NOT EXISTS sessions (
  id INTEGER PRIMARY KEY,
  user_id INTEGER NOT NULL REFERENCES users(id),
  token_hash TEXT UNIQUE NOT NULL,
  created_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL
);
-- site, site_row: the ledger or round row of the site it was copied from; '' for what is booked here.
CREATE TABLE IF NOT EXISTS credit_ledger (
  id INTEGER PRIMARY KEY,
  user_id INTEGER NOT NULL REFERENCES users(id),
  amount INTEGER NOT NULL,
  reason TEXT NOT NULL,
  ref TEXT,
  created_at INTEGER NOT NULL,
  site TEXT NOT NULL DEFAULT '',
  site_row INTEGER,
  UNIQUE (user_id, reason, ref, site)
);
CREATE UNIQUE INDEX IF NOT EXISTS credit_ledger_site ON credit_ledger(site, site_row);
CREATE TABLE IF NOT EXISTS game_rounds (
  id INTEGER PRIMARY KEY,
  user_id INTEGER NOT NULL REFERENCES users(id),
  game TEXT NOT NULL,
  bet INTEGER NOT NULL,
  payout INTEGER NOT NULL,
  detail TEXT,
  created_at INTEGER NOT NULL,
  site TEXT NOT NULL DEFAULT '',
  site_row INTEGER
);
CREATE INDEX IF NOT EXISTS game_rounds_at ON game_rounds(created_at);
CREATE INDEX IF NOT EXISTS game_rounds_user ON game_rounds(user_id);
CREATE UNIQUE INDEX IF NOT EXISTS game_rounds_site ON game_rounds(site, site_row);

-- Every change of an account or token gets the next revision; mirrors fetch what is newer than theirs.
CREATE TABLE IF NOT EXISTS revision (one INTEGER PRIMARY KEY CHECK (one = 1), n INTEGER NOT NULL);
INSERT OR IGNORE INTO revision VALUES (1, 0);
${['users', 'api_tokens'].map((t) => ['INSERT', `UPDATE OF ${t === 'users' ? 'name, role, status, approved_by, approved_at, revoked_at' : 'label, revoked_at'}`].map((when, i) => `
CREATE TRIGGER IF NOT EXISTS ${t}_rev_${i} AFTER ${when} ON ${t} BEGIN
  UPDATE revision SET n = n + 1;
  UPDATE ${t} SET rev = (SELECT n FROM revision) WHERE id = NEW.id;
END;`).join('')).join('')}
`;

export class SharedAccounts extends Db {
  /** `create` only when joining: a missing volume must not look like a site without accounts. */
  constructor({ file, site }, { create = false } = {}) {
    if (!file || !site) throw new Error('server.json: accounts needs "file" and "site"');
    if (!create && !fs.existsSync(file)) throw new Error(`the shared accounts database ${file} does not exist (is its volume mounted?)`);
    super(file);
    this.site = site;
    this.db.exec('PRAGMA journal_mode = WAL; PRAGMA foreign_keys = ON');
    if (create) this.db.exec(SCHEMA);
    else if (!this.get('SELECT 1 FROM sites WHERE name = ?', site)) {
      this.db.close();
      throw new Error(`site "${site}" has not joined the shared accounts: run td-server accounts join`);
    }
  }

  revision() {
    return this.get('SELECT n FROM revision').n;
  }
}

/** Opens the shared accounts named in the config, or null for a site with its own. */
export const openShared = (config) => (config.accounts ? new SharedAccounts(config.accounts) : null);

/**
 * Brings the site's users and api_tokens up to date. `onRevoked(id)` releases what an account
 * held here when it was revoked on another site.
 */
export function pullAccounts(store, shared, onRevoked) {
  if (Number(store.getMeta('accounts_revision') ?? 0) === shared.revision()) return;
  // Read inside the site's write transaction, so an older read never overwrites a newer one.
  store.tx(() => {
    const seen = Number(store.getMeta('accounts_revision') ?? 0);
    const head = shared.revision();
    const users = shared.all('SELECT * FROM users WHERE rev > ? AND rev <= ?', seen, head);
    // Names may have moved between accounts: free them all first.
    for (const u of users) store.run(`UPDATE users SET name = '~' || id WHERE id = ?`, u.id);
    for (const u of users) {
      const was = store.get('SELECT status FROM users WHERE id = ?', u.id)?.status;
      store.run(
        `INSERT INTO users (id, name, role, status, created_at, approved_by, approved_at, revoked_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
         ON CONFLICT(id) DO UPDATE SET name = excluded.name, password_hash = NULL, role = excluded.role, status = excluded.status,
           approved_by = excluded.approved_by, approved_at = excluded.approved_at, revoked_at = excluded.revoked_at`,
        u.id, u.name, u.role, u.status, u.created_at, u.approved_by, u.approved_at, u.revoked_at,
      );
      if (u.status === 'revoked' && was && was !== 'revoked') onRevoked(u.id);
    }
    for (const t of shared.all('SELECT * FROM api_tokens WHERE rev > ? AND rev <= ?', seen, head)) {
      store.run(
        `INSERT INTO api_tokens (id, user_id, token_hash, label, created_at, revoked_at) VALUES (?, ?, ?, ?, ?, ?)
         ON CONFLICT(id) DO UPDATE SET label = excluded.label, revoked_at = excluded.revoked_at`,
        t.id, t.user_id, t.token_hash, t.label, t.created_at, t.revoked_at,
      );
    }
    store.setMeta('accounts_revision', head);
  });
}

// Columns that name an account or a token without a foreign key.
const LOOSE = { users: [['events', 'user_id'], ['users', 'approved_by'], ['tasks', 'preferred_user']] };

/** Every column of the site's database that refers to `target`, its own id included. */
function references(store, target) {
  const out = [[target, 'id'], ...(LOOSE[target] ?? [])];
  for (const { name } of store.all(`SELECT name FROM sqlite_master WHERE type = 'table'`)) {
    for (const f of store.all(`PRAGMA foreign_key_list("${name}")`)) if (f.table === target) out.push([name, f.from]);
    if (target === 'api_tokens' && store.all(`PRAGMA table_info("${name}")`).some((c) => c.name === 'token_id')) out.push([name, 'token_id']);
  }
  return out;
}

function renumber(store, target, ids) {
  const moved = [...ids].filter(([from, to]) => from !== to);
  if (!moved.length) return 0;
  for (const [table, column] of references(store, target)) {
    // Through negative numbers: a new id may still be another row's old one.
    for (const [from, to] of moved) store.run(`UPDATE "${table}" SET "${column}" = ? WHERE "${column}" = ?`, -to, from);
    store.run(`UPDATE "${table}" SET "${column}" = -"${column}" WHERE "${column}" < 0`);
  }
  return moved.length;
}

/**
 * Moves a site's accounts, tokens, sessions, credits and games into the shared database (created
 * by the first site). Accounts are the same when their names are: the shared one keeps its
 * password and role. Ids stay when they are free and are renumbered in the site otherwise.
 * Repeatable; the site's web and worker processes must be stopped.
 */
export function joinAccounts(store, shared) {
  const { site } = shared;
  if (shared.get('SELECT 1 FROM sites WHERE name = ?', site)) throw new Error(`site "${site}" already joined`);
  const users = new Map();
  const tokens = new Map();
  const result = { site, users: 0, matched: 0, tokens: 0, renumbered: 0 };
  const insert = (table, row, cols) => {
    const id = shared.get(`SELECT 1 FROM ${table} WHERE id = ?`, row.id) ? null : row.id;
    return Number(shared.run(`INSERT INTO ${table} (id, ${cols.join(', ')}) VALUES (?${', ?'.repeat(cols.length)})`, id, ...cols.map((c) => row[c])).lastInsertRowid);
  };
  shared.tx(() => {
    if (!shared.get('SELECT 1 FROM sites')) shared.setMeta('auto_approve_accounts', store.getMeta('auto_approve_accounts') ?? 'false');
    for (const u of store.all('SELECT * FROM users ORDER BY id')) {
      const same = shared.get('SELECT id FROM users WHERE name = ?', u.name);
      if (same) result.matched++;
      users.set(u.id, same?.id ?? insert('users', u, ['name', 'password_hash', 'role', 'status', 'created_at', 'approved_at', 'revoked_at']));
      result.users++;
    }
    for (const u of store.all('SELECT id, approved_by FROM users WHERE approved_by IS NOT NULL')) {
      shared.run('UPDATE users SET approved_by = ? WHERE id = ? AND approved_by IS NULL', users.get(u.approved_by) ?? null, users.get(u.id));
    }
    for (const t of store.all('SELECT * FROM api_tokens ORDER BY id')) {
      tokens.set(t.id, insert('api_tokens', { ...t, user_id: users.get(t.user_id) }, ['user_id', 'token_hash', 'label', 'created_at', 'revoked_at']));
      result.tokens++;
    }
    for (const s of store.all('SELECT * FROM sessions')) insert('sessions', { ...s, user_id: users.get(s.user_id) }, ['user_id', 'token_hash', 'created_at', 'expires_at']);
    for (const r of store.all('SELECT * FROM credit_ledger')) {
      shared.run('INSERT INTO credit_ledger (user_id, amount, reason, ref, created_at, site, site_row) VALUES (?, ?, ?, ?, ?, ?, ?)', users.get(r.user_id), r.amount, r.reason, r.ref, r.created_at, site, r.id);
    }
    for (const r of store.all('SELECT * FROM game_rounds')) {
      shared.run('INSERT INTO game_rounds (user_id, game, bet, payout, detail, created_at, site, site_row) VALUES (?, ?, ?, ?, ?, ?, ?, ?)', users.get(r.user_id), r.game, r.bet, r.payout, r.detail, r.created_at, site, r.id);
    }
    // The site's side commits first: if this transaction then fails, nothing was shared and only
    // its numbering changed, consistently.
    store.db.exec('PRAGMA foreign_keys = OFF');
    try {
      store.tx(() => {
        result.renumbered = renumber(store, 'users', users) + renumber(store, 'api_tokens', tokens);
        const broken = result.renumbered ? store.all('PRAGMA foreign_key_check').length : 0;
        if (broken) throw new Error(`renumbering left ${broken} broken references`);
        store.setMeta('accounts_revision', 0);
      });
    } finally {
      store.db.exec('PRAGMA foreign_keys = ON');
    }
    shared.run('INSERT INTO sites (name, joined_at) VALUES (?, ?)', site, Date.now());
  });
  return result;
}
