// The decorated names a rename-only change gives to symbols the database knows under their old
// ones. The database learns names on merge, so without this a check of the change resolves a name
// that moved to another function (two functions trading names) to its previous owner, and does not
// recognize template instances spelled with a renamed type.

const TOKEN = /\/\/[^\n]*|\/\*[\s\S]*?\*\/|"(?:\\.|[^"\\\n])*"|'(?:\\.|[^'\\\n])*'|[A-Za-z_]\w*|\d[\w.]*|::|\S/g;
const ANNOTATION = /^\/\/\s*(FUNCTION|GLOBAL|STRING):\s*(\S+)/;
const IDENT = /^[A-Za-z_]\w*$/;
const TYPE_KEYS = new Set(['struct', 'class', 'union', 'enum']);

/** Tokens without comments, and the annotations by the index of the token they precede. */
function tokenize(text) {
  const tokens = [];
  const annotated = [];
  for (const [t] of text.matchAll(TOKEN)) {
    if (t.startsWith('//') || t.startsWith('/*')) {
      const m = ANNOTATION.exec(t);
      if (m) annotated.push({ id: m[2], data: m[1] !== 'FUNCTION', at: tokens.length });
    } else tokens.push(t);
  }
  return { tokens, annotated };
}

/** Index of the name a definition starting at `at` declares: the identifier before its parameters,
 * or before a variable's extent or initializer. */
function declaredName(tokens, at, data) {
  if (data) {
    for (let i = at + 1; i < tokens.length; i++) {
      if (['[', '=', ';', '{', '('].includes(tokens[i])) return IDENT.test(tokens[i - 1]) ? i - 1 : null;
    }
    return null;
  }
  for (let i = at; i < tokens.length && !['{', '}', ';', '='].includes(tokens[i]); i++) {
    if (tokens[i] === '(') return IDENT.test(tokens[i - 1] ?? '') && tokens[i - 2] !== '~' && tokens[i - 2] !== 'operator' ? i - 1 : null;
  }
  return null;
}

/**
 * @param {Record<string, string|null>} before  the files as main has them
 * @param {Record<string, string|null>} after   the same files as submitted
 * @returns {{definitions: Map<string, [string, string]>, types: Map<string, string>}}
 *          definitions: ID -> [old, new] identifier of an annotated function or variable;
 *          types: old -> new. Only from files whose tokens
 *          differ in nothing but identifiers; a type renamed in two ways is left out.
 */
export function sourceRenames(before, after) {
  const definitions = new Map();
  const types = new Map();
  const ambiguous = new Set();
  for (const [file, text] of Object.entries(after)) {
    if (typeof text !== 'string' || typeof before[file] !== 'string' || before[file] === text) continue;
    const was = tokenize(before[file]);
    const is = tokenize(text);
    if (was.tokens.length !== is.tokens.length) continue;
    if (is.tokens.some((t, i) => t !== was.tokens[i] && !(IDENT.test(t) && IDENT.test(was.tokens[i])))) continue;
    for (let i = 1; i < is.tokens.length; i++) {
      const old = was.tokens[i], now = is.tokens[i];
      const key = is.tokens[i - 1];
      if (old === now || !TYPE_KEYS.has(key) || was.tokens[i - 1] !== key) continue;
      if (types.has(old) && types.get(old) !== now) ambiguous.add(old);
      types.set(old, now);
    }
    const oldAt = new Map(was.annotated.map((a) => [a.id, a.at]));
    for (const { id, data, at } of is.annotated) {
      if (oldAt.get(id) !== at) continue;
      const n = declaredName(is.tokens, at, data);
      if (n !== null && was.tokens[n] !== is.tokens[n]) definitions.set(id, [was.tokens[n], is.tokens[n]]);
    }
  }
  for (const t of ambiguous) types.delete(t);
  return { definitions, types };
}

/** `name` with every renamed type respelled: as a scope (`@Old@`), as a type (`UOld@`, `W4Old@`) or
 * after a special member's code (`??ROld@`, `??_GOld@`). */
function respellTypes(name, types) {
  return name.replace(/[A-Za-z_]\w*(?=@)/g, (run, at) => {
    if (types.has(run)) return types.get(run);
    for (const [old, now] of types) {
      if (!run.endsWith(old)) continue;
      const code = run.slice(0, -old.length);
      if (/^[A-Z0-9_]*(?:[TUV]|W4)$/.test(code) || (name.slice(at - 2, at) === '??' && /^(?:[A-Z]|_[0-9A-Z])$/.test(code))) return code + now;
    }
    return run;
  });
}

/**
 * ID -> decorated name under the change, for the symbols whose name it changes.
 * @param {Map<string, object>} symbols  ID -> symbol, as the database has them
 */
export function renamedSymbols(symbols, { definitions, types }) {
  const out = new Map();
  if (!definitions.size && !types.size) return out;
  // A function's helpers (its handler, local statics, lambdas) nest its whole name in theirs.
  const nested = new Map();
  for (const [id, [old, now]] of definitions) {
    const name = symbols.get(id)?.decorated;
    // A file-local variable is known by its object and name (Dir/Unit.obj|?name@@...).
    const head = name && /^(?:[^|?]*\.obj\|)?\?(?:\?\$)?/.exec(name)?.[0];
    if (head && name.startsWith(`${head}${old}@`)) nested.set(name, `${head}${now}${name.slice(head.length + old.length)}`);
  }
  for (const [id, s] of symbols) {
    if (!s.decorated) continue;
    let name = nested.get(s.decorated);
    if (name === undefined) {
      name = s.decorated;
      // Only the suffixes that start a decorated name can be one of the renamed functions.
      for (let i = name.indexOf('?', 1); nested.size && i > 0; i = name.indexOf('?', i + 1)) {
        const hit = nestedAt(name, i, nested);
        if (hit) {
          name = name.slice(0, i) + nested.get(hit) + name.slice(i + hit.length);
          break;
        }
      }
    }
    if (types.size) name = respellTypes(name, types);
    if (name !== s.decorated) out.set(id, name);
  }
  // A name another symbol keeps, or that two symbols would get, identifies neither.
  for (let dropped = true; dropped;) {
    dropped = false;
    const owners = new Map();
    for (const [id, s] of symbols) {
      const name = out.get(id) ?? s.decorated;
      if (name) owners.set(name, (owners.get(name) ?? 0) + 1);
    }
    for (const [id, name] of out) if (owners.get(name) > 1) dropped = out.delete(id);
  }
  return out;
}

const byLength = new WeakMap();
function nestedAt(name, i, nested) {
  let lengths = byLength.get(nested);
  if (!lengths) byLength.set(nested, (lengths = [...new Set([...nested.keys()].map((n) => n.length))].sort((a, b) => b - a)));
  for (const n of lengths) {
    const part = name.slice(i, i + n);
    if (part.length === n && nested.has(part)) return part;
  }
  return null;
}

/**
 * The renames the compiled code of `check` confirms: some unit uses the new name for that symbol,
 * and none still uses the old one (unless it is another symbol's name now).
 */
export function confirmedRenames(renames, check, symbols) {
  const used = new Map();
  const emitted = new Set();
  for (const u of check.units) {
    for (const [name, id] of u.inputs?.names ?? []) {
      emitted.add(name);
      if (id) used.set(name, id);
    }
    for (const [name, id] of Object.entries(u.bindings ?? {})) used.set(name, id);
  }
  const taken = new Set(renames.values());
  return new Map([...renames].filter(([id, name]) => {
    const old = symbols.get(id)?.decorated;
    return used.get(name) === id && (taken.has(old) || !emitted.has(old));
  }));
}

/** The symbol map as it will be once the change is merged. */
export function withRenames(symbols, renames) {
  if (!renames?.size) return symbols;
  const out = new Map(symbols);
  for (const [id, decorated] of renames) if (out.has(id)) out.set(id, { ...out.get(id), decorated });
  return out;
}
