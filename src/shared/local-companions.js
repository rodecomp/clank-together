// A function whose decorated name changes (a named helper rewritten as a lambda, a lambda
// renumbered) keeps its compiler-generated companions: its EH handler, the statics it defines
// with their guards, and their atexit destructors. Their names embed the owner's name, so they
// change with it while the original addresses stay those of the stored symbols. A companion is
// identified by what it is to its owner (role, static name, unit) and by the owner's signature,
// never by the address the original instruction holds; the stored owner name must no longer
// belong to any symbol, so a renamed function only inherits companions nobody else can claim.

const unitSplit = name => {
  const at = name.indexOf('.obj|');
  return at < 0 ? ['', name] : [name.slice(0, at + 4), name.slice(at + 5)];
};

const FORMS = [
  [/^__ehhandler\$(\?.+)$/, () => 'eh', 'global'],
  [/^\?\?__([EF])(\w+)@\?\d+\?(\?.+)@YAXXZ$/, m => `${m[1]}:${m[2]}`, 'function'],
  [/^\?\?__J\?\d+\?(\?.+)@\d+$/, () => 'guard', 'global'],
  [/^\?\$(?:S|TSS)\d+@\?\d+\?(\?.+)@4[HI]A$/, () => 'guard', 'global'],
  [/^\?([A-Za-z_]\w*)@\?\d+\?(\?.+)@4[\w?$@]+$/, m => `static:${m[1]}`, 'global'],
];

/** {role, owner, kind} of a compiler-generated companion name (unit prefix removed), or null. */
export function companionOf(name) {
  for (const [re, role, kind] of FORMS) {
    const m = re.exec(name);
    if (m) return { role: role(m), owner: m[m.length - 1], kind };
  }
  return null;
}

/**
 * What a caller can see of a function: its return and parameter types after the calling
 * convention (`YA` free/static, `QBE` const member, ...). A lambda's call operator and the named
 * function it replaced share it. Null when the encoding is not recognised.
 */
export function signatureOf(owner) {
  let tail = null;
  for (const m of owner.matchAll(/@(?:Y[A-Z]|[A-Z][A-Z]E)(?=[A-Z?$])/g)) tail = owner.slice(m.index + m[0].length);
  return tail && tail.endsWith('Z') && tail.length >= 3 ? tail : null;
}

/**
 * Whether `name` is what the companion stored as `old` is called now: the same role in the same
 * unit, under another owner or scope (its function was split, or got another signature), and
 * `defines` no longer knows the old name; or the same writable static, whose function moved to
 * another unit (constants of two units may be folded into one). The caller proves that both stand
 * for one address.
 */
export function renamedCompanion(old, name, defines) {
  if (!old || old === name) return false;
  const [oldUnit, oldName] = unitSplit(old);
  const [unit, newName] = unitSplit(name);
  const was = companionOf(shallow(oldName)), is = companionOf(shallow(newName));
  if (!was || !is || was.role !== is.role || was.role === 'eh') return false;
  if (oldUnit === unit) return !defines(oldName);
  return !!oldUnit && !!unit && (was.role === 'guard' || newName.endsWith('A')) && untagged(oldName) === untagged(newName);
}

/** A name without the hash of its anonymous namespace, which changes with the unit's path. */
export const untagged = (name) => name.replace(/\?A0x[0-9a-f]{8}@/g, '?A@');

// Scopes past the tenth are numbered with letters (`?L@?`); FORMS knows the digits.
const shallow = (name) => name.replace(/^(\?\?__J|\?[^@?]+@|\?\?__[EF]\w+@)\?[A-P]+@\?/, '$1?1?');

function keyOf(unit, name) {
  const c = companionOf(name);
  const sig = c && signatureOf(c.owner);
  return sig ? { key: `companion:${unit}|${c.role}|${sig}`, owner: c.owner, kind: c.kind } : null;
}

/** Adds the comparison-only key of a stored companion. Ambiguous keys stay unusable. */
export function addCompanionCandidate(index, { decorated, id }) {
  if (!decorated) return;
  const [unit, name] = unitSplit(decorated);
  const k = keyOf(unit, name);
  if (!k) return;
  index.set(k.key, index.has(k.key) && index.get(k.key) !== id ? null : id);
}

/**
 * Returns a companion name -> DB ID fallback for one object: the companion must belong to a
 * function of this object bound to an ID, and the stored companion to an owner name no symbol
 * holds any more. Never persists aliases or looks at the caller's target address.
 */
export function createCompanionLookup({ functions, bindings, symbols, nameIndex }) {
  const cache = new Map();
  function identify(qualified) {
    const [unit, name] = unitSplit(qualified);
    const k = keyOf(unit, name);
    if (!k || !functions.has(k.owner) || !bindings.get(k.owner)) return null;
    const id = nameIndex.get(k.key);
    const target = id && symbols.get(id);
    if (!target || target.kind !== k.kind || target.addr == null || !target.decorated) return null;
    const [oldUnit, oldName] = unitSplit(target.decorated);
    const old = companionOf(oldName);
    if (oldUnit !== unit || !old || old.owner === k.owner || nameIndex.get(old.owner) !== undefined) return null;
    return id;
  }
  return qualified => {
    if (!cache.has(qualified)) cache.set(qualified, identify(qualified));
    return cache.get(qualified);
  };
}
