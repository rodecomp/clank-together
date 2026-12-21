// Which unit's copy of a function the linker keeps. A function defined in a header or a template is
// emitted by every unit that uses it, and those copies differ (inlining depends on the unit); the
// linker keeps the definition from the FIRST object in link order, which is the order of `units`
// in compile.json. unit_defs records the external functions each unit of main defines, so the
// kept copy is known without linking.

/** unit -> position in link order, or null without a build list. */
export function linkOrder(project) {
  const units = project?.compile?.units;
  return units ? new Map(Object.keys(units).map((u, i) => [u, i])) : null;
}

function firstLinked(units, order) {
  let owner = null;
  let at = Infinity;
  for (const u of units) {
    const i = order.get(u);
    if (i !== undefined && i < at) [owner, at] = [u, i];
  }
  return owner;
}

/** The units of a check whose definitions it knows: compiled, and analyzed with their list. */
const definingUnits = (check) => (check?.units ?? []).filter((u) => u.compiled && !u.timedOut && Array.isArray(u.defined));

/** Replaces the definitions of every unit `check` compiled (a check applied to main). */
export function storeUnitDefs(store, check) {
  let changed = false;
  for (const u of definingUnits(check)) {
    const now = new Set(u.defined);
    const strong = new Set(u.strong ?? []);
    const was = store.all('SELECT decorated, strong FROM unit_defs WHERE unit = ?', u.file);
    if (was.length === now.size && was.every((r) => now.has(r.decorated) && !!r.strong === strong.has(r.decorated))) continue;
    store.run('DELETE FROM unit_defs WHERE unit = ?', u.file);
    for (const d of now) store.run('INSERT INTO unit_defs (unit, decorated, strong) VALUES (?, ?, ?)', u.file, d, strong.has(d) ? 1 : 0);
    changed = true;
  }
  if (changed) bumpRevision(store);
}

/**
 * Names the units `check` compiled would define a second time once linked with the rest of main
 * (LNK2005): a name defined outside a COMDAT section in one unit and defined at all in another.
 * Units the check compiled count with what they define now; every other unit with what main
 * recorded; `gone` lists units the change deletes or moves away, which define nothing any more.
 * Returns [{ decorated, units: [{ unit, strong }] }].
 */
export function duplicateDefinitions(store, check, gone = []) {
  const fresh = definingUnits(check);
  if (!fresh.length) return [];
  const freshFiles = new Set([...fresh.map((u) => u.file), ...gone]);
  const here = new Map();
  for (const u of fresh) {
    const strong = new Set(u.strong ?? []);
    for (const d of u.defined) {
      if (!here.has(d)) here.set(d, []);
      here.get(d).push({ unit: u.file, strong: strong.has(d) });
    }
  }
  const out = [];
  for (const [decorated, mine] of here) {
    const stored = store.all('SELECT unit, strong FROM unit_defs WHERE decorated = ?', decorated)
      .filter((r) => !freshFiles.has(r.unit))
      .map((r) => ({ unit: r.unit, strong: !!r.strong }));
    const all = [...mine, ...stored];
    if (all.length > 1 && all.some((d) => d.strong)) out.push({ decorated, units: all });
  }
  return out;
}

/** One line for a batch that would define names twice. */
export function duplicateSummary(duplicates) {
  const first = duplicates[0];
  return `would not link: ${duplicates.length} function(s) defined in more than one unit (LNK2005), e.g. ${first.decorated} in ${first.units.map((d) => d.unit).join(' and ')}; make the definition inline, or declare the specialization where it is used`;
}

/** A unit main deleted defines nothing any more. */
export function dropUnitDefs(store, units) {
  let changed = false;
  for (const u of units) changed = store.run('DELETE FROM unit_defs WHERE unit = ?', u).changes > 0 || changed;
  if (changed) bumpRevision(store);
}

/** A moved unit keeps its definitions under its new path. */
export function moveUnitDefs(store, to, from) {
  if (store.run('UPDATE OR REPLACE unit_defs SET unit = ? WHERE unit = ?', to, from).changes) bumpRevision(store);
}

// Cached symbol snapshots (/api/symbols) carry the linked unit: they depend on this revision.
function bumpRevision(store) {
  store.setMeta('unitDefsRevision', Number(store.getMeta('unitDefsRevision') ?? 0) + 1);
}

/**
 * decorated name -> the unit whose copy the linker keeps (null: unknown). The units `check`
 * compiled count with what they define in it (also before it is stored); the others with what
 * main recorded. Each name is looked up once.
 */
export function linkedOwners(store, project, check = null) {
  const order = linkOrder(project);
  if (!order) return () => null;
  const fresh = new Set();
  const definedHere = new Map();
  for (const u of definingUnits(check)) {
    fresh.add(u.file);
    for (const d of u.defined) {
      if (!definedHere.has(d)) definedHere.set(d, []);
      definedHere.get(d).push(u.file);
    }
  }
  const cache = new Map();
  return (decorated) => {
    if (!decorated) return null;
    let owner = cache.get(decorated);
    if (owner === undefined) {
      const stored = store.all('SELECT unit FROM unit_defs WHERE decorated = ?', decorated).map((r) => r.unit).filter((u) => !fresh.has(u));
      owner = firstLinked([...stored, ...(definedHere.get(decorated) ?? [])], order);
      cache.set(decorated, owner);
    }
    return owner;
  };
}

/**
 * (id, decorated) -> linked unit, for bestResults: a copy without a bound name falls back to the
 * function's recorded decorated name.
 */
export function linkedLookup(store, project, check = null) {
  if (!linkOrder(project)) return () => null;
  const owners = linkedOwners(store, project, check);
  return (id, decorated) => owners(decorated ?? store.get('SELECT decorated FROM symbols WHERE id = ?', id)?.decorated ?? null);
}

/** symbol ID -> linked unit, for every symbol whose decorated name some unit of main defines. */
export function linkedUnits(store, project) {
  const order = linkOrder(project);
  const out = new Map();
  if (!order) return out;
  for (const r of store.all('SELECT s.id, d.unit FROM symbols s JOIN unit_defs d ON d.decorated = s.decorated')) {
    const at = order.get(r.unit);
    if (at === undefined) continue;
    const cur = out.get(r.id);
    if (cur === undefined || at < order.get(cur)) out.set(r.id, r.unit);
  }
  return out;
}
