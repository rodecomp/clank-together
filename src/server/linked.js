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
    storeUnitNeeds(store, u);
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

function storeUnitNeeds(store, u) {
  if (!Array.isArray(u.needed)) return; // a result saved before needs were recorded
  const now = new Set(u.needed);
  const was = store.all('SELECT decorated FROM unit_needs WHERE unit = ?', u.file);
  if (was.length === now.size && was.every((r) => now.has(r.decorated))) return;
  store.run('DELETE FROM unit_needs WHERE unit = ?', u.file);
  for (const d of now) store.run('INSERT INTO unit_needs (unit, decorated) VALUES (?, ?)', u.file, d);
}

// Set by a full rebuild that compiled every unit: from then on unit_defs and unit_needs cover all of main.
const COMPLETE = 'unitNeedsComplete';

export function markLinkRecordsComplete(store, complete) {
  store.setMeta(COMPLETE, complete ? 1 : 0);
}

// Class templates the C++ runtime library itself defines (streams and locale facets).
const LIBRARY_TEMPLATE = /@\?\$(?:basic_(?:ios|istream|ostream|iostream|streambuf|filebuf)|ctype|codecvt|collate|numpunct|num_get|num_put)@/;
const isTemplate = (name) => /^\?(?:\?\$|[^@]*@\?\$|\?.\?\$|\?_.\?\$)/.test(name);

/**
 * Functions the change leaves undefined although some unit uses them (LNK2019): one that main
 * defined only in units the change recompiles or removes (`gone`), typically because a prelude
 * turned the last instantiation into `extern template`; and, once a full rebuild recorded all of
 * main, a template function no unit of main used or defined before. Names main already leaves
 * undefined (libraries, or a break of its own) are not this change's.
 * Returns [{ decorated, units: [unit] }], the units that use the name.
 */
export function missingDefinitions(store, check, gone = []) {
  const fresh = definingUnits(check);
  const replaced = new Set([...fresh.map((u) => u.file), ...gone]);
  const defined = new Set(fresh.flatMap((u) => u.defined));
  const withNeeds = fresh.filter((u) => Array.isArray(u.needed));
  const needsReplaced = new Set([...withNeeds.map((u) => u.file), ...gone]);
  const usedHere = new Map();
  for (const u of withNeeds) {
    for (const d of u.needed) {
      if (!usedHere.has(d)) usedHere.set(d, []);
      usedHere.get(d).push(u.file);
    }
  }
  const definedElsewhere = (d) => store.all('SELECT unit FROM unit_defs WHERE decorated = ?', d).some((r) => !replaced.has(r.unit));
  const usedOnMain = (d) => store.all('SELECT unit FROM unit_needs WHERE decorated = ?', d).map((r) => r.unit);

  const candidates = new Set();
  for (const unit of replaced) {
    for (const { decorated } of store.all('SELECT decorated FROM unit_defs WHERE unit = ?', unit)) if (!defined.has(decorated)) candidates.add(decorated);
  }
  if (Number(store.getMeta(COMPLETE) ?? 0) === 1) {
    for (const d of usedHere.keys()) if (isTemplate(d) && !defined.has(d) && !usedOnMain(d).length) candidates.add(d);
  }
  const out = [];
  for (const decorated of candidates) {
    if (LIBRARY_TEMPLATE.test(decorated) || definedElsewhere(decorated)) continue;
    const units = [...(usedHere.get(decorated) ?? []), ...usedOnMain(decorated).filter((u) => !needsReplaced.has(u))];
    if (units.length) out.push({ decorated, units });
  }
  return out;
}

/** One line for a batch that would leave used functions undefined. */
export function missingSummary(missing) {
  const first = missing[0];
  return `would not link: ${missing.length} function(s) used but defined in no unit (LNK2019), e.g. ${first.decorated} used by ${first.units.slice(0, 3).join(' and ')}; an extern template declaration needs an explicit instantiation (template ...;) in another unit, and a specialization other units use must not be inline or constexpr`;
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
  for (const u of units) {
    changed = store.run('DELETE FROM unit_defs WHERE unit = ?', u).changes > 0 || changed;
    store.run('DELETE FROM unit_needs WHERE unit = ?', u);
  }
  if (changed) bumpRevision(store);
}

/** A moved unit keeps its definitions under its new path. */
export function moveUnitDefs(store, to, from) {
  store.run('UPDATE OR REPLACE unit_needs SET unit = ? WHERE unit = ?', to, from);
  if (store.run('UPDATE OR REPLACE unit_defs SET unit = ? WHERE unit = ?', to, from).changes) bumpRevision(store);
}

// Cached symbol snapshots (/api/symbols) carry the linked unit: they depend on this revision.
function bumpRevision(store) {
  store.setMeta('unitDefsRevision', Number(store.getMeta('unitDefsRevision') ?? 0) + 1);
}

/**
 * decorated name -> the unit whose copy the linker keeps (null: unknown). The units `check`
 * compiled count with what they define in it (also before it is stored); the others with what
 * main recorded. `gone` lists units the change deletes, which define nothing any more. Each name
 * is looked up once.
 */
export function linkedOwners(store, project, check = null, gone = []) {
  const order = linkOrder(project);
  if (!order) return () => null;
  const fresh = new Set(gone);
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
export function linkedLookup(store, project, check = null, gone = []) {
  if (!linkOrder(project)) return () => null;
  const owners = linkedOwners(store, project, check, gone);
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
