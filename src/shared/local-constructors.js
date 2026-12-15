import { addLocalVtableCandidate } from './local-vtables.js';
import { addLocalDataCandidate } from './local-data.js';
import { addCompanionCandidate } from './local-companions.js';

// Anonymous namespace tags change across MSVC builds. This index finds candidates,
// never bindings: two units may use the same class name for entirely different types.
const constructorTag = name => name.startsWith('??0') && name.endsWith('QAE@XZ') && /\?A0x[\da-f]{8}@/.test(name);
const candidateKey = name => `local-ctor:${name.replace(/\?A0x[\da-f]{8}@/g, '?A@')}`;

export function decoratedNameIndex(rows) {
  const names = new Map();
  for (const { decorated: name, id, kind, name: originalName } of rows) {
    if (!name && kind === 'vtable' && originalName?.startsWith('??_7') && !originalName.includes('?A0x')) {
      const k = `public-vtable:${originalName}`;
      names.set(k, names.has(k) ? null : id);
    }
    if (!name) continue;
    names.set(name, id);
    addLocalVtableCandidate(names, name, id);
    addLocalDataCandidate(names, { decorated: name, id });
    addCompanionCandidate(names, { decorated: name, id });
    if (!constructorTag(name)) continue;
    const key = candidateKey(name);
    names.set(key, names.has(key) ? null : id);
  }
  return names;
}

// Prove the candidate belongs to this object: the constructor installs its own
// vptr, and the original vtable dispatches to a locally annotated virtual method.
// Do not export the alias or teach the database a transient namespace hash.
export function localConstructorLookup(obj, functions, pe, symbols, names, bindings) {
  const cache = new Map();
  function identify(name) {
    const fn = functions.get(name);
    if (!fn?.isStatic) return null;
    const id = names.get(candidateKey(name));
    const target = id && symbols.get(id);
    if (!target?.addr || target.size !== fn.bytes.length || !pe.isCode(target.addr)) return null;
    const cls = name.slice(3, -6);
    const vptr = fn.relocs.find(r => r.symbol?.name === `??_7${cls}6B@` && r.kind === 'abs' && r.offset >= 2 &&
      fn.bytes.readUInt16LE(r.offset - 2) === 0x01c7 && fn.bytes.readUInt32LE(r.offset) === 0);
    if (!vptr) return null;
    const table = obj.section(vptr.symbol.section);
    if (!table?.isComdat || table.isCode) return null;
    const slot = vptr.symbol.value;
    const pointer = at => pe.baseRelocations().has(at) || (pe.relocsStripped && !pe.baseRelocations().size);
    try {
      const body = pe.read(target.addr, target.size);
      let pos = 0;
      for (const r of fn.relocs) {
        if (r.width !== 4 || r.offset < pos || r.offset + 4 > body.length || !body.subarray(pos, r.offset).equals(fn.bytes.subarray(pos, r.offset))) return null;
        pos = r.offset + 4;
      }
      if (!body.subarray(pos).equals(fn.bytes.subarray(pos)) || !pointer(target.addr + vptr.offset)) return null;
      const va = body.readUInt32LE(vptr.offset);
      // Some linked images mark .rdata writable. The slot contents, not its page
      // protection, identify the class; never take a slot from code or zero-fill.
      if (!pe.inFile(va) || pe.isCode(va)) return null;
      let anchored = false;
      for (const r of table.relocs) {
        if (r.offset < slot) continue; // RTTI precedes the address point.
        const method = obj.symbols[r.symbolIndex]?.name;
        if (!method?.startsWith('?') || !method.includes(`@${cls}`) || !functions.has(method)) continue;
        const binding = bindings.get(method);
        if (!binding) continue;
        const at = va + r.offset - slot;
        if (!pe.inFile(at + 3) || pe.sectionForVa(at + 3) !== pe.sectionForVa(va)) return null;
        if (r.type !== 6 || r.offset + 4 > table.data.length || table.data.readUInt32LE(r.offset) !== 0 || !pointer(at) ||
            symbols.get(binding)?.addr !== pe.readU32(at)) return null;
        anchored = true;
      }
      return anchored ? id : null;
    } catch { return null; } // Candidate is not backed by readable original bytes.
  }
  return name => {
    if (obj.is64 || pe.is64 || !constructorTag(name)) return null;
    if (!cache.has(name)) cache.set(name, identify(name));
    return cache.get(name);
  };
}
