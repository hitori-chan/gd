package bridge.cxx;

import java.nio.charset.StandardCharsets;
import java.util.*;

import bridge.program.Bytes;
import bridge.program.Names;
import bridge.program.Prog;
import bridge.program.Resolve;

import bridge.cxx.Vtables.Cls;
import bridge.cxx.Vtables.Entry;
import bridge.cxx.Vtables.Vtable;
import ghidra.app.util.PseudoDisassembler;
import ghidra.app.util.demangler.DemangledObject;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSpace;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.Memory;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.reloc.Relocation;
import ghidra.program.model.symbol.Symbol;
import ghidra.program.model.symbol.SymbolIterator;
import ghidra.program.model.symbol.SymbolType;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

/** Reads the classes and vtables Vtables keeps out of the program's data:
 *  typeinfo objects and the vtables pointing at them (Microsoft's:
 *  MsvcRtti), then the vtables only a symbol names. Read-only: nothing is
 *  labeled. */
public final class VtableReader {
    /** No object is larger: sanity. */
    private static final long MAX_OBJECT = 1L << 24;

    private final Program p;
    private final Words ws;
    private final List<Cls> classes = new ArrayList<>();
    private final Set<Address> taken = new HashSet<>(); // address points

    VtableReader(Program p) {
        this.p = p;
        ws = new Words(p);
    }

    /** The classes by name. */
    List<Cls> read(TaskMonitor m) throws CancelledException {
        if (MsvcRtti.applies(p)) fromMsvc(m);
        else fromRtti(m);
        fromSymbols(m);
        classes.sort(Comparator.comparing(Cls::name));
        return classes;
    }

    /** A typeinfo object starts with a pointer to one of these vtables
     *  (+2 words), by mangled name: no base, one base, several. */
    private static final Map<String, String> KINDS = Map.of(
        "_ZTVN10__cxxabiv117__class_type_infoE", "class",
        "_ZTVN10__cxxabiv120__si_class_type_infoE", "si",
        "_ZTVN10__cxxabiv121__vmi_class_type_infoE", "vmi");

    private void fromRtti(TaskMonitor m) throws CancelledException {
        // Typeinfo objects: a slot whose relocation names a typeinfo class's
        // vtable, or (no relocation: linked in) holding its address point.
        Map<Long, String> points = new HashMap<>();
        for (Map.Entry<String, String> k : KINDS.entrySet()) {
            for (String under : new String[] {"", "_"}) { // Mach-O's names have one more
                for (Symbol s : Resolve.symbolsNamed(p, under + k.getKey())) {
                    if (s.getAddress().isMemoryAddress()) points.put(s.getAddress().getOffset() + 2L * ws.w, k.getValue());
                }
            }
        }
        if (points.isEmpty() && Collections.disjoint(ws.relocSym.values(), KINDS.keySet())) unnamed(points, m);
        Map<Address, String> kinds = new TreeMap<>();
        ws.scan(m, (slot, v) -> {
            String sym = ws.relocSym.get(slot);
            String kind = sym != null ? KINDS.get(elf(sym)) : points.get(v);
            if (kind != null) kinds.put(slot, kind);
        });
        Map<Long, String> names = new HashMap<>();
        for (Address t : kinds.keySet()) {
            String n = typeName(t);
            if (n != null) names.put(t.getOffset(), n);
        }
        // Vtables: [offset-to-top][typeinfo][virtual functions…]; the slot
        // holding a typeinfo here, after a small offset-to-top.
        Map<Long, List<Address>> pointsOf = new HashMap<>();
        ws.scan(m, (slot, v) -> {
            if (names.containsKey(v) && vtableAt(names, slot.subtract(ws.w))) {
                pointsOf.computeIfAbsent(v, k -> new ArrayList<>()).add(slot.add(ws.w));
            }
        });
        Places places = new Places(true);
        kinds.forEach((t, kind) -> places.add(new Places.Type(t, names.get(t.getOffset())), places(names, t, kind)));
        pointsOf.keySet().forEach(t -> places.tabled(new Places.Type(ws.addr(t), names.get(t))));
        for (Map.Entry<Address, String> e : kinds.entrySet()) {
            m.checkCancelled();
            String cls = names.get(e.getKey().getOffset());
            if (cls == null) continue;
            Places.Type type = new Places.Type(e.getKey(), cls);
            List<Vtable> vts = new ArrayList<>();
            Address start = null;
            for (Address point : tables(pointsOf.getOrDefault(e.getKey().getOffset(), List.of()))) {
                long off = ws.signed(point.subtract(2L * ws.w));
                Address hdr = point.subtract(2L * ws.w);
                if (off == 0 || start == null) start = hdr;
                Symbol sym = p.getSymbolTable().getPrimarySymbol(start);
                String name = sym != null && vtableSymbol(p, sym) ? Names.qn(sym) : cls + "::vtable";
                Vtable vt = new Vtable(name, cls, start, point, off, off == 0 ? null : places.at(type, -off), entries(names, point));
                vts.add(vt);
                taken.add(point);
            }
            List<String> bases = bases(names, e.getKey(), e.getValue());
            classes.add(new Cls(cls, e.getKey(), bases, first(places.at(type, 0), bases, vts), vts));
        }
    }

    /** `points` that are a vtable's. GCC's handlers name what they catch by
     *  a pointer in `.data` (`DW.ref._ZTI…`), where no vtable is unless a
     *  linker script puts all there: after a zero it reads as one. */
    private List<Address> tables(List<Address> points) {
        List<Address> out = points.stream().filter(a -> !ws.mem.getBlock(a.subtract(ws.w)).getName().equals(".data")).toList();
        return out.isEmpty() ? points : out;
    }

    /** The runtime's own vtables in a program it is linked into, stripped:
     *  the typeinfo of these classes is found by its name's text, and the
     *  vtable by the word that points to that. */
    private void unnamed(Map<Long, String> points, TaskMonitor m) throws CancelledException {
        Map<Long, String> texts = new HashMap<>();
        for (Map.Entry<String, String> k : KINDS.entrySet()) {
            String type = k.getKey().substring("_ZTV".length());
            for (Address at : ws.find(type + "\0", m)) texts.put(at.getOffset(), k.getValue());
        }
        if (texts.isEmpty()) return;
        Map<Long, String> types = new HashMap<>();
        ws.scan(m, (slot, v) -> {
            String kind = texts.get(v);
            if (kind != null) types.put(slot.getOffset() - ws.w, kind);
        });
        ws.scan(m, (slot, v) -> {
            String kind = types.get(v);
            if (kind != null && ws.word(slot.subtract(ws.w)) instanceof Long top && top == 0) points.put(slot.getOffset() + ws.w, kind);
        });
    }

    /** Microsoft's: what a vftable's locator says. */
    private void fromMsvc(TaskMonitor m) throws CancelledException {
        MsvcRtti rtti = new MsvcRtti(p, ws, m);
        Map<Address, List<Vtable>> tables = new HashMap<>();
        for (Map.Entry<Address, MsvcRtti.Locator> e : rtti.tables.entrySet()) {
            m.checkCancelled();
            Address point = e.getKey();
            String cls = rtti.name(e.getValue().type());
            List<Entry> slots = entries(Map.of(), point);
            if (slots.isEmpty()) continue; // a word that happens to point to a locator
            Vtable vt = new Vtable(null, cls, point, point, -e.getValue().offset(), rtti.part(e.getValue()), slots);
            tables.computeIfAbsent(e.getValue().type(), k -> new ArrayList<>())
                .add(new Vtable(cls + "::" + VtableLabels.name(vt), cls, point, point, vt.offset(), vt.base(), slots));
            taken.add(point);
        }
        rtti.bases.forEach((type, bases) -> {
            List<Vtable> vts = tables.getOrDefault(type, List.of());
            classes.add(new Cls(rtti.name(type), type, bases, first(rtti.first(type), bases, vts), vts));
        });
    }

    /** The base whose vtable is the class's own: the one where the object
     *  starts, or the only one, a virtual one say, when it has no other. */
    private static String first(String at0, List<String> bases, List<Vtable> tables) {
        return at0 != null ? at0 : bases.size() == 1 && tables.size() == 1 ? bases.get(0) : null;
    }

    /** Vtables only a symbol names (no RTTI: a kext), each a class of its
     *  own: slots from the address point to the next named object. */
    private void fromSymbols(TaskMonitor m) throws CancelledException {
        List<Symbol> syms = new ArrayList<>();
        boolean msvc = MsvcRtti.applies(p);
        // `vftable' as Ghidra's demangler writes it, with what it is for
        for (String glob : msvc ? new String[] {"vftable", "`vftable'*"} : new String[] {"vtable", "_ZTV*", "__ZTV*"}) {
            for (SymbolIterator it = p.getSymbolTable().getSymbolIterator(glob, true); it.hasNext(); ) syms.add(it.next());
        }
        for (Symbol s : syms) {
            m.checkCancelled();
            Address start = s.getAddress();
            if (!start.isMemoryAddress() || !msvc && !vtableSymbol(p, s)) continue;
            Address point;
            try {
                point = msvc ? start : start.add(2L * ws.w);
            } catch (Exception e) {
                continue;
            }
            if (taken.contains(point) || ws.mem.getBlock(point) == null) continue;
            Long off = msvc ? null : ws.signed(start);
            String name = Names.qn(s);
            String cls = name.replaceFirst(msvc ? "::`?vftable\\b.*" : "::vtable$", "");
            // The runtime's, which every type descriptor points to: Ghidra
            // names it by that.
            if (msvc && cls.equals("type_info")) continue;
            List<Entry> slots = entries(null, point);
            if (slots.isEmpty()) continue; // an import's symbol (another image's vtable), not a table
            Vtable vt = new Vtable(name, cls, start, point, off == null ? 0 : off, null, slots);
            taken.add(point);
            classes.add(new Cls(cls, null, List.of(), null, List.of(vt)));
        }
    }

    /** A mangled name as ELF has it: Mach-O adds an underscore. */
    private static String elf(String mangled) {
        return mangled.startsWith("__Z") ? mangled.substring(1) : mangled;
    }

    private static boolean vtableSymbol(Program p, Symbol s) {
        String alias = Names.mangledAlias(p, s.getAddress());
        return Names.qn(s).endsWith("::vtable") || s.getName().matches("_{1,2}ZTV.*")
            || (alias != null && alias.matches("_{1,2}ZTV.*"));
    }

    /** `at` starts a vtable: offset-to-top there (0, or minus a base's
     *  offset), its typeinfo after. */
    private boolean vtableAt(Map<Long, String> names, Address at) {
        Long ott = ws.signed(at);
        Long ti = ws.word(at.add(ws.w));
        return ott != null && ti != null && ott <= 0 && ott > -MAX_OBJECT && ott % ws.w == 0 && names.containsKey(ti);
    }

    /** The slots from a vtable's address point, until the next vtable or
     *  named object, or a zero word; from RTTI (`names` set) also until a
     *  slot that holds no code. A symbol-named vtable keeps slots that point
     *  outside the program (a prelinked kext's inherited methods are in the
     *  kernel). */
    private List<Entry> entries(Map<Long, String> names, Address point) {
        List<Entry> out = new ArrayList<>();
        MemoryBlock b = ws.mem.getBlock(point);
        for (int i = 0; i < 4096; i++) {
            Address cell;
            try {
                cell = point.add((long) i * ws.w);
            } catch (Exception e) {
                break;
            }
            if (b == null || !b.contains(cell) || cell.add(ws.w - 1).compareTo(b.getEnd()) > 0) break;
            if (i > 0 && (startsObject(cell) || (names != null && vtableAt(names, cell)))) break;
            String sym = ws.relocSym.get(cell);
            if (sym != null) { // an import (__cxa_pure_virtual, a base's method), or in an object file any method
                if (sym.matches("_{1,2}ZT[ISVT].*")) break; // typeinfo, vtable: the next object
                out.add(relocated(p, cell, sym));
                continue;
            }
            Long v = ws.word(cell);
            Address t = v == null || v == 0 ? null : ws.addr(v);
            MemoryBlock tb = t == null ? null : ws.mem.getBlock(t);
            if (tb != null && tb.isExecute()) t = PseudoDisassembler.getNormalizedDisassemblyAddress(p, t); // Thumb's is odd
            // The next one of its group: how far into the object that is; a
            // 32-bit boot ROM's code is up there too.
            if (ws.signed(cell) instanceof Long top && top < 0 && top > -MAX_OBJECT && (t == null || p.getFunctionManager().getFunctionAt(t) == null)) break;
            if (tb != null ? !tb.isExecute() : names != null || t == null) break;
            out.add(new Entry(cell, t, null, null));
        }
        return out;
    }

    /** A cell its relocation fills: the function the symbol names when the
     *  program defines it (an object file relocates every slot), else the
     *  import by name. */
    private static Entry relocated(Program p, Address cell, String sym) {
        Symbol ext = null;
        for (Symbol s : Resolve.symbolsNamed(p, sym)) {
            Function f = p.getFunctionManager().getFunctionAt(s.getAddress());
            if (f != null && !f.isExternal() && !f.isThunk()) return new Entry(cell, f.getEntryPoint(), null, null);
            if (ext == null) ext = s;
        }
        boolean named = ext != null && !Names.looksMangled(ext.getName()); // a Mach-O import's `__Z…` stays mangled
        return new Entry(cell, null, named ? Names.qn(ext) : demangled(p, Mangled.itanium(sym)), sym);
    }

    /** A named object (not a function) starts at `cell`: past the vtable. */
    private boolean startsObject(Address cell) {
        Symbol s = p.getSymbolTable().getPrimarySymbol(cell);
        return s != null && !s.isDynamic() && s.getSymbolType() != SymbolType.FUNCTION;
    }

    /** A typeinfo's bases: one (si) or several (vmi: flags, count, then
     *  {base typeinfo, offset and flags} per base). */
    private List<String> bases(Map<Long, String> names, Address t, String kind) {
        List<String> out = new ArrayList<>();
        Address at = t.add(2L * ws.w);
        if (kind.equals("si")) {
            out.add(baseName(names, at));
        } else if (kind.equals("vmi")) {
            Long count = ws.u32(at.add(4));
            for (int i = 0; count != null && i < Math.min(count, 64); i++) out.add(baseName(names, at.add(8 + 2L * i * ws.w)));
        }
        return out;
    }

    /** The bases of the typeinfo at `t`, and where each starts. */
    private List<Places.Base> places(Map<Long, String> names, Address t, String kind) {
        List<Places.Base> out = new ArrayList<>();
        Address at = t.add(2L * ws.w);
        if (kind.equals("si")) {
            out.add(new Places.Base(type(names, at), 0L));
        } else if (kind.equals("vmi")) {
            Long count = ws.u32(at.add(4));
            for (int i = 0; count != null && i < Math.min(count, 64); i++) {
                Long how = ws.signed(at.add(8 + (2L * i + 1) * ws.w)); // the offset over eight flags, the lowest: virtual
                if (how != null) out.add(new Places.Base(type(names, at.add(8 + 2L * i * ws.w)), (how & 1) == 0 ? how >> 8 : null));
            }
        }
        return out;
    }

    /** The class whose typeinfo `slot` points to; an import's has no address. */
    private Places.Type type(Map<Long, String> names, Address slot) {
        Address t = ws.ptr(slot);
        return new Places.Type(t != null && names.containsKey(t.getOffset()) ? t : null, baseName(names, slot));
    }

    /** The class whose typeinfo `slot` points to: one here, else an
     *  import's (the slot's relocation), else where it points. */
    private String baseName(Map<Long, String> names, Address slot) {
        String sym = ws.relocSym.get(slot);
        if (sym != null) return className(p, elf(sym).startsWith("_ZTI") ? elf(sym) : null, sym);
        Long v = ws.word(slot);
        String n = v == null ? null : names.get(v);
        if (n != null) return n;
        Address t = v == null ? null : ws.addr(v);
        return t == null ? "?" : Names.pointerTarget(p, slot, t);
    }

    /** The class a typeinfo object names: its name pointer's mangled type
     *  name (N3geo4RectE) as "_ZTI…" demangled, less "::typeinfo". */
    private String typeName(Address t) {
        Long at = ws.word(t.add(ws.w));
        // Apple's arm64: the top bit says other images may have the type too.
        Address np = at == null ? null : ws.addr(ws.w == 8 ? at & Long.MAX_VALUE : at);
        if (np == null) return null;
        byte[] buf = new byte[512];
        int n;
        try {
            n = ws.mem.getBytes(np, buf);
        } catch (Exception e) {
            return null;
        }
        int len = 0;
        while (len < n && buf[len] != 0) len++;
        if (len == 0 || len == n) return null;
        String raw = new String(buf, 0, len, StandardCharsets.US_ASCII);
        if (raw.startsWith("*")) raw = raw.substring(1); // local types (GCC)
        if (!raw.matches("[A-Za-z0-9_$.]+")) return null;
        return className(p, "_ZTI" + raw, raw);
    }

    /** "geo::Rect" for "_ZTIN3geo4RectE"; `fallback` when it does not
     *  demangle. */
    private static String className(Program p, String mangled, String fallback) {
        if (mangled == null) return demangled(p, fallback);
        String s = demangled(p, mangled);
        return s.endsWith("::typeinfo") ? s.substring(0, s.length() - "::typeinfo".length()) : fallback;
    }

    /** `mangled` as a qualified name ("Dev::s2", "geo::Rect::typeinfo"),
     *  the form names print in; as it is when it does not demangle. */
    private static String demangled(Program p, String mangled) {
        try {
            DemangledObject d = Names.demangle(p, mangled);
            if (d != null) return Names.qualified(d);
        } catch (Exception ignored) {}
        return mangled;
    }

    /** Pointer-sized words of the program's data blocks, in its byte order,
     *  and the symbol each relocated slot names. */
    public static final class Words {
        final Memory mem;
        final int w;
        final boolean big;
        final AddressSpace space;
        final Map<Address, String> relocSym = new HashMap<>();

        public Words(Program p) {
            mem = p.getMemory();
            w = p.getDefaultPointerSize();
            big = p.getLanguage().isBigEndian();
            space = p.getAddressFactory().getDefaultAddressSpace();
            for (Iterator<Relocation> it = p.getRelocationTable().getRelocations(); it.hasNext(); ) {
                Relocation rel = it.next();
                String s = rel.getSymbolName();
                if (s != null && !s.isEmpty()) relocSym.put(rel.getAddress(), s);
            }
        }

        public Long word(Address a) {
            return read(a, w);
        }

        public Long u32(Address a) {
            return read(a, 4);
        }

        Long signed(Address a) {
            Long v = word(a);
            return v == null ? null : (v << (64 - 8 * w)) >> (64 - 8 * w);
        }

        private Long read(Address a, int n) {
            byte[] b = new byte[n];
            try {
                return mem.getBytes(a, b) == n ? Bytes.rd(b, 0, n, big) : null;
            } catch (Exception e) {
                return null;
            }
        }

        public Address addr(long v) {
            try {
                return space.getAddress(v);
            } catch (Exception e) {
                return null;
            }
        }

        public Address ptr(Address a) {
            Long v = word(a);
            return v == null ? null : addr(v);
        }

        public interface Visit {
            void at(Address slot, long value);
        }

        /** Where `text` is, in any block the program loads. */
        List<Address> find(String text, TaskMonitor m) throws CancelledException {
            List<Address> out = new ArrayList<>();
            byte[] want = text.getBytes(StandardCharsets.US_ASCII), buf = new byte[1 << 20];
            for (MemoryBlock b : mem.getBlocks()) {
                if (!b.isLoaded() || !b.isInitialized() || b.isExternalBlock() || Prog.metaBlock(b) || b.getStart().getAddressSpace() != space) continue;
                for (long off = 0; off + want.length <= b.getSize(); off += buf.length - want.length + 1) {
                    m.checkCancelled();
                    int n;
                    try {
                        n = mem.getBytes(b.getStart().add(off), buf, 0, (int) Math.min(buf.length, b.getSize() - off));
                    } catch (Exception e) {
                        break;
                    }
                    for (int i = 0; i + want.length <= n; i++) {
                        if (buf[i] == want[0] && Arrays.equals(buf, i, i + want.length, want, 0, want.length)) out.add(b.getStart().add(off + i));
                    }
                }
            }
            return out;
        }

        /** Every aligned word of the blocks a vtable or typeinfo lives in:
         *  loaded, initialized, not code, not file metadata. */
        public void scan(TaskMonitor m, Visit v) throws CancelledException {
            for (MemoryBlock b : mem.getBlocks()) {
                if (!b.isLoaded() || !b.isInitialized() || b.isExecute() || b.isExternalBlock() || Prog.metaBlock(b)
                        || b.getStart().getAddressSpace() != space) continue;
                long size = b.getSize();
                long first = (w - b.getStart().getOffset() % w) % w;
                byte[] buf = new byte[(int) Math.min(size, 1 << 20)];
                for (long off = first; off + w <= size; ) {
                    m.checkCancelled();
                    int n = (int) Math.min(buf.length, size - off);
                    n -= n % w;
                    try {
                        if (n <= 0 || mem.getBytes(b.getStart().add(off), buf, 0, n) != n) break;
                    } catch (Exception e) {
                        break;
                    }
                    for (int i = 0; i + w <= n; i += w) v.at(b.getStart().add(off + i), Bytes.rd(buf, i, w, big));
                    off += n;
                }
            }
        }
    }
}
