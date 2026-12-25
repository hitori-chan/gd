package bridge.cxx;

import java.nio.charset.StandardCharsets;
import java.util.*;

import bridge.cxx.VtableReader.Words;

import ghidra.app.util.demangler.DemangledDataType;
import ghidra.app.util.demangler.DemangledException;
import ghidra.app.util.demangler.microsoft.MicrosoftDemangler;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

/** Microsoft's RTTI (MSVC, clang-cl): the word before a vftable points to
 *  its complete object locator, which has the vftable's offset in the
 *  object, the class's type descriptor (its name) and the hierarchy, all
 *  its bases in order. A 64-bit image's records refer to each other by
 *  offsets from the image base. */
public final class MsvcRtti {
    /** A complete object locator: the offset in the object of what the
     *  vftable is for. */
    record Locator(long offset, Address type, Address hierarchy) {}

    /** Bases a class may have, their own with them: sanity. */
    private static final int MAX_BASES = 1024;

    private final Program p;
    private final Words ws;
    private final MicrosoftDemangler demangler = new MicrosoftDemangler();
    private final Map<Address, String> names = new HashMap<>();
    /** By type descriptor: every class a hierarchy names. */
    final Map<Address, List<String>> bases = new TreeMap<>();
    private final Places places = new Places(false);
    /** Where a vftable's functions start, and its locator. */
    final Map<Address, Locator> tables = new TreeMap<>();

    static boolean applies(Program p) {
        return p.getCompilerSpec().getCompilerSpecID().getIdAsString().contains("windows");
    }

    MsvcRtti(Program p, Words ws, TaskMonitor m) throws CancelledException {
        this.p = p;
        this.ws = ws;
        long lo = Long.MAX_VALUE, hi = 0; // most words point nowhere here
        for (MemoryBlock b : ws.mem.getBlocks()) {
            if (b.getStart().getAddressSpace() != ws.space) continue;
            lo = Math.min(lo, b.getStart().getOffset());
            hi = Math.max(hi, b.getEnd().getOffset());
        }
        long first = lo, last = hi;
        ws.scan(m, (slot, v) -> {
            Locator l = v < first || v > last ? null : locator(v);
            if (l != null) tables.put(slot.add(ws.w), l);
        });
        for (Locator l : tables.values()) {
            m.checkCancelled();
            todo.add(new Hierarchy(l.hierarchy(), l.type()));
            while (!todo.isEmpty()) {
                m.checkCancelled();
                hierarchy(todo.pop());
            }
            places.tabled(type(l.type()));
        }
    }

    /** The class a type descriptor names; null for what is none. */
    String name(Address type) {
        return names.computeIfAbsent(type, t -> className(t, string(t.add(2L * ws.w))));
    }

    /** The base `l`'s vftable is for; null for the class's own. */
    String part(Locator l) {
        return l.offset() == 0 ? null : places.at(type(l.type()), l.offset());
    }

    /** The base where an object of the class starts, if one does. */
    String first(Address type) {
        return places.at(type(type), 0);
    }

    private Places.Type type(Address descriptor) {
        return new Places.Type(descriptor, name(descriptor));
    }

    private Locator locator(long at) {
        Address a = ws.addr(at);
        MemoryBlock b = a == null ? null : ws.mem.getBlock(a);
        if (b == null || !b.isInitialized() || b.isExecute()) return null;
        Long signature = ws.u32(a), offset = ws.u32(a.add(4));
        if (signature == null || offset == null || signature != (ws.w == 8 ? 1 : 0)) return null;
        if (ws.w == 8 && !a.equals(ref(a.add(20)))) return null; // it has its own place
        Address type = ref(a.add(12)), hierarchy = ref(a.add(16));
        return type == null || hierarchy == null || name(type) == null ? null : new Locator(offset, type, hierarchy);
    }

    /** The one at `at`, of the class `of`. */
    private record Hierarchy(Address at, Address of) {}

    private final Deque<Hierarchy> todo = new ArrayDeque<>();

    /** A class's direct bases; theirs are to do. The array has the class
     *  itself, then each base with, after it, as many of its own as its
     *  entry says. */
    private void hierarchy(Hierarchy h) {
        Address at = h.at, of = h.of;
        if (at == null || bases.containsKey(of)) return;
        Long n = ws.u32(at.add(8));
        Address array = ref(at.add(12));
        if (n == null || n > MAX_BASES || array == null) return;
        List<String> direct = new ArrayList<>();
        bases.put(of, direct);
        List<Places.Base> starts = new ArrayList<>();
        places.add(type(of), starts);
        long next = 1; // the next direct one
        for (long i = 1; i < n; i++) {
            Address base = ref(array.add(4 * i));
            Address type = base == null ? null : ref(base);
            Long under = base == null ? null : ws.u32(base.add(4));
            if (type == null || under == null || name(type) == null) return;
            if (i < next) continue;
            Long at0 = ws.u32(base.add(8)), virtual = ws.u32(base.add(12));
            if (at0 != null && virtual != null) starts.add(new Places.Base(type(type), virtual == NOT_VIRTUAL ? at0 : null));
            next = i + under + 1;
            direct.add(name(type));
            Long attributes = ws.u32(base.add(20));
            if (attributes != null && (attributes & HAS_HIERARCHY) != 0) todo.push(new Hierarchy(ref(base.add(24)), type));
            else bases.putIfAbsent(type, List.of());
        }
    }

    /** BCD_HASPCHD: the base's entry refers to its own hierarchy. */
    private static final long HAS_HIERARCHY = 0x40;
    /** A base's place in a table of virtual ones: -1, in none. */
    private static final long NOT_VIRTUAL = 0xffffffffL;

    /** What the 32-bit word at `a` refers to; null for nothing here. */
    private Address ref(Address a) {
        Long v = ws.u32(a);
        if (v == null || v == 0) return null;
        try {
            Address t = ws.w == 8 ? p.getImageBase().add(v) : ws.addr(v);
            return t != null && ws.mem.contains(t) ? t : null;
        } catch (Exception e) {
            return null;
        }
    }

    private String string(Address a) {
        byte[] buf = new byte[4096];
        int n;
        try {
            n = ws.mem.getBytes(a, buf);
        } catch (Exception e) {
            return null;
        }
        int len = 0;
        while (len < n && buf[len] > ' ') len++;
        return len == n || buf[len] != 0 ? null : new String(buf, 0, len, StandardCharsets.US_ASCII);
    }

    /** "geo::Rect" for ".?AVRect@geo@@". */
    private String className(Address at, String raw) {
        if (raw == null || !raw.startsWith(".?A")) return null;
        try {
            DemangledDataType d = demangler.demangleType(demangler.createMangledContext(raw, null, p, at));
            if (d == null) return raw;
            return d.getNamespace() == null ? d.getName() : d.getNamespace().getNamespaceString() + "::" + d.getName();
        } catch (DemangledException e) {
            return raw;
        }
    }
}
