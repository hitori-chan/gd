package bridge.cxx;

import java.util.*;

import bridge.program.Revision;

import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Program;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

/** The program's C++ vtables: from the Itanium ABI's RTTI (GCC, Clang) or
 *  Microsoft's, what a stripped binary keeps of its classes, and from
 *  vtable symbols (`Foo::vtable`, `_ZTV…`, `Foo::vftable`, which binaries
 *  built without RTTI keep).
 *  Read on first use (VtableReader) and kept until the program changes. */
public final class Vtables {
    /** A cell and what it holds: an address (`target`: a function's, or
     *  one outside the program), or an import named by the cell's
     *  relocation (`imported`, as names print; `symbol`, mangled). */
    public record Entry(Address cell, Address target, String imported, String symbol) {}

    /** A vtable: its name (the vtable symbol, else "Class::vtable"), its
     *  class (from RTTI, else the symbol's name less "::vtable"), where its
     *  group starts (the primary's offset-to-top word; `name+off` counts
     *  from there), its address point (slot 0; in Microsoft's ABI the start
     *  too), offset-to-top (0 for the primary, minus a base's offset for a
     *  secondary), that base (null: unknown, or the class's own) and its
     *  slots. */
    public record Vtable(String name, String cls, Address start, Address point, long offset, String base, List<Entry> entries) {}

    /** A slot: the byte offset from the vtable's address point, the
     *  constant in `(*(code **)(*this + slot))`. */
    public record Slot(Vtable vtable, long slot) {}

    /** A class: its typeinfo, its bases, the `first` one, whose vtable the
     *  class's own begins with (null: none, or not known), and vtables
     *  (address order); a class known only by its vtable symbol has no
     *  typeinfo and no bases. */
    public record Cls(String name, Address typeinfo, List<String> bases, String first, List<Vtable> vtables) {}

    /** Classes by name. */
    public final List<Cls> classes;
    private final NavigableMap<Address, Vtable> byPoint = new TreeMap<>();
    private final Map<Address, Vtable> byStart = new HashMap<>(); // a group's first
    private final Map<Address, List<Slot>> byTarget = new HashMap<>();
    private final Map<String, Vtable> byName = new HashMap<>();
    private final long mod;
    private final int w;

    private static final Map<Program, Vtables> CACHE = Collections.synchronizedMap(new WeakHashMap<>());
    /** Programs whose vtables are being read: names looked up meanwhile
     *  (a base class's location) see none. */
    private static final Set<Program> BUILDING = Collections.synchronizedSet(Collections.newSetFromMap(new WeakHashMap<>()));

    /** The program's vtables, built again after any change to it. */
    public static Vtables of(Program p, TaskMonitor m) throws CancelledException {
        long mod = Revision.of(p);
        Vtables v = CACHE.get(p);
        if (v != null && v.mod == mod) return v;
        if (!BUILDING.add(p)) return new Vtables(p.getDefaultPointerSize());
        try {
            v = new Vtables(p, m, mod);
        } finally {
            BUILDING.remove(p);
        }
        CACHE.put(p, v);
        return v;
    }

    /** `of` where cancelling is not possible (row decoration). */
    public static Vtables of(Program p) {
        try {
            return of(p, TaskMonitor.DUMMY);
        } catch (CancelledException e) {
            throw new IllegalStateException(e);
        }
    }

    /** The slot `cell` is, or null. */
    public Slot slotAt(Address cell) {
        Map.Entry<Address, Vtable> e = byPoint.floorEntry(cell);
        if (e == null || cell.getAddressSpace() != e.getKey().getAddressSpace()) return null;
        long off = cell.subtract(e.getKey());
        return off % w == 0 && off / w < e.getValue().entries().size() ? new Slot(e.getValue(), off) : null;
    }

    /** The vtable whose words (offset-to-top through its last slot) cover
     *  `a`, or null. */
    public Vtable around(Address a) {
        Map.Entry<Address, Vtable> lo = byPoint.floorEntry(a), hi = byPoint.ceilingEntry(a);
        if (lo != null && covers(lo.getValue(), a)) return lo.getValue();
        return hi != null && covers(hi.getValue(), a) ? hi.getValue() : null;
    }

    private boolean covers(Vtable vt, Address a) {
        if (a.getAddressSpace() != vt.point().getAddressSpace()) return false;
        long off = a.subtract(vt.point());
        return off >= (vt.start().equals(vt.point()) ? 0 : -2L * w) && off < (long) vt.entries().size() * w;
    }

    /** The vtable that starts at `a` (its offset-to-top word), or null. */
    Vtable startingAt(Address a) {
        return byStart.get(a);
    }

    /** The slots holding `target`'s address. */
    public List<Slot> slotsOf(Address target) {
        return byTarget.getOrDefault(target, List.of());
    }

    /** Where the vtable group named `name` starts, for a vtable no symbol
     *  names ("geo::Rect::vtable" from RTTI); null if none. */
    public Address named(String name) {
        Vtable vt = byName.get(name);
        return vt == null ? null : vt.start();
    }

    /** None. */
    private Vtables(int w) {
        mod = -1;
        this.w = w;
        classes = List.of();
    }

    private Vtables(Program p, TaskMonitor m, long mod) throws CancelledException {
        this.mod = mod;
        w = p.getDefaultPointerSize();
        classes = new VtableReader(p).read(m);
        for (Cls c : classes) {
            for (Vtable vt : c.vtables()) {
                byPoint.put(vt.point(), vt);
                if (vt.start().equals(vt.point()) || vt.point().subtract(vt.start()) == 2L * w) byStart.put(vt.start(), vt);
                // a group's name is its first one's
                if (c.typeinfo() != null && (vt.offset() == 0 || vt.start().equals(vt.point()))) byName.putIfAbsent(vt.name(), vt);
            }
        }
        for (Vtable vt : byPoint.values()) {
            for (Entry e : vt.entries()) {
                if (e.target() != null) {
                    byTarget.computeIfAbsent(e.target(), k -> new ArrayList<>())
                        .add(new Slot(vt, e.cell().subtract(vt.point())));
                }
            }
        }
    }
}
