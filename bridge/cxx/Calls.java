package bridge.cxx;

import java.util.*;

import com.google.gson.JsonArray;
import com.google.gson.JsonObject;

import bridge.Err;
import bridge.Json;
import bridge.Registry;
import bridge.Req;
import bridge.cmd.CCmds;
import bridge.cmd.XrefCmds;
import bridge.objc.SendRows;
import bridge.program.Bytes;
import bridge.program.Names;
import bridge.program.Prog;
import bridge.program.Resolve;

import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Program;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.Symbol;
import ghidra.util.exception.CancelledException;

/** The calls of a function, the virtual ones and Objective-C's sends
 *  (SendRows) too. A virtual call makes no reference
 *  (VirtualCalls), and names a slot rather than a function. Which method a
 *  site calls its arm64e discriminator says (Ptrauth), or the vtable a
 *  qualified call goes through; a row neither settles has `maybe`. */
public final class Calls {
    private Calls() {}

    public static void register(Registry r) {
        r.prog("find_calls", "Call sites of a function, virtual ones too", Calls::find);
    }

    private static JsonObject find(Req r) throws Exception {
        JsonArray rows = of(r, r.str("target"));
        if (r.bool("args", false)) CCmds.addArguments(r, rows);
        return Json.rows(rows);
    }

    /** What calls reach: a function (null: none here) through its `slots`,
     *  or a method no function is named for (`method`). */
    private record Target(String name, Function f, Set<Long> slots, Map<Long, Map<Integer, Ptrauth.Declaration>> method) {}

    /** `t` as a function, a vtable slot, or a method no function has. */
    private static Target target(Req r, Vtables vts, String t) throws Exception {
        Target apart = apart(r, vts, t);
        return apart != null ? apart : function(vts, r.functionOf(t));
    }

    /** `t` as a vtable slot or a method no function has, or null. */
    private static Target apart(Req r, Vtables vts, String t) throws Exception {
        Program p = r.p;
        try {
            Address a = r.meant(r.addrOf(t));
            Vtables.Slot cell = p.getFunctionManager().getFunctionContaining(a) == null ? vts.slotAt(a) : null;
            if (cell != null) return slot(p, t, cell);
        } catch (Err notAnAddress) {
            // a function's name, or nothing: functionFor says which
        }
        return method(r, vts, t);
    }

    private static Target slot(Program p, String t, Vtables.Slot cell) {
        Address held = cell.vtable().entries().get((int) (cell.slot() / p.getDefaultPointerSize())).target();
        return new Target(t, held == null ? null : p.getFunctionManager().getFunctionAt(held), Set.of(cell.slot()), null);
    }

    private static Target function(Vtables vts, Function f) {
        Set<Long> slots = new TreeSet<>();
        for (Vtables.Slot s : vts.slotsOf(f.getEntryPoint())) slots.add(s.slot());
        return new Target(Names.qn(f), f, slots, null);
    }

    /** `Class::method` that no function has (pure virtual, inherited), or
     *  null. */
    private static Target method(Req r, Vtables vts, String t) throws Exception {
        if (Resolve.isAddr(r.p, t) || !Resolve.functionsNamed(r.p, t).isEmpty()) return null;
        Map<Long, Map<Integer, Ptrauth.Declaration>> m = Ptrauth.declarations(r.p, vts, t, r.m);
        return m == null ? null : new Target(t, null, m.keySet(), m);
    }

    /** The call sites of `t`: direct (through import stubs), virtual, and
     *  the sends of a method or a selector. */
    public static JsonArray of(Req r, String t) throws Exception {
        Program p = r.p;
        JsonArray sends = SendRows.named(r, t);
        if (sends != null) return sends;
        Vtables vts = Vtables.of(p, r.m);
        Target to = target(r, vts, t);
        JsonArray rows = new JsonArray();
        for (Reference ref : to.f == null ? List.<Reference>of() : Prog.refsTo(p, to.f)) {
            if (ref.getReferenceType().isCall() && !SendRows.isGuess(ref)) rows.add(XrefCmds.refFrom(p, ref));
        }
        SendRows.add(r, to.f, rows);
        addVirtual(r, vts, to, rows);
        return rows;
    }

    /** The call sites of `t` when it is no function: a selector, a vtable
     *  slot, a method no function has. Null when it is one, or nothing. */
    public static JsonArray ofOther(Req r, String t) throws Exception {
        JsonArray sends = SendRows.named(r, t);
        return sends != null ? sends : apart(r, Vtables.of(r.p, r.m), t) != null ? of(r, t) : null;
    }

    /** The virtual calls of the method no function has that `t` names, or
     *  null when it names none. */
    public static JsonArray ofMethod(Req r, String t) throws Exception {
        Vtables vts = Vtables.of(r.p, r.m);
        Target to = t == null ? null : method(r, vts, t);
        if (to == null) return null;
        JsonArray rows = new JsonArray();
        addVirtual(r, vts, to, rows);
        return rows;
    }

    /** Add to the references to `a` (`rows`) the virtual calls reaching the
     *  function there, or going through the vtable slot there. */
    public static void addVirtual(Req r, Address a, JsonArray rows) throws Exception {
        Vtables vts = Vtables.of(r.p, r.m);
        Vtables.Slot cell = vts.slotAt(a);
        Function f = cell == null ? r.p.getFunctionManager().getFunctionAt(a) : null;
        if (cell != null) addVirtual(r, vts, slot(r.p, a.toString(), cell), rows);
        else if (f != null) addVirtual(r, vts, function(vts, f), rows);
    }

    private static void addVirtual(Req r, Vtables vts, Target t, JsonArray rows) throws Exception {
        if (t.slots.isEmpty()) return;
        Program p = r.p;
        Map<String, JsonObject> known = new HashMap<>(); // a call analysis already resolved
        for (var e : rows) known.put(e.getAsJsonObject().get("from").getAsString(), e.getAsJsonObject());
        Map<Long, Map<Integer, Ptrauth.Declaration>> decl = t.method != null ? t.method
            : t.f == null ? Map.of() : Ptrauth.declarations(p, vts, t.f, t.slots, r.m);
        for (VirtualCalls.Site s : sites(r, vts, t, decl)) {
            Ptrauth.Declaration d = s.disc() == null ? null : decl.getOrDefault(s.slot(), Map.of()).get(s.disc());
            JsonObject row = known.get(s.at().toString());
            boolean resolved = row != null;
            if (!resolved) {
                rows.add(row = Json.obj("from", s.at(), "function", Prog.fnName(p, s.at()), "loc", Names.locOf(p, s.at()),
                    "kind", s.isCall() ? "computed_call" : "computed_jump"));
            }
            Json.putAll(row, "vtable", s.vtable() == null ? null : vtableName(p, vts, s.vtable()), "slot", Bytes.hex(s.slot()),
                "disc", s.disc() == null ? null : Bytes.hex(s.disc()), "method", d == null ? null : d.method(),
                "maybe", resolved || d != null || s.vtable() != null ? null : true);
        }
    }

    /** The sites that call `t`, by address: through one of its slots, and
     *  not said to call another method. */
    private static List<VirtualCalls.Site> sites(Req r, Vtables vts, Target t, Map<Long, Map<Integer, Ptrauth.Declaration>> decl)
            throws CancelledException {
        List<VirtualCalls.Site> dispatched = new ArrayList<>(), out = new ArrayList<>();
        for (VirtualCalls.Site s : VirtualCalls.of(r.p, vts, r.m).values()) {
            if (!t.slots.contains(s.slot())) continue;
            if (s.vtable() == null) dispatched.add(s);
            // a qualified call reaches its vtable's function at the slot, and only that
            else if (t.f != null && t.f.getEntryPoint().equals(reached(r.p, vts, s))) out.add(s);
        }
        out.addAll(Ptrauth.calling(dispatched, decl, t.name, r.notes));
        out.sort(Comparator.comparing(VirtualCalls.Site::at));
        return out;
    }

    /** What virtual calls reach, as far as the program says: the vtable's
     *  function for a qualified call, the functions of the method its
     *  discriminator names; empty when nothing says. For one request: what
     *  it has read of the classes it keeps. */
    public static final class Reached {
        private final Req r;
        private final Vtables vts;
        private final Map<Function, Collection<VirtualCalls.Site>> sites = new HashMap<>();
        private final Map<List<Object>, Set<Function>> named = new HashMap<>(); // by slot and discriminator
        private Lineage lineage;

        public Reached(Req r) throws CancelledException {
            this.r = r;
            this.vts = Vtables.of(r.p, r.m);
        }

        /** The virtual calls in `f`. */
        public Collection<VirtualCalls.Site> in(Function f) throws CancelledException {
            Collection<VirtualCalls.Site> known = sites.get(f);
            if (known == null) sites.put(f, known = VirtualCalls.in(r.p, vts, f, r.m));
            return known;
        }

        public Set<Function> by(VirtualCalls.Site s) throws CancelledException {
            if (s.vtable() != null) {
                Address a = reached(r.p, vts, s);
                Function f = a == null ? null : r.p.getFunctionManager().getFunctionAt(a);
                return f == null ? Set.of() : Set.of(f);
            }
            if (s.disc() == null) return Set.of();
            List<Object> key = List.of(s.slot(), s.disc());
            if (!named.containsKey(key)) named.put(key, implementations(s));
            return named.get(key);
        }

        private Set<Function> implementations(VirtualCalls.Site s) throws CancelledException {
            if (lineage == null) lineage = new Lineage(r.p, vts, r.m);
            Set<Function> out = new LinkedHashSet<>();
            int i = (int) (s.slot() / r.p.getDefaultPointerSize());
            Set<Address> seen = new HashSet<>();
            for (Vtables.Cls c : vts.classes) {
                for (Vtables.Vtable vt : c.vtables()) {
                    Address a = i < vt.entries().size() ? vt.entries().get(i).target() : null;
                    Function f = a == null || !seen.add(a) ? null : r.p.getFunctionManager().getFunctionAt(a);
                    if (f == null) continue;
                    r.m.checkCancelled();
                    if (Ptrauth.declarations(r.p, lineage, f, Set.of(s.slot())).getOrDefault(s.slot(), Map.of()).containsKey(s.disc())) out.add(f);
                }
            }
            return out;
        }
    }

    /** What a qualified call reaches: its vtable's function at the slot
     *  (null: a vtable in another image, or a slot outside the program). */
    private static Address reached(Program p, Vtables vts, VirtualCalls.Site s) {
        Vtables.Vtable vt = vts.startingAt(s.vtable());
        int w = p.getDefaultPointerSize();
        if (vt == null || s.slot() / w >= vt.entries().size()) return null;
        Address t = vt.entries().get((int) (s.slot() / w)).target();
        return t != null && p.getMemory().getBlock(t) != null ? t : null;
    }

    /** `Class::vtable` (an import's too), else the address (another image's). */
    private static String vtableName(Program p, Vtables vts, Address a) {
        Vtables.Vtable vt = vts.startingAt(a);
        if (vt != null) return vt.name();
        Symbol s = p.getSymbolTable().getPrimarySymbol(a);
        return s != null && Mangled.vtableClass(Ptrauth.mangledAt(p, a)) != null ? Names.qn(s) : a.toString();
    }
}
