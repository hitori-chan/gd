package bridge.cmd;

import java.util.*;

import com.google.gson.JsonArray;
import com.google.gson.JsonObject;

import bridge.Err;
import bridge.Json;
import bridge.Registry;
import bridge.Req;
import bridge.code.Members;
import bridge.code.MemoryRefs;
import bridge.cxx.Calls;
import bridge.cxx.VirtualCalls;
import bridge.cxx.Vtables;
import bridge.objc.SendRows;
import bridge.program.Bytes;
import bridge.program.Cells;
import bridge.program.Names;
import bridge.program.Prog;
import bridge.program.Resolve;

import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Program;
import ghidra.program.model.symbol.RefType;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.ReferenceManager;
import ghidra.program.model.symbol.Symbol;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

/** Cross-references and the call graph. */
public final class XrefCmds {
    private XrefCmds() {}

    public static void register(Registry r) {
        r.prog("xrefs_to", "Cross-references to an address/function", XrefCmds::to);
        r.prog("xrefs_from", "Cross-references from an address/function", XrefCmds::from);
        r.prog("graph_calls", "Full call graph (nodes + edges)", XrefCmds::graph);
        r.prog("graph_callers", "BFS callers of a function", req -> walk(req, true));
        r.prog("graph_callees", "BFS callees of a function", req -> walk(req, false));
    }

    /** {from, function (containing from), loc (from as name+offset — the
     *  vtable slot of a data ref), kind}. */
    public static JsonObject refFrom(Program p, Reference ref) {
        Address a = ref.getFromAddress();
        String fn = Prog.fnName(p, a);
        Symbol near = Names.nearestSymbol(p, a);
        JsonObject o = Json.obj("from", a, "function", fn, "loc", Names.locOf(p, a, near), "kind", kind(p, ref));
        if (fn == null) Names.putSlot(p, a, o);
        return o;
    }

    /** A reference's kind, as Ghidra names its type: `data`, `read`,
     *  `unconditional_call`, `computed_jump`, … A jump by a register is
     *  computed, also to a case Ghidra isn't to follow (Cases). */
    static String kind(Program p, Reference ref) {
        if (ref.getReferenceType() == RefType.UNCONDITIONAL_JUMP) {
            Instruction in = p.getListing().getInstructionAt(ref.getFromAddress());
            if (in != null && in.getFlowType().isJump() && in.getFlowType().isComputed()) return kind(RefType.COMPUTED_JUMP);
        }
        return kind(ref.getReferenceType());
    }

    private static String kind(RefType type) {
        return type.getName().toLowerCase(java.util.Locale.ROOT);
    }

    /** References into [lo, lo+len) — anywhere inside a string, constant
     *  or table — as refFrom rows plus `to` (the address referenced), at most
     *  `max`. */
    static JsonArray refsInto(Program p, Address lo, long len, int max, TaskMonitor m) throws CancelledException {
        JsonArray out = new JsonArray();
        Address at = lo;
        for (long i = 0; i < len && at != null && out.size() < max; i++, at = Prog.next(at)) {
            m.checkCancelled();
            for (Reference ref : p.getReferenceManager().getReferencesTo(at)) {
                if (out.size() >= max) break;
                if (!Prog.fromMetadata(p, ref)) out.add(Json.put(refFrom(p, ref), "to", at));
            }
        }
        return out;
    }

    /** {to, function (containing to), loc, kind}. */
    private static JsonObject refTo(Program p, Reference ref) {
        Address a = ref.getToAddress();
        return Json.obj("to", a, "function", Prog.fnName(p, a), "loc", Names.locOf(p, a), "kind", kind(p, ref));
    }

    /** References to an address; a function's gathers those to its thunks
     *  too (a library calls its own through the PLT), a thunk's, named by
     *  its address, only its own; its virtual
     *  calls, and those of a method no function has: Calls. An Objective-C
     *  method, or a selector: the messages sent (SendRows). A structure's
     *  member (`Conn.state`): Members; memory as the C prints it
     *  (`*(g + 8)`): MemoryRefs. */
    private static JsonObject to(Req r) throws Exception {
        Program p = r.p;
        String target = r.opt("target");
        JsonArray sends = SendRows.named(r, target);
        if (sends != null) return Json.rows(sends);
        if (MemoryRefs.wanted(target)) return Json.rows(MemoryRefs.refs(r, target));
        Address addr = place(r, target);
        Members.Member member = addr == null && target != null ? Members.parse(p, target) : null;
        if (member != null) return Json.rows(Members.refs(r, member));
        JsonArray sites = addr == null ? Calls.ofMethod(r, target) : null;
        if (sites != null) return Json.rows(sites);
        if (addr == null) throw Resolve.nothing(p, target);
        Function f = p.getFunctionManager().getFunctionAt(addr);
        if (f != null && f.isThunk() && Resolve.isNumericAddr(target)) f = null;
        JsonArray rows = new JsonArray();
        boolean all = r.bool("all", false);
        Iterable<Reference> refs = f == null ? p.getReferenceManager().getReferencesTo(addr) : Prog.refsTo(p, f, all);
        Set<Function> had = new HashSet<>();
        for (Reference ref : refs) {
            had.add(Prog.containing(p, ref.getFromAddress()));
            if ((all || !Prog.fromMetadata(p, ref)) && !SendRows.isGuess(ref)) rows.add(refFrom(p, ref));
        }
        for (Cells.Use u : Cells.uses(p, f == null ? List.of(addr) : Prog.callTargets(f))) {
            JsonObject row = refFrom(p, u.ref());
            // the cell is read; its symbol is not
            if (!u.ref().getReferenceType().isFlow()) row.addProperty("kind", "data");
            rows.add(Json.put(row, "via", u.cell()));
        }
        SendRows.add(r, f, rows);
        Calls.addVirtual(r, f != null ? f.getEntryPoint() : addr, rows);
        if (f == null) rows.addAll(MemoryRefs.unreferred(r, addr, had));
        return found(p, addr, rows);
    }

    private static JsonObject from(Req r) throws Exception {
        Program p = r.p;
        String target = r.opt("target");
        Function f = Resolve.functionNamed(p, target);
        JsonArray rows = new JsonArray();
        if (f != null) {
            // From a body: where each reference is made, too.
            for (Reference ref : Prog.refsOut(p, f, r.m)) {
                rows.add(Json.merge(Json.obj("from", ref.getFromAddress()), refTo(p, ref)));
            }
            return Json.rows(rows);
        }
        Address addr = place(r, target);
        if (addr == null) throw Resolve.nothing(p, target);
        for (Reference ref : p.getReferenceManager().getReferencesFrom(addr)) rows.add(refTo(p, ref));
        return found(p, addr, rows);
    }

    /** Resolve.target; one out of memory with no references is written for
     *  another. */
    private static Address place(Req r, String target) {
        Address a = Resolve.target(r.p, target);
        if (a != null) r.oneOf(target, a);
        ReferenceManager refs = r.p.getReferenceManager();
        return a == null || refs.hasReferencesTo(a) || refs.hasReferencesFrom(a) ? a : r.meant(a);
    }

    /** No references are an answer of an address the program has; one out of
     *  its memory may have some, from an image cut out of a larger one. */
    private static JsonObject found(Program p, Address a, JsonArray rows) {
        if (rows.isEmpty() && a.isLoadedMemoryAddress() && !p.getMemory().contains(a)) throw Resolve.notInMemory(p, a);
        return Json.rows(rows);
    }

    private static JsonObject graph(Req r) throws Exception {
        Program p = r.p;
        int limit = r.limit(5000);
        Map<Address, String> nodes = new LinkedHashMap<>();
        for (Function f : p.getFunctionManager().getFunctions(true)) {
            r.checkCancelled();
            if (!Prog.ok(() -> { nodes.putIfAbsent(f.getEntryPoint(), Names.qn(f)); return true; })) continue;
            if (nodes.size() > limit) {
                throw Err.badArgs("the call graph has more than " + limit + " functions").hint("`gd cg dot --limit N` takes more");
            }
        }
        record Edge(Address from, Address to) {}
        Set<Edge> edgeSet = new LinkedHashSet<>();
        for (Function f : p.getFunctionManager().getFunctions(true)) {
            r.checkCancelled();
            try {
                Set<Address> sites = new HashSet<>();
                for (SendRows.Callee s : SendRows.callees(r, f)) {
                    sites.add(s.site());
                    if (s.f() != null && s.f() != f) edgeSet.add(new Edge(f.getEntryPoint(), s.f().getEntryPoint()));
                }
                for (Reference ref : Prog.refsFromBody(p, f, r.m)) {
                    if (sites.contains(ref.getFromAddress())) continue;
                    Function to = ref.getReferenceType().isCall() ? Prog.past(Prog.containing(p, ref.getToAddress())) : null;
                    if (to != null && to != f) edgeSet.add(new Edge(f.getEntryPoint(), to.getEntryPoint()));
                }
            } catch (Exception e) {
                // skip broken function
            }
        }
        JsonArray edges = new JsonArray();
        for (Edge e : edgeSet) edges.add(Json.obj("from", e.from(), "to", e.to()));
        JsonArray nodeRows = new JsonArray();
        nodes.forEach((addr, name) -> nodeRows.add(Json.obj("id", addr, "name", name)));
        return Json.obj("nodes", nodeRows, "edges", edges);
    }

    /** Callers (`up`) or callees, `depth` levels, each function once, at its
     *  first. A caller that only `maybe` calls (Calls) isn't followed; a
     *  virtual call's callees are those the program settles. Code no function
     *  holds, here or in another image, is a row and goes no further, as is a
     *  selector whose method nothing says. */
    private static JsonObject walk(Req r, boolean up) throws Exception {
        Program p = r.p;
        // a selector, a slot or a pure virtual method is no function: its
        // calls are the first callers
        JsonArray calls = up ? Calls.ofOther(r, r.str("target")) : null;
        Function start = calls == null ? r.function("target") : null;
        int depth = r.integer("depth", 1);
        Vtables vts = Vtables.of(p, r.m);
        JsonArray rows = new JsonArray();
        Set<Object> visited = new HashSet<>();
        if (start != null) visited.add(start.getEntryPoint());
        List<Function> level = Collections.singletonList(start);
        int[] open = {0}; // virtual calls that may reach anything
        int notes = 0;
        for (int d = 1; d <= depth && !level.isEmpty(); d++) {
            List<Function> next = new ArrayList<>();
            for (Function f : level) {
                r.checkCancelled();
                for (Edge e : f == null ? callers(r, null, calls) : up ? callers(r, f, Calls.of(r, f.getEntryPoint().toString())) : callees(r, vts, f, open)) {
                    Address at = e.f == null ? e.other : e.f.getEntryPoint();
                    if (!visited.add(e.name != null ? e.name : at)) continue;
                    boolean here = at != null && p.getMemory().contains(at);
                    Symbol s = at == null ? null : p.getSymbolTable().getPrimarySymbol(at);
                    JsonObject row = Json.obj("name", e.f != null ? Names.qn(e.f) : e.name != null ? e.name
                            : here ? Names.locOf(p, at) : s == null || s.isDynamic() ? null : Names.qn(s),
                        "address", at, "call_site", e.site, "depth", d, "parent", d == 1 ? null : Names.qn(f));
                    if (e.f == null && e.name == null) row.addProperty(here ? "no_function" : "outside", true);
                    if (e.how != null && e.how.has("slot")) row.addProperty("virtual", true);
                    for (String k : HOW) if (e.how != null && e.how.has(k)) row.add(k, e.how.get(k));
                    rows.add(row);
                    if (e.f != null && e.follow) next.add(e.f);
                }
            }
            level = next;
            // what is left out of the calls of a caller's caller is no news
            if (up) while (d > 1 && r.notes.size() > notes) r.notes.remove(r.notes.size() - 1);
            notes = r.notes.size();
        }
        if (open[0] > 0) {
            r.notes.add(open[0] + (open[0] == 1 ? " virtual call isn't" : " virtual calls aren't") + " here: nothing says which method "
                + (open[0] == 1 ? "it calls" : "they call"));
        }
        return Json.rows(rows);
    }

    /** What a row of the call graph says of its call, as `xref to` does. */
    private static final List<String> HOW = List.of("slot", "disc", "send", "maybe", "targets", "outside");

    /** A call: its other end and the function there, if any (`name`: what to
     *  call it, when neither has one), the site, what a virtual call or a
     *  send says of itself (HOW), and whether to go on from there. */
    private record Edge(Address other, Function f, String name, Address site, JsonObject how, boolean follow) {}

    /** The edges of `sites`, the calls of `f` (null: a selector's). */
    private static List<Edge> callers(Req r, Function f, JsonArray sites) {
        List<Edge> out = new ArrayList<>(), maybe = new ArrayList<>();
        for (var e : sites) {
            JsonObject row = e.getAsJsonObject();
            Address at = r.p.getAddressFactory().getAddress(row.get("from").getAsString());
            boolean likely = !row.has("maybe") || (f == null ? row.has("send") : SendRows.likely(r.p, f, row));
            (likely ? out : maybe).add(new Edge(at, Prog.containing(r.p, at), null, at, row.has("slot") || row.has("send") ? row : null, likely));
        }
        out.addAll(maybe); // a function that surely calls it is said to
        return out;
    }

    private static List<Edge> callees(Req r, Vtables vts, Function f, int[] open) throws Exception {
        List<Edge> out = new ArrayList<>();
        Set<Address> resolved = new HashSet<>();
        for (SendRows.Callee s : SendRows.callees(r, f)) {
            resolved.add(s.site());
            out.add(new Edge(s.stub(), s.f(), s.name(), s.site(), s.how(), s.f() != null));
        }
        Set<Address> sends = Set.copyOf(resolved);
        for (Reference ref : Prog.refsFromBody(r.p, f, r.m)) {
            if (!ref.getReferenceType().isCall() || sends.contains(ref.getFromAddress())) continue;
            resolved.add(ref.getFromAddress());
            Address to = ref.getToAddress();
            Function g = to.isExternalAddress() ? r.p.getFunctionManager().getFunctionAt(to) : Prog.past(Prog.containing(r.p, to));
            if (g != null || to.isMemoryAddress()) out.add(new Edge(to, g, null, ref.getFromAddress(), null, true));
        }
        for (VirtualCalls.Site s : VirtualCalls.in(r.p, vts, f, r.m)) {
            if (resolved.contains(s.at())) continue;
            Set<Function> to = Calls.reachedBy(r, vts, s);
            if (to.isEmpty()) open[0]++;
            for (Function g : to) {
                out.add(new Edge(g.getEntryPoint(), g, null, s.at(),
                    Json.obj("slot", Bytes.hex(s.slot()), "disc", s.disc() == null ? null : Bytes.hex(s.disc())), true));
            }
        }
        out.sort(Comparator.comparing(Edge::site));
        return out;
    }
}
