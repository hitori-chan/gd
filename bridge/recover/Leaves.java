package bridge.recover;

import java.util.ArrayList;
import java.util.HashSet;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.NavigableMap;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;

import bridge.program.Gaps;
import bridge.program.Prog;
import bridge.program.Unread;

import ghidra.app.util.opinion.PeLoader;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionManager;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.symbol.RefType;
import ghidra.program.model.symbol.Reference;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

/** What a 64-bit PE's table has no entry for: its ABI wants one of every
 *  function that calls another or moves the stack pointer, so code between
 *  the entries that does neither is a function, though nothing refers to
 *  it; and what jumps there from an entry's code, or from two functions,
 *  calls it, though the first that does took it in. A 32-bit one has no
 *  table: there what lies between two fills is.
 *
 *  Not all of it is a function of its own. What jumps back into the middle
 *  of another is a part of that, as is what only a condition leads to. And
 *  ARM64's compiler has no entry for what a function does before it sets up
 *  its frame, right before one that says part, nor for the returns between
 *  two of its parts. */
final class Leaves {
    /** Where Microsoft's compiler has functions start on ARM64; clang does at
     *  each multiple of 4. All but 3 of CPython's 11,455 do. */
    private static final int ARM_ALIGN = 8;
    private static final double NEARLY = 0.99;

    private final Program p;
    private final NavigableMap<Address, UnwindTable.Entry> starts;
    private final TaskMonitor m;
    private final FunctionManager fm;
    private final Unread unread;
    private final boolean table, arm, aligned;
    /** The code no entry is of. */
    private AddressSetView between;

    private Leaves(Program p, NavigableMap<Address, UnwindTable.Entry> starts, TaskMonitor m) {
        this.p = p;
        this.starts = starts;
        this.m = m;
        fm = p.getFunctionManager();
        unread = new Unread(p, m);
        table = !starts.isEmpty();
        arm = p.getLanguage().getProcessor().toString().equals("AARCH64");
        List<Address> whole = starts.entrySet().stream().filter(e -> e.getValue().function()).map(Map.Entry::getKey).toList();
        aligned = arm && whole.stream().filter(a -> a.getOffset() % ARM_ALIGN == 0).count() >= NEARLY * whole.size();
        AddressSet code = new AddressSet();
        for (MemoryBlock b : p.getMemory().getBlocks()) {
            if (b.isExecute() && b.isInitialized() && !b.isExternalBlock()) code.add(b.getStart(), b.getEnd());
        }
        for (Map.Entry<Address, UnwindTable.Entry> e : starts.entrySet()) {
            Address end = e.getValue().end();
            if (end != null) code.delete(e.getKey(), end.previous());
        }
        between = code;
    }

    /** How many functions there are more. */
    static int run(Program p, NavigableMap<Address, UnwindTable.Entry> starts, TaskMonitor m) throws CancelledException {
        if (starts.isEmpty() ? !Fill.has(p) : !PeLoader.PE_NAME.equals(p.getExecutableFormat())) return 0;
        Leaves l = new Leaves(p, starts, m);
        return l.jumpedTo() + l.rest() + l.shared();
    }

    /** What an entry's code jumps to. */
    private int jumpedTo() throws CancelledException {
        Set<Address> found = new TreeSet<>();
        Set<Function> tooLong = new LinkedHashSet<>();
        for (Function f : fm.getFunctions(true)) {
            m.checkCancelled();
            if (between.contains(f.getEntryPoint()) || !between.intersects(f.getBody())) continue;
            for (Instruction in : p.getListing().getInstructions(f.getBody().subtract(f.getBody().intersect(between)), true)) {
                if (!NoReturn.jumps(in) || in.getFlows().length != 1 || !between.contains(in.getFlows()[0])) continue;
                Address t = in.getFlows()[0];
                if (!found.contains(t) && piece(t)) continue;
                found.add(t);
                tooLong.add(f);
            }
        }
        int n = 0;
        for (Address t : found) if (fm.getFunctionAt(t) == null && Entries.make(p, t, m)) n++;
        Unwind.fix(p, tooLong, m);
        return n;
    }

    /** What nothing in the table leads to. */
    private int rest() throws CancelledException {
        Set<Function> whole = new LinkedHashSet<>();
        AddressSet through = arm ? through() : new AddressSet();
        for (Function f : functions(between)) {
            m.checkCancelled();
            if (f.isDeleted()) continue;
            Address a = f.getEntryPoint();
            if (table && Unwind.unnamed(f) && part(a, back(f))) {
                give(a, f.getBody().intersect(between).getRangeContaining(a).getMaxAddress(), whole);
                // whose it is may not be known yet
                if (!f.isDeleted()) drop(f);
            }
        }
        Unwind.fix(p, whole, m);
        AddressSet known = new AddressSet();
        for (Function f : functions(between)) {
            m.checkCancelled();
            // On ARM64 code that only jumps lead to may be the end of what is before it.
            List<Instruction> jumps = arm && Unwind.unnamed(f) ? Unwind.jumps(p, f.getEntryPoint()) : null;
            if (jumps == null || jumps.isEmpty()) known.add(f.getBody());
        }
        int n = 0;
        for (Unread.Run run : unread.all(between.union(through).subtract(known))) {
            m.checkCancelled();
            Address a = run.start();
            if (table && (UnwindTable.around(starts, a) != null || fm.getFunctionContaining(a) != null)) continue;
            if (table && part(a, run.back())) {
                whole.clear();
                give(a, run.end(), whole);
                Unwind.fix(p, whole, m);
            } else if (through.intersects(a, run.end())) {
                if (misplaced(a)) continue;
                for (Function f : functions(new AddressSet(a, run.end()))) if (Unwind.unnamed(f)) drop(f);
                if (Entries.make(p, a, m)) n++;
            } else if ((run.hop() || (table ? run.leaf() : Fill.between(p, a, run.end()))) && !misplaced(a) && Entries.make(p, a, m)) {
                n++;
            }
        }
        return n;
    }

    /** The code from `a` to `end` is of the function that jumps there. */
    private void give(Address a, Address end, Set<Function> whole) throws CancelledException {
        Unwind.part(p, starts, a, new UnwindTable.Entry(false, end.next(), true, null), new HashSet<>(), whole, m);
    }

    /** There is no function: what jumps there doesn't call it. */
    private void drop(Function f) {
        List<Instruction> jumps = Unwind.jumps(p, f.getEntryPoint());
        Prog.remove(p, f.getEntryPoint());
        if (jumps != null) Unwind.jump(jumps);
    }

    private List<Function> functions(AddressSetView in) {
        List<Function> out = new ArrayList<>();
        fm.getFunctions(in, true).forEach(out::add);
        return out;
    }

    /** The code at `t` is a piece of a function, not one. */
    private boolean piece(Address t) {
        if (!table || fm.getFunctionAt(t) != null) return false;
        Unread.Run run = unread.at(t, between.getRangeContaining(t).getMaxAddress());
        return part(t, run != null && run.back());
    }

    /** The code at `a`, which may jump `back`, is a part of what jumps there:
     *  nothing uses it as a function, and it does, or all of them do so on a
     *  condition (of 90 such places in CPython for x64 all are parts). */
    private boolean part(Address a, boolean back) {
        List<Instruction> jumps = Unwind.jumps(p, a);
        if (jumps == null || jumps.isEmpty()) return false;
        for (Reference r : p.getReferenceManager().getReferencesTo(a)) {
            if (r.getReferenceType().isData() && p.getListing().getInstructionContaining(r.getFromAddress()) == null) return false;
        }
        return back || misplaced(a) || jumps.stream().allMatch(this::asks);
    }

    /** `in` jumps on a condition, itself or as the linker's jump behind one. */
    private boolean asks(Instruction in) {
        return in.getPrototype().getFlowType(in.getInstructionContext()).isConditional() || Pdata.fromIsland(p, starts, in);
    }

    /** What one function has as its own code, as it ends with a jump there,
     *  and another ends with a jump to as well. */
    private int shared() throws CancelledException {
        Map<Address, Function> found = new TreeMap<>();
        for (Function f : fm.getFunctions(true)) {
            m.checkCancelled();
            AddressSetView own = f.getBody().intersect(between);
            for (Address t : p.getReferenceManager().getReferenceDestinationIterator(own, true)) {
                if (!t.equals(f.getEntryPoint()) && ended(f, t)) found.put(t, f);
            }
        }
        int n = 0;
        for (Map.Entry<Address, Function> e : found.entrySet()) {
            if (!Entries.make(p, e.getKey(), m)) continue;
            n++;
            Unwind.fix(p, Set.of(e.getValue()), m);
        }
        return n;
    }

    /** Only plain jumps lead to `t` in `f`, one of them from another. */
    private boolean ended(Function f, Address t) {
        boolean other = false;
        for (Reference r : p.getReferenceManager().getReferencesTo(t)) {
            Instruction in = p.getListing().getInstructionAt(r.getFromAddress());
            if (in == null) continue;
            if (r.getReferenceType() != RefType.UNCONDITIONAL_JUMP || Pdata.fromIsland(p, starts, in)) return false;
            Function g = fm.getFunctionContaining(in.getMinAddress());
            if (g == null || UnwindTable.partial(starts, g.getEntryPoint())) return false;
            other |= !g.equals(f);
        }
        Instruction first = p.getListing().getInstructionAt(t);
        if (!other || first == null || first.getFallFrom() != null || misplaced(t)) return false;
        Unread.Run run = unread.at(t, between.getRangeContaining(t).getMaxAddress());
        return run != null && run.leaf() && !run.back();
    }

    /** On ARM64: none starts there, but a linker's jump, or the code before
     *  runs on to it. */
    private boolean misplaced(Address a) {
        if (!arm) return false;
        if (aligned && a.getOffset() % ARM_ALIGN != 0) return !Pdata.linkers(p, a);
        Instruction last = p.getListing().getInstructionBefore(a);
        if (last == null || !a.equals(last.getMaxAddress().next())) return false;
        return NoReturn.fast(last) || last.hasFallthrough() && !last.getFlowType().isCall() && !Gaps.padding(last);
    }

    /** The parts right behind code no entry is of. */
    private AddressSet through() {
        AddressSet out = new AddressSet();
        for (Map.Entry<Address, UnwindTable.Entry> e : starts.entrySet()) {
            Address t = e.getKey(), before = t.previous();
            if (!e.getValue().function() && e.getValue().end() != null && before != null && (between.contains(before) || out.contains(before))) out.add(t, e.getValue().end().previous());
        }
        return out;
    }

    /** `f` jumps into the middle of another. */
    private boolean back(Function f) {
        for (Instruction in : p.getListing().getInstructions(f.getBody(), true)) {
            if (!NoReturn.jumps(in)) continue;
            for (Address to : in.getFlows()) {
                Function g = fm.getFunctionContaining(to);
                if (g != null && !g.equals(f) && !g.getEntryPoint().equals(to)) return true;
            }
        }
        return false;
    }
}
