package bridge.recover;

import java.util.ArrayList;
import java.util.HashSet;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.NavigableMap;
import java.util.Set;

import bridge.program.Cells;
import bridge.program.Handlers;
import bridge.program.Prog;
import bridge.program.Unread;
import bridge.work.ByHand;

import ghidra.app.cmd.disassemble.DisassembleCommand;
import ghidra.app.cmd.function.CreateFunctionCmd;
import ghidra.app.util.PseudoDisassembler;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.listing.FlowOverride;
import ghidra.program.model.data.Undefined;
import ghidra.program.model.listing.Data;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionManager;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.symbol.RefType;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.SourceType;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

/** Functions by the tables an exception is unwound with: the compiler says
 *  there where each function starts, also one nothing refers to. Ghidra
 *  reads the tables and disassembles what they name, and leaves it at that. */
final class Unwind {
    private Unwind() {}

    /** Give each part the compiler moved away (`f.cold`) to its function,
     *  whose body may be from before the part was read. It has an entry of
     *  its own, not always told apart from a function's: then it is one that
     *  only jumps out of one function lead to, one of them on a condition
     *  or a switch's.
     *  How many of them were functions. */
    static int parts(Program p, NavigableMap<Address, UnwindTable.Entry> starts, TaskMonitor m) throws CancelledException {
        int n = 0;
        Set<Address> given = new HashSet<>();
        // One is reached from another, or through the linker's jump.
        for (Set<Function> grow = null; grow == null || !grow.isEmpty(); ) {
            grow = new LinkedHashSet<>();
            n += parts(p, starts, given, grow, m);
            fix(p, grow, m);
        }
        return n;
    }

    /** Have the code read that the table names and nobody has. Where a debug
     *  file has a symbol (`f.cold`) Ghidra puts a byte of data, of no type,
     *  and then reads none. ARM's table doesn't say which are Thumb.
     *  Whether there was any. */
    static boolean read(Program p, NavigableMap<Address, UnwindTable.Entry> starts, TaskMonitor m) throws CancelledException {
        if (p.getRegister("TMode") != null) return false;
        AddressSet todo = new AddressSet();
        for (Address t : starts.keySet()) {
            m.checkCancelled();
            MemoryBlock b = p.getMemory().getBlock(t);
            if (b == null || !b.isExecute() || !b.isInitialized() || b.isExternalBlock() || p.getListing().getInstructionContaining(t) != null) continue;
            Data d = p.getListing().getDefinedDataAt(t);
            if (d != null && d.getLength() == 1 && Undefined.isUndefined(d.getDataType())) p.getListing().clearCodeUnits(t, t, false);
            if (p.getListing().getUndefinedDataAt(t) != null) todo.add(t);
        }
        return !todo.isEmpty() && new DisassembleCommand(todo, null, true).applyTo(p, m);
    }

    private static int parts(Program p, NavigableMap<Address, UnwindTable.Entry> starts, Set<Address> given, Set<Function> grow, TaskMonitor m) throws CancelledException {
        FunctionManager fm = p.getFunctionManager();
        int n = 0;
        for (Map.Entry<Address, UnwindTable.Entry> e : starts.entrySet()) {
            m.checkCancelled();
            Address t = e.getKey();
            if (e.getValue().sure()) {
                if (!e.getValue().function() && !given.contains(t)) n += part(p, starts, t, e.getValue(), given, grow, m);
                continue;
            }
            Function in = fm.getFunctionContaining(t);
            if (e.getValue().end() == null || in != null && (!in.getEntryPoint().equals(t) || !unnamed(in)) || p.getListing().getInstructionAt(t) == null) continue;
            List<Instruction> jumps = jumps(p, t);
            if (jumps == null || jumps.isEmpty()) continue;
            Set<Function> from = new LinkedHashSet<>();
            boolean asked = !e.getValue().function();
            for (Instruction j : jumps) {
                from.add(fm.getFunctionContaining(j.getMinAddress()));
                asked |= j.getPrototype().getFlowType(j.getInstructionContext()).isConditional() || j.getFlows().length > 1;
            }
            Function whole = from.iterator().next();
            if (whole == null && in != null && from.size() == 1 && !e.getValue().function()) {
                // of what handles an exception, which no function has either
                Prog.remove(p, t);
                jump(jumps);
                n++;
                continue;
            }
            if (!asked || from.size() > 1 || whole == null || whole.equals(in) || !given.add(t)) continue;
            if (in != null) {
                Prog.remove(p, t);
                grow.remove(in);
                n++;
            }
            jump(jumps);
            grow.add(whole);
        }
        return n;
    }

    /** The code from `t` to `end`, which the table says is a part, is of the
     *  function that jumps into it, anywhere, not only to its start. Those
     *  Ghidra made in it go: how many. */
    static int part(Program p, NavigableMap<Address, UnwindTable.Entry> starts, Address t, UnwindTable.Entry e, Set<Address> given, Set<Function> grow, TaskMonitor m) throws CancelledException {
        FunctionManager fm = p.getFunctionManager();
        AddressSet code = new AddressSet(t, e.end().previous());
        List<Instruction> jumps = new ArrayList<>();
        Function whole = e.of() == null ? null : fm.getFunctionAt(e.of());
        boolean has = true;
        for (Address to : p.getReferenceManager().getReferenceDestinationIterator(code, true)) {
            m.checkCancelled();
            for (Reference r : p.getReferenceManager().getReferencesTo(to)) {
                Instruction in = r.getReferenceType().isFlow() ? p.getListing().getInstructionAt(r.getFromAddress()) : null;
                if (in == null || !NoReturn.jumps(in)) continue;
                has &= in.getFlowOverride() == FlowOverride.NONE;
                jumps.add(in);
                if (code.contains(in.getMinAddress())) continue;
                if (whole == null) whole = owner(p, starts, in.getMinAddress());
                has &= whole != null && whole.getBody().contains(to);
            }
        }
        Instruction first = p.getListing().getInstructionAt(t);
        if (whole == null) {
            // The table hasn't the code before a frame is set up.
            Address from = first == null || UnwindTable.around(starts, t.previous()) != null ? null : first.getFallFrom();
            if (from == null) return 0;
            whole = owner(p, starts, from);
            has = whole != null && whole.getBody().contains(t);
        }
        if (whole == null) return 0;
        given.add(t);
        int n = 0;
        for (Function f : fm.getFunctions(code, true)) {
            if (f.equals(whole) || !unnamed(f)) continue;
            grow.remove(f);
            Prog.remove(p, f.getEntryPoint());
            n++;
        }
        jump(jumps);
        if (n > 0 || !has) grow.add(whole);
        return n;
    }

    /** The function whose code `a` is, by the table; null for a part that
     *  none has been given yet. */
    private static Function owner(Program p, NavigableMap<Address, UnwindTable.Entry> starts, Address a) {
        FunctionManager fm = p.getFunctionManager();
        Map.Entry<Address, UnwindTable.Entry> e = UnwindTable.around(starts, a);
        if (e != null && e.getValue().surely()) return fm.getFunctionAt(e.getKey());
        Function f = fm.getFunctionContaining(a);
        Map.Entry<Address, UnwindTable.Entry> of = e == null || f == null ? null : UnwindTable.around(starts, f.getEntryPoint());
        return of == null || of.getValue().function() ? f : null;
    }

    /** Where one starts and no function has the code, or one that only
     *  jumps there has it: `jmp [x@GOT]`, a call at a function's end, looks
     *  like a switch's jump. */
    static int run(Program p, NavigableMap<Address, UnwindTable.Entry> starts, TaskMonitor m) throws CancelledException {
        int n = 0;
        AddressSet handlers = Handlers.of(p, m).code();
        for (Map.Entry<Address, UnwindTable.Entry> e : starts.entrySet()) {
            m.checkCancelled();
            if (!e.getValue().function()) continue;
            Address t = e.getKey();
            MemoryBlock b = p.getMemory().getBlock(t);
            // One entry covers all of a .plt.
            if (b == null || !b.isExecute() || !b.isInitialized() || b.isExternalBlock() || b.getName().startsWith(".plt")) continue;
            if (handlers.contains(t)) continue;
            Function in = p.getFunctionManager().getFunctionContaining(t);
            if (in != null && (in.getEntryPoint().equals(t) || !e.getValue().surely() && !usedOutside(p, in, t) && !tail(p, t) && !taken(p, t))) continue;
            if (p.getListing().getDefinedDataContaining(t) != null) continue;
            if (p.getListing().getInstructionAt(t) == null) {
                if (p.getListing().getInstructionContaining(t) != null) continue;
                if (Unread.inThumb(p, t)) PseudoDisassembler.setTargetContextForDisassembly(p, t.add(1));
            }
            if (Entries.make(p, t, m)) n++;
        }
        return n;
    }

    /** Take back a function Ghidra made of code inside an entry, or of all
     *  of one that is a part. A switch's case that makes room for a call's
     *  arguments (`sub rsp, 8`) after a jump looks like a function's start;
     *  and a jump past another function's start, into a part the compiler
     *  moved away or back, like a call at a function's end. One with a name
     *  stays, and one that is used as a function: assembly has such. */
    static int inside(Program p, NavigableMap<Address, UnwindTable.Entry> starts, TaskMonitor m) throws CancelledException {
        FunctionManager fm = p.getFunctionManager();
        List<Address> wrong = new ArrayList<>();
        Set<Address> whose = new LinkedHashSet<>(); // code of the functions they are parts of
        for (Function f : fm.getFunctions(true)) {
            m.checkCancelled();
            Address a = f.getEntryPoint();
            Map.Entry<Address, UnwindTable.Entry> e = UnwindTable.around(starts, a);
            if (e == null || e.getKey().equals(a) && e.getValue().function() || p.getMemory().getBlock(a).getName().startsWith(".plt")) continue;
            List<Instruction> jumps = unnamed(f) ? jumps(p, a) : null;
            if (jumps == null || !jumps.stream().allMatch(in -> parts(p, starts, in.getMinAddress(), e))) continue;
            wrong.add(a);
            whose.add(e.getKey());
            jump(jumps);
            for (Instruction in : jumps) whose.add(in.getMinAddress());
        }
        for (Address a : wrong) Prog.remove(p, a);
        Set<Function> grow = new LinkedHashSet<>();
        for (Address a : whose) if (fm.getFunctionContaining(a) != null) grow.add(fm.getFunctionContaining(a));
        fix(p, grow, m);
        return wrong.size();
    }

    static void fix(Program p, Set<Function> functions, TaskMonitor m) throws CancelledException {
        for (Function f : functions) {
            m.checkCancelled();
            if (!f.isDeleted()) CreateFunctionCmd.fixupFunctionBody(p, f, m);
        }
    }

    /** Nothing but the analysis says that it is a function. */
    static boolean unnamed(Function f) {
        return (f.getSymbol().getSource() == SourceType.DEFAULT || cut(f)) && !f.getSymbol().isExternalEntryPoint() && !ByHand.has(f);
    }

    /** Its name says that it is a part: Ghidra makes a function where it
     *  demangles one. */
    private static boolean cut(Function f) {
        return f.getSymbol().getSource() == SourceType.ANALYSIS && f.getName().endsWith("[clone_.cold]");
    }

    /** They are no calls, as the analysis has it; another override is
     *  somebody's. */
    static void jump(List<Instruction> jumps) {
        for (Instruction in : jumps) if (in.getFlowOverride() == FlowOverride.CALL_RETURN) in.setFlowOverride(FlowOverride.NONE);
    }

    /** What jumps to `a`; null where something uses it as a function: a
     *  call, code that takes its address. A table's pointer may be a
     *  switch's. */
    static List<Instruction> jumps(Program p, Address a) {
        List<Instruction> out = new ArrayList<>();
        for (Reference r : p.getReferenceManager().getReferencesTo(a)) {
            if (Cells.inGot(p, r.getFromAddress())) return null;
            Instruction in = p.getListing().getInstructionContaining(r.getFromAddress());
            if (in == null || !r.getReferenceType().isFlow() && Pdata.island(p, in.getMinAddress().subtractWrap(4))) continue;
            if (!r.getReferenceType().isFlow() || !NoReturn.jumps(in)) return null;
            out.add(in);
        }
        return out;
    }

    /** `from` is in `e`, or one of the two is in a part of a function. */
    private static boolean parts(Program p, NavigableMap<Address, UnwindTable.Entry> starts, Address from, Map.Entry<Address, UnwindTable.Entry> e) {
        Map.Entry<Address, UnwindTable.Entry> of = UnwindTable.around(starts, from);
        return of != null && (of.getKey().equals(e.getKey()) || !whole(p, of) || !whole(p, e));
    }

    /** The entry is a function's own, not one of a part of it. */
    private static boolean whole(Program p, Map.Entry<Address, UnwindTable.Entry> e) {
        return e.getValue().function() && p.getFunctionManager().getFunctionAt(e.getKey()) != null;
    }

    /** Only jumps without a condition lead to `t`: calls at the ends of
     *  functions. */
    private static boolean tail(Program p, Address t) {
        boolean any = false;
        for (Reference r : p.getReferenceManager().getReferencesTo(t)) {
            // The tables' own are flows too, by Ghidra's types.
            if (!r.getReferenceType().isFlow() || p.getListing().getInstructionAt(r.getFromAddress()) == null) continue;
            if (r.getReferenceType() != RefType.UNCONDITIONAL_JUMP) return false;
            any = true;
        }
        return any;
    }

    /** Code takes the address of `t`. */
    private static boolean taken(Program p, Address t) {
        for (Reference r : p.getReferenceManager().getReferencesTo(t)) {
            if (!r.getReferenceType().isFlow() && p.getListing().getInstructionAt(r.getFromAddress()) != null) return true;
        }
        return false;
    }

    /** The GOT has `t`, or code out of `f` refers to it. */
    private static boolean usedOutside(Program p, Function f, Address t) {
        for (Reference r : p.getReferenceManager().getReferencesTo(t)) {
            Address from = r.getFromAddress();
            Function g = p.getFunctionManager().getFunctionContaining(from);
            if (g == null ? Cells.inGot(p, from) : g != f) return true;
        }
        return false;
    }
}
