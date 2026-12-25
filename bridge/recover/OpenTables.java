package bridge.recover;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.NavigableSet;
import java.util.Set;

import bridge.program.Constants;
import bridge.program.Registers;
import bridge.program.Unread;

import ghidra.app.cmd.disassemble.DisassembleCommand;
import ghidra.app.util.PseudoDisassembler;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressOutOfBoundsException;
import ghidra.program.model.address.AddressRange;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.lang.Register;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Listing;
import ghidra.program.model.listing.Program;
import ghidra.program.model.pcode.PcodeOp;
import ghidra.program.model.pcode.Varnode;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.SourceType;
import ghidra.program.util.ContextEvaluatorAdapter;
import ghidra.program.util.SymbolicPropogator;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

/** Switches Ghidra finds no size for, so that it gives up and leaves the
 *  cases out of the function. Some have no check of the index: the compiler
 *  knows its range (an enum in Rust, a `default` that can't be reached in
 *  C). The unwind tables say how far the function goes: the table has the
 *  entries that lead into it. In unoptimised code the index checked goes
 *  through the stack to the table: without unwind tables, the check is
 *  the size, and every entry must lead into the function. */
final class OpenTables {
    private final Program p;
    private final Cases given;
    /** The jumps read, with the size their function had then: a round needn't
     *  read one again before more of its code is known. */
    private final Map<Address, Long> seen = new HashMap<>();
    /** Ghidra's constants of the function read last: one may have several
     *  switches. */
    private SymbolicPropogator flow;
    private Function flowOf;

    OpenTables(Program p, Cases given) {
        this.p = p;
        this.given = given;
    }

    /** Instructions before the jump that can compute its target. */
    private static final int WINDOW = 24;
    /** Those that can compute the entry's address of the index. */
    private static final int STEPS = 6;
    /** Entries past this are no switch. */
    private static final int MAX_CASES = 1024;

    /** The switches read. `starts`: where the unwind tables say functions
     *  start; none where there are no such tables. */
    int run(NavigableSet<Address> starts, TaskMonitor m) throws CancelledException {
        flowOf = null; // by the code of the round before
        List<Instruction> jumps = new ArrayList<>();
        for (Function f : p.getFunctionManager().getFunctions(true)) {
            if (f.isThunk()) continue;
            // Ghidra may have read one case and no more.
            for (Instruction in : given.computed.of(f, m)) if (Cases.of(in).size() < 2) jumps.add(in);
        }
        int n = 0;
        for (Instruction jump : jumps) {
            m.checkCancelled();
            Function f = p.getFunctionManager().getFunctionContaining(jump.getMinAddress());
            if (f == null) continue;
            boolean told = !starts.isEmpty();
            Address lo = told ? starts.floor(jump.getMinAddress()) : f.getEntryPoint(), hi = told ? starts.higher(jump.getMinAddress()) : next(jump);
            Long size = f.getBody().getNumAddresses();
            if (size.equals(seen.put(jump.getMinAddress(), size))) continue;
            // a table may name what isn't in memory
            MemoryBlock b = lo == null ? null : p.getMemory().getBlock(lo);
            if (b == null || !b.contains(jump.getMinAddress())) continue;
            if (hi == null || !hi.hasSameAddressSpace(lo)) hi = p.getMemory().getBlock(lo).getEnd();
            List<Address> cases = cases(f, jump, lo, hi, !told, m);
            Set<Address> had = Cases.of(jump);
            // Every entry may lead to one place, which Ghidra has.
            if (cases == null || had.containsAll(cases) || !new HashSet<>(cases).containsAll(had)) continue;
            given.give(f, jump, cases, m);
            n++;
        }
        return n;
    }

    /** Where the function after `jump` starts, or null. Not one Ghidra made
     *  by its first bytes alone: a case may start with the same. */
    private Address next(Instruction jump) {
        for (Function f : p.getFunctionManager().getFunctions(jump.getMaxAddress().next(), true)) {
            Address a = f.getEntryPoint();
            if (f.getSymbol().getSource() != SourceType.DEFAULT || p.getReferenceManager().hasReferencesTo(a)) return a;
        }
        return null;
    }

    /** Where `jump` goes for each index from 0 on, while that is in
     *  [lo, hi); `checked`: for each the code before lets through, and all
     *  of those are. Null when it isn't by a table. */
    private List<Address> cases(Function f, Instruction jump, Address lo, Address hi, boolean checked, TaskMonitor m) throws CancelledException {
        List<Instruction> code = before(p, jump, lo);
        int size = checked ? size(code) : MAX_CASES;
        if (size < 2) return null;
        List<Registers> known = new ArrayList<>(); // before each
        Registers r = new Registers(p);
        for (Instruction in : code) {
            known.add(r.copy());
            r.run(in);
        }
        for (int load = code.size() - 1; load >= 0; load--) {
            if (!loads(code.get(load))) continue;
            // The index is what the load, or a step to its address, needs.
            for (int from = load; from >= 0 && from > load - STEPS; from--) {
                Set<Varnode> need = known.get(from).unknown(code.get(from));
                // The table's own address may be from further up.
                Set<Varnode> given = new HashSet<>(need);
                for (int i = from + 1; i <= load; i++) given.addAll(known.get(i).unknown(code.get(i)));
                for (Varnode index : need) {
                    Registers at = known.get(from).copy();
                    if (given.size() > 1) {
                        if (!f.equals(flowOf)) {
                            flow = flow(f, m);
                            flowOf = f;
                        }
                        for (Varnode v : given) if (!v.equals(index)) constant(p, flow, code.get(from).getMinAddress(), v, at);
                    }
                    List<Address> out = entries(code.subList(from, code.size()), load - from, at, index, lo, hi, size, checked, m);
                    if (out != null) return out;
                }
            }
        }
        return null;
    }

    /** How many values the last check in `code` lets through, from 0 on: of
     *  a register against a number (`sub eax,8; ja`). 0 for no such check. */
    private int size(List<Instruction> code) {
        for (int branch = code.size() - 1; branch > 0; branch--) {
            Instruction in = code.get(branch);
            if (!in.getFlowType().isConditional()) continue;
            // the comparison, in it or before
            for (int by = branch; by >= 0 && by > branch - STEPS; by--) {
                Map<Varnode, Varnode> low = new HashMap<>(); // a temporary → the register or number in it
                for (PcodeOp op : code.get(by).getPcode()) {
                    if (narrows(op)) low.put(op.getOutput(), low.getOrDefault(op.getInput(0), op.getInput(0)));
                    if (op.getOpcode() != PcodeOp.INT_LESS && op.getOpcode() != PcodeOp.INT_LESSEQUAL) continue;
                    Varnode a = low.getOrDefault(op.getInput(0), op.getInput(0)), b = low.getOrDefault(op.getInput(1), op.getInput(1));
                    Varnode of = a.isConstant() ? b : a;
                    long k = (a.isConstant() ? a : b).getOffset();
                    if (!of.isRegister() || a.isConstant() == b.isConstant() || k < 1 || k >= MAX_CASES) continue;
                    // goes on with 0 to k or k-1, and no more
                    for (long n = k + 1; n >= k; n--) if (passes(code, by, branch, of, 0) && passes(code, by, branch, of, n - 1) && !passes(code, by, branch, of, n)) return (int) n;
                }
            }
            return 0;
        }
        return 0;
    }

    /** `op` leaves a small number as it is, in a temporary of another
     *  width. */
    private static boolean narrows(PcodeOp op) {
        if (op.getOutput() == null || !op.getOutput().isUnique()) return false;
        return switch (op.getOpcode()) {
            case PcodeOp.COPY, PcodeOp.INT_ZEXT -> true;
            case PcodeOp.SUBPIECE -> op.getInput(1).getOffset() == 0;
            default -> false;
        };
    }

    /** `code` goes on after its instruction `branch` when `of` is `v`
     *  before the one `by`. */
    private boolean passes(List<Instruction> code, int by, int branch, Varnode of, long v) {
        Registers r = new Registers(p);
        r.set(of, v);
        // PowerPC's copies an overflow from before into the result
        for (Varnode other : r.unknown(code.get(by))) r.set(other, 0);
        for (Instruction in : code.subList(by, branch)) r.run(in);
        return Boolean.FALSE.equals(r.taken(code.get(branch)));
    }

    private boolean loads(Instruction in) {
        for (PcodeOp op : in.getPcode()) if (Registers.reads(p, op)) return true;
        return false;
    }

    /** Ghidra's constants over all of `f`, but no references by them. */
    private SymbolicPropogator flow(Function f, TaskMonitor m) throws CancelledException {
        SymbolicPropogator out = new SymbolicPropogator(p, true);
        out.flowConstants(f.getEntryPoint(), given.once(f, m), new ContextEvaluatorAdapter(), false, m);
        return out;
    }

    private static void constant(Program p, SymbolicPropogator flow, Address at, Varnode v, Registers to) {
        Register r = p.getLanguage().getRegister(v.getAddress(), v.getSize());
        SymbolicPropogator.Value c = r == null ? null : flow.getRegisterValue(at, r);
        if (c != null && !c.isRegisterRelativeValue()) to.set(v, c.getValue());
    }

    /** `code`, whose instruction `read` loads the entry, for `index` in
     *  what its first one needs, `at` holding the rest; `size` at most, or, `checked`, as many. */
    private List<Address> entries(List<Instruction> code, int read, Registers at, Varnode index, Address lo, Address hi, int size, boolean checked, TaskMonitor m) {
        AddressSet made = new AddressSet();
        List<Address> out = new ArrayList<>();
        Set<Address> own = new HashSet<>(); // what this code refers to the table from
        for (Instruction in : code) own.add(in.getMinAddress());
        Registers.Load last = null;
        try {
            for (long i = 0; i < size; i++) {
                Registers r = at.copy();
                r.set(index, i);
                for (Instruction in : code.subList(0, read)) r.run(in);
                Registers.Load entry = r.loads(code.get(read));
                if (entry == null || last != null && (entry.at() - last.at() < entry.size() || another(p, lo.getNewAddress(entry.at()), own))) break;
                last = entry;
                Long to = null;
                for (Instruction in : code.subList(read, code.size())) to = r.run(in);
                Address t = to == null ? null : lo.getNewAddress(to);
                if (t == null || t.compareTo(lo) < 0 || t.compareTo(hi) >= 0 || !starts(t, made, m)) break;
                out.add(t);
            }
        } catch (AddressOutOfBoundsException e) {
            // no such address
        }
        if (out.size() >= 2 && (!checked || out.size() == size)) return out;
        for (AddressRange r : made) p.getListing().clearCodeUnits(r.getMinAddress(), r.getMaxAddress(), false);
        return null;
    }

    /** An instruction starts at `t`. The code there is disassembled, into
     *  `made`, so that a later entry into the middle of one shows. */
    private boolean starts(Address t, AddressSet made, TaskMonitor m) {
        Listing l = p.getListing();
        if (l.getInstructionContaining(t) == null) {
            if (l.getDefinedDataContaining(t) != null) return false;
            if (Unread.inThumb(p, t)) PseudoDisassembler.setTargetContextForDisassembly(p, t.add(1));
            DisassembleCommand read = new DisassembleCommand(t, null, true);
            read.applyTo(p, m);
            made.add(read.getDisassembledAddressSet());
        }
        return l.getInstructionAt(t) != null;
    }

    /** Something else starts at `a`: other code refers to it. */
    private static boolean another(Program p, Address a, Set<Address> own) {
        for (Reference r : p.getReferenceManager().getReferencesTo(a)) {
            if (!own.contains(r.getFromAddress()) && p.getListing().getInstructionAt(r.getFromAddress()) != null) return true;
        }
        return false;
    }

    /** The straight-line code up to `jump`, with it. */
    private static List<Instruction> before(Program p, Instruction jump, Address lo) {
        List<Instruction> out = new ArrayList<>();
        out.add(jump);
        for (Instruction in = jump; out.size() < WINDOW; ) {
            Instruction prev = in.getPrevious();
            if (Constants.jumpedTo(p, in) || prev == null || prev.getMinAddress().compareTo(lo) < 0 || !in.getMinAddress().equals(prev.getFallThrough())
                    || prev.getFlowType().isCall()) break;
            out.add(0, prev);
            in = prev;
        }
        return out;
    }
}
