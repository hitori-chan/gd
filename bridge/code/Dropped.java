package bridge.code;

import java.util.*;

import bridge.program.Constants;

import ghidra.program.model.lang.Register;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Program;
import ghidra.program.model.pcode.PcodeOp;
import ghidra.program.model.pcode.Varnode;
import ghidra.program.model.symbol.Reference;

/** The reads a function's C leaves out: of a value nothing uses, as a
 *  driver reads a device's register for what reading it does. The
 *  decompiler removes them and says nothing, so they are read from the
 *  instructions: a register and an offset, what the register holds unknown. */
final class Dropped {
    /** A read at `at` of `size` bytes, `off` from what `register` holds. */
    record Read(long at, int size, String register, long off) {}

    /** What is known of a value: what `of` held as instruction `since` set
     *  it (-1: on entry; -2: not known which), plus `off`; `of` null: a
     *  number. */
    private record Sum(Register of, int since, long off) {
        Sum plus(long more) {
            return new Sum(of, since, off + more);
        }
    }

    private final Program p;
    private final Register sp;
    /** The registers' values, along straight-line code; and, of one the
     *  function sets in a single place, from there on. */
    private final Map<Register, Sum> now = new HashMap<>(), once = new HashMap<>();
    /** What an instruction has in its temporaries. */
    private final Map<Varnode, Sum> temps = new HashMap<>();
    /** The registers that hold a place in the frame. */
    private final Set<Register> frame = new HashSet<>();
    /** Temporaries read from the frame. */
    private final Set<Varnode> spilled = new HashSet<>();

    private Dropped(Program p) {
        this.p = p;
        sp = p.getCompilerSpec().getStackPointer();
    }

    /** The reads of `f` at instructions the C has none at. `shown`: where it
     *  has one, of how many bytes. */
    static List<Read> of(Program p, Function f, Map<Long, Integer> shown) {
        return new Dropped(p).reads(f, shown);
    }

    private List<Read> reads(Function f, Map<Long, Integer> shown) {
        Map<Read, Sum> found = new LinkedHashMap<>();
        // Reads the C has as wider than the instruction: of a value in pieces
        // (ldrb, ldrh, ldr), which are the reads beside it.
        List<Map.Entry<Sum, Integer>> wide = new ArrayList<>();
        List<Instruction> code = new ArrayList<>();
        Map<Register, Integer> sets = new HashMap<>(); // in how many places
        for (Instruction in : p.getListing().getInstructions(f.getBody(), true)) {
            code.add(in);
            Set<Register> here = new HashSet<>();
            for (Object o : in.getResultObjects()) if (o instanceof Register r) here.add(r.getBaseRegister());
            for (Register r : here) sets.merge(r, 1, Integer::sum);
        }
        Instruction prev = null;
        for (int i = 0; i < code.size(); i++) {
            Instruction in = code.get(i);
            if (prev == null || !in.getMinAddress().equals(prev.getFallThrough()) || Constants.jumpedTo(p, in)) {
                now.clear();
                now.putAll(once);
            }
            prev = in;
            temps.clear();
            spilled.clear();
            Integer has = shown.get(in.getMinAddress().getOffset());
            boolean skip = in.getFlowType().isCall() || in.getFlowType().isJump() || refers(in);
            for (PcodeOp op : in.getPcode()) {
                if (op.getOpcode() == PcodeOp.LOAD && !skip) {
                    Sum s = sum(op.getInput(1), sets);
                    int size = op.getOutput().getSize();
                    if (s != null && s.of != null && !inFrame(s)) {
                        if (has == null) found.put(new Read(in.getMinAddress().getOffset(), size, s.of.getName(), s.off), s);
                        else if (has > size) wide.add(Map.entry(s, has));
                    }
                }
                set(op, i, sets);
            }
        }
        found.values().removeIf(s -> wide.stream().anyMatch(w -> w.getKey().of.equals(s.of) && w.getKey().since == s.since
            && Math.abs(w.getKey().off - s.off) < w.getValue()));
        return new ArrayList<>(found.keySet());
    }

    /** What `op` sets. */
    private void set(PcodeOp op, int i, Map<Register, Integer> sets) {
        Varnode to = op.getOutput();
        if (to == null) return;
        Sum v = value(op, sets);
        Register r = to.isRegister() ? whole(to) : null;
        // A register given back at an exit: code after it, for another way
        // through the function, still has the frame's.
        boolean back = op.getOpcode() == PcodeOp.LOAD ? inFrame(sum(op.getInput(1), sets)) : spilled.contains(op.getInput(0));
        if (r == null) {
            if (back) spilled.add(to);
            if (v == null) temps.remove(to);
            else temps.put(to, v);
            return;
        }
        if (r.equals(sp)) return;
        if (framed(op, sets)) frame.add(r);
        else if (!back) frame.remove(r);
        Sum is = v != null ? v : new Sum(r, i, 0);
        now.put(r, is);
        if (sets.getOrDefault(r, 0) == 1) once.put(r, is);
    }

    /** It refers to memory the program has, or to its frame: a constant's
     *  pool, a global, a spilled value. */
    private static boolean refers(Instruction in) {
        for (Reference r : in.getReferencesFrom()) {
            if (r.isStackReference() || r.isMemoryReference() && !r.getReferenceType().isFlow()) return true;
        }
        return false;
    }

    private Sum value(PcodeOp op, Map<Register, Integer> sets) {
        Varnode a = op.getInput(0), b = op.getNumInputs() > 1 ? op.getInput(1) : null;
        switch (op.getOpcode()) {
            case PcodeOp.COPY, PcodeOp.INT_ZEXT, PcodeOp.INT_SEXT, PcodeOp.SUBPIECE -> {
                return sum(a, sets);
            }
            case PcodeOp.INT_ADD, PcodeOp.INT_SUB -> {
                Sum x = sum(a, sets), y = sum(b, sets);
                boolean minus = op.getOpcode() == PcodeOp.INT_SUB;
                if (x == null || y == null) return null;
                return y.of == null ? x.plus(minus ? -y.off : y.off) : x.of == null && !minus ? y.plus(x.off) : null;
            }
            case PcodeOp.INT_OR -> { // of a number's parts
                Sum x = sum(a, sets), y = sum(b, sets);
                return x != null && y != null && x.of == null && y.of == null ? new Sum(null, 0, x.off | y.off) : null;
            }
            case PcodeOp.INT_LEFT -> {
                Sum x = sum(a, sets), y = sum(b, sets);
                return x != null && y != null && x.of == null && y.of == null && y.off >= 0 && y.off < 64
                    ? new Sum(null, 0, x.off << y.off) : null;
            }
            default -> {
                return null;
            }
        }
    }

    private Sum sum(Varnode v, Map<Register, Integer> sets) {
        if (v.isConstant()) return new Sum(null, 0, Place.signed(v));
        Register r = v.isRegister() ? whole(v) : null;
        if (r == null) return temps.get(v);
        Sum s = now.get(r);
        // one never set is as on entry; what set another isn't known here
        return s != null ? s : new Sum(r, sets.containsKey(r) ? -2 : -1, 0);
    }

    private boolean inFrame(Sum s) {
        return s != null && s.of != null && (s.of.equals(sp) || frame.contains(s.of));
    }

    private Register whole(Varnode v) {
        Register r = p.getLanguage().getRegister(v.getAddress(), v.getSize());
        return r == null ? null : r.getBaseRegister();
    }

    /** `op` makes a place in the frame: of the stack pointer, or of a
     *  register that has one, whatever is added or masked off. */
    private boolean framed(PcodeOp op, Map<Register, Integer> sets) {
        switch (op.getOpcode()) {
            case PcodeOp.COPY, PcodeOp.INT_ADD, PcodeOp.INT_SUB, PcodeOp.INT_AND -> {
                return inFrame(sum(op.getInput(0), sets));
            }
            default -> {
                return false;
            }
        }
    }
}
