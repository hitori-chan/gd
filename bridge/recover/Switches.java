package bridge.recover;

import java.util.HashSet;
import java.util.Set;

import ghidra.program.model.lang.Register;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.pcode.PcodeOp;
import ghidra.program.model.pcode.Varnode;

/** Code that goes on with another stack, as a scheduler's does (Go's
 *  `mcall`, which every goroutine that waits calls): it ends in what it finds
 *  there, and yet returns to its caller, once another takes the stack it
 *  left. */
final class Switches {
    private Switches() {}

    /** Instructions between the one that loads the pointer and this. */
    private static final int NEAR = 4;

    /** `in` takes the stack's pointer out of an object's memory. */
    static boolean at(Instruction in) {
        Register sp = in.getProgram().getCompilerSpec().getStackPointer();
        if (sp == null) return false;
        Value v = value(in, sp, sp);
        if (v == null || v.loaded) return v != null;
        Instruction by = in.getPrevious();
        for (int i = 0; i < NEAR && by != null && !v.from.isEmpty(); i++, by = by.getPrevious()) {
            for (Register r : Set.copyOf(v.from)) {
                Value w = value(by, r, sp);
                if (w == null) continue;
                if (w.loaded) return true;
                v.from.remove(r);
            }
        }
        return false;
    }

    /** What a register gets: something out of memory, by an address that is
     *  neither fixed (a start-up's own stack) nor on the stack (PowerPC's
     *  way back to the caller's); and else the registers it comes from. */
    private record Value(boolean loaded, Set<Register> from) {}

    /** What `in` puts in `to`; null if nothing. */
    private static Value value(Instruction in, Register to, Register sp) {
        Set<Varnode> loaded = new HashSet<>(), own = new HashSet<>();
        Value out = null;
        for (PcodeOp op : in.getPcode()) {
            Varnode v = op.getOutput();
            if (v == null) continue;
            boolean load = op.getOpcode() == PcodeOp.LOAD, by = false, stack = false;
            Set<Register> from = new HashSet<>();
            for (int i = load ? 1 : 0; i < op.getNumInputs(); i++) {
                Varnode a = op.getInput(i);
                Register r = register(in, a);
                if (r != null) from.add(r);
                stack |= own.contains(a) || sp.equals(r);
                by |= loaded.contains(a) || load && !a.isConstant();
            }
            by &= !(load && stack);
            if (by) loaded.add(v);
            else loaded.remove(v);
            if (stack && !load) own.add(v);
            else own.remove(v);
            if (to.equals(register(in, v))) out = new Value(by, load || stack ? new HashSet<>() : from);
        }
        return out;
    }

    private static Register register(Instruction in, Varnode v) {
        Register r = v.isRegister() ? in.getProgram().getRegister(v) : null;
        return r == null ? null : r.getBaseRegister();
    }
}
