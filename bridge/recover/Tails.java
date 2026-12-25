package bridge.recover;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;

import bridge.program.Unread;

import ghidra.app.cmd.function.CreateFunctionCmd;
import ghidra.program.model.address.Address;
import ghidra.program.model.lang.Register;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Program;
import ghidra.program.model.pcode.PcodeOp;
import ghidra.program.model.symbol.RefType;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.SourceType;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

/** Functions others end with a jump to and nothing calls. Ghidra takes a
 *  jump past another function's start for one; on ARM, where a veneer or
 *  hand-written code may jump anywhere, it has that turned off, and the
 *  first function that jumps there takes it in. Two that others call share
 *  no code of their own; nor does one go on past another's start once it
 *  has its caller's `lr` back, nor anything with a linker's veneer. */
final class Tails {
    private Tails() {}

    static int run(Program p, TaskMonitor m) throws CancelledException {
        if (!p.getLanguage().getProcessor().toString().equals("ARM")) return 0;
        Map<Address, Set<Function>> to = new TreeMap<>();
        Set<Address> left = new HashSet<>(); // where functions go that are done
        Map<Function, Boolean> own = new HashMap<>();
        for (Function f : p.getFunctionManager().getFunctions(true)) {
            m.checkCancelled();
            if (f.isThunk()) continue;
            for (Instruction in : p.getListing().getInstructions(f.getBody(), true)) {
                boolean may = in.getFlowType() == RefType.CONDITIONAL_JUMP;
                if (!may && in.getFlowType() != RefType.UNCONDITIONAL_JUMP || in.getFlows().length != 1) continue;
                Address t = in.getFlows()[0];
                if (may && !veneer(p, t)) continue;
                to.computeIfAbsent(t, k -> new LinkedHashSet<>()).add(f);
                if (may) continue;
                if (restored(p, in) && past(p, in.getMinAddress(), t, own)) left.add(t);
            }
        }
        List<Address> found = new ArrayList<>();
        for (Map.Entry<Address, Set<Function>> e : to.entrySet()) {
            m.checkCancelled();
            Address t = e.getKey();
            boolean linker = veneer(p, t);
            if (p.getFunctionManager().getFunctionAt(t) != null || !jumpedTo(p, t, linker)) continue;
            if (left.contains(t) || linker) {
                found.add(t);
                continue;
            }
            if (e.getValue().size() < 2) continue;
            int n = 0;
            for (Function f : e.getValue()) if (own.computeIfAbsent(f, k -> called(p, k))) n++;
            if (n > 1) found.add(t);
        }
        int n = 0;
        for (Address t : found) {
            if (!Entries.make(p, t, m)) continue;
            n++;
            for (Function f : to.get(t)) if (!f.isDeleted()) CreateFunctionCmd.fixupFunctionBody(p, f, m);
        }
        return n;
    }

    /** Instructions between a function's `pop {r7,lr}` and its last jump. */
    private static final int BEHIND = 3;

    /** Right before `jump` the link register gets its old value back from
     *  the stack: whatever comes next returns to this function's caller. */
    private static boolean restored(Program p, Instruction jump) {
        Register lr = p.getRegister("lr");
        Instruction in = jump;
        for (int n = 0; n < BEHIND; n++) {
            Instruction before = in.getPrevious();
            if (before == null || !in.getMinAddress().equals(before.getFallThrough()) || before.getFlowType().isCall()) return false;
            in = before;
            for (PcodeOp op : in.getPcode()) {
                if (op.getOpcode() == PcodeOp.LOAD && lr.getAddress().equals(op.getOutput().getAddress())) return true;
            }
        }
        return false;
    }

    /** From `at` to `t` it is past the start of a function others call. */
    private static boolean past(Program p, Address at, Address t, Map<Function, Boolean> own) {
        boolean back = t.compareTo(at) < 0;
        for (Function f : p.getFunctionManager().getFunctions(back ? at : t, false)) {
            if (f.getEntryPoint().compareTo(back ? t : at) <= 0) return false;
            if (own.computeIfAbsent(f, k -> called(p, k))) return true;
        }
        return false;
    }

    /** Instructions a veneer has at most: `movw ip; movt ip; add ip, pc; bx ip`. */
    private static final int VENEER = 4;

    /** At `t` an address goes to `ip`, the register for linkers to use, or
     *  from a constant to `pc`, and nothing else happens before the jump. */
    private static boolean veneer(Program p, Address t) {
        Register ip = p.getRegister("r12"), pc = p.getRegister("pc");
        Instruction in = p.getListing().getInstructionAt(t);
        for (int n = 0; n < VENEER && in != null; n++, in = in.getNext()) {
            Register to = in.getRegister(0);
            if (in.getFlowType().isJump() || in.getFlowType().isTerminal()) {
                return pc.equals(to) ? n > 0 || Set.of(in.getInputObjects()).contains(pc) : n > 0 && ip.equals(to);
            }
            if (!ip.equals(to)) return false;
            for (Object o : in.getResultObjects()) {
                if (o instanceof Register r && r.getMinimumByteSize() >= ip.getMinimumByteSize() && !r.equals(ip)) return false;
            }
        }
        return false;
    }

    /** Only jumps that are nothing else lead to `t`; to a veneer, a branch
     *  may as well. */
    private static boolean jumpedTo(Program p, Address t, boolean linker) {
        Instruction in = p.getListing().getInstructionAt(t);
        if (in == null || in.getFallFrom() != null) return false;
        for (Reference r : p.getReferenceManager().getReferencesTo(t)) {
            RefType by = r.getReferenceType();
            if (by.isFlow() && by != RefType.UNCONDITIONAL_JUMP && !(linker && by == RefType.CONDITIONAL_JUMP)) return false;
        }
        return true;
    }

    /** `f` is a function by more than a jump: called, pointed to by data,
     *  or named by the file. */
    static boolean called(Program p, Function f) {
        if (f.getSymbol().getSource() == SourceType.IMPORTED || f.getSymbol().isExternalEntryPoint()) return true;
        Address at = f.getEntryPoint();
        for (Reference r : p.getReferenceManager().getReferencesTo(at)) {
            Instruction in = p.getListing().getInstructionAt(r.getFromAddress());
            if (in == null ? r.getFromAddress().isMemoryAddress() : r.getReferenceType().isCall() && !at.equals(in.getFallThrough())) return true;
        }
        return Unread.inThumb(p, at) && p.getReferenceManager().hasReferencesTo(at.add(1)); // as a pointer has it
    }
}
