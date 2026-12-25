package bridge.btf;

import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Deque;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

import bridge.program.Gaps;
import bridge.program.Prog;

import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.data.DataType;
import ghidra.program.model.data.PointerDataType;
import ghidra.program.model.lang.PrototypeModel;
import ghidra.program.model.lang.Register;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Program;
import ghidra.program.model.listing.VariableStorage;
import ghidra.program.model.pcode.PcodeOp;
import ghidra.program.model.pcode.Varnode;
import ghidra.program.model.symbol.Reference;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

/** Functions written in assembly: BTF has each as `void f(void)`, whatever
 *  it takes, as it has those in C that take nothing. `memcpy` is one, and
 *  its calls would lose their arguments. The code tells them apart. */
final class Silent {
    /** Instructions looked at: before a call, behind it, and from a function's start. */
    private static final int BEFORE = 40, BEHIND = 8, FROM_START = 300;

    private final Program p;
    private final TaskMonitor m;
    /** The registers a call may pass or give back something in. */
    private final AddressSet passed = new AddressSet();
    private final Varnode sp;

    Silent(Program p, TaskMonitor m) {
        this.p = p;
        this.m = m;
        PrototypeModel how = p.getCompilerSpec().getDefaultCallingConvention();
        List<Varnode> all = new ArrayList<>();
        for (VariableStorage s : how.getPotentialInputRegisterStorage(p)) all.addAll(Arrays.asList(s.getVarnodes()));
        VariableStorage back = how.getStorageLocations(p, new DataType[] {PointerDataType.dataType}, false, false)[0];
        if (back != null && back.isRegisterStorage()) all.addAll(Arrays.asList(back.getVarnodes()));
        Register stack = p.getCompilerSpec().getStackPointer();
        sp = new Varnode(stack.getAddress(), stack.getMinimumByteSize());
        for (Varnode v : all) if (v.isRegister()) add(passed, v);
    }

    /** Whether `f` takes or returns something, by its code; where that is another
     *  file's, by its calls, or by the prototype it has. */
    boolean takes(Function f, boolean here) throws CancelledException {
        if (f.getCallFixup() != null) return false;
        if (here) return reads(f.getEntryPoint());
        if (f.getParameterCount() > 0) return true;
        for (Reference ref : Prog.refsTo(p, f)) {
            m.checkCancelled();
            // `jmp memcpy` is one, too
            boolean goes = ref.getReferenceType().isCall() || ref.getReferenceType().isJump();
            Instruction call = goes ? p.getListing().getInstructionAt(ref.getFromAddress()) : null;
            if (call != null && (put(call) || used(call))) return true;
        }
        return false;
    }

    /** Just before the call a register is written that nothing reads until
     *  then. A compiler does that for the function called alone, which may
     *  overwrite it. */
    private boolean put(Instruction call) {
        AddressSet read = new AddressSet();
        Instruction in = call;
        for (int n = 0; n < BEFORE; n++) {
            Address from = in.getFallFrom();
            if (from == null || jumpedTo(in)) return false;
            in = p.getListing().getInstructionAt(from);
            if (in == null || !in.getFlowType().isFallthrough()) return false;
            PcodeOp[] ops = in.getPcode();
            // `rep stos` leaves its counters where they end, `pop rdx` is to
            // move the stack
            boolean other = Arrays.stream(ops).anyMatch(o -> o.getOpcode() == PcodeOp.STORE || sp.equals(o.getOutput()));
            if (Gaps.nop(in)) continue;
            AddressSet named = named(in);
            for (int i = ops.length - 1; i >= 0; i--) {
                Varnode out = ops[i].getOutput();
                if (!other && out != null && out.isRegister() && on(passed, out) && on(named, out) && !on(read, out)) return true;
                for (Varnode v : ops[i].getInputs()) if (v.isRegister()) add(read, v);
            }
        }
        return false;
    }

    /** Just behind the call a register is read that a call overwrites: with
     *  its result. */
    private boolean used(Instruction call) {
        AddressSet written = new AddressSet();
        Address next = call.getFallThrough();
        for (int n = 0; n < BEHIND && next != null; n++) {
            Instruction in = p.getListing().getInstructionAt(next);
            if (in == null) return false;
            for (PcodeOp op : in.getPcode()) {
                if (!itself(in) && !Gaps.nop(in)) for (Varnode v : op.getInputs()) if (v.isRegister() && on(passed, v) && !on(written, v)) return true;
                if (op.getOutput() != null && op.getOutput().isRegister()) add(written, op.getOutput());
            }
            if (!in.getFlowType().isFallthrough()) return false;
            next = in.getFallThrough();
        }
        return false;
    }

    /** `xor eax,eax`, `sbb eax,eax`: of no value it had. */
    private static boolean itself(Instruction in) {
        if (in.getNumOperands() != 2 || in.getRegister(0) == null || !in.getRegister(0).equals(in.getRegister(1))) return false;
        return Arrays.stream(in.getPcode()).anyMatch(o -> o.getOpcode() == PcodeOp.INT_XOR || o.getOpcode() == PcodeOp.INT_SUB);
    }

    private boolean jumpedTo(Instruction in) {
        for (Reference r : p.getReferenceManager().getReferencesTo(in.getMinAddress())) if (r.getReferenceType().isJump()) return true;
        return false;
    }

    /** A register is read that nothing has written since the start. */
    private boolean reads(Address start) throws CancelledException {
        record At(Address at, AddressSet written) {}
        Deque<At> todo = new ArrayDeque<>(List.of(new At(start, new AddressSet())));
        Set<Address> seen = new HashSet<>();
        while (!todo.isEmpty() && seen.size() < FROM_START) {
            m.checkCancelled();
            At next = todo.poll();
            Instruction in = p.getListing().getInstructionAt(next.at);
            if (in == null || !seen.add(next.at)) continue;
            AddressSet written = new AddressSet(next.written);
            if (in.getFlowType().isCall()) {
                // what traces the function comes before all it does
                if (in.getFallThrough() != null && quiet(in)) todo.add(new At(in.getFallThrough(), written));
                continue;
            }
            for (PcodeOp op : in.getPcode()) {
                if (!itself(in) && !Gaps.nop(in)) for (Varnode v : op.getInputs()) if (v.isRegister() && on(passed, v) && !on(written, v)) return true;
                if (op.getOutput() != null && op.getOutput().isRegister()) add(written, op.getOutput());
            }
            if (in.getFallThrough() != null) todo.add(new At(in.getFallThrough(), written));
            for (Address to : in.getFlows()) if (Prog.containing(p, to) == Prog.containing(p, start)) todo.add(new At(to, written));
        }
        return false;
    }

    private boolean quiet(Instruction call) {
        for (Address to : call.getFlows()) {
            Function f = p.getFunctionManager().getFunctionAt(to);
            if (f == null || f.getCallFixup() == null) return false;
        }
        return call.getFlows().length > 0;
    }

    /** The registers its text names, whole: `edi` is of `rdi`. */
    private static AddressSet named(Instruction in) {
        AddressSet out = new AddressSet();
        for (int i = 0; i < in.getNumOperands(); i++) {
            for (Object o : in.getOpObjects(i)) {
                if (!(o instanceof Register r)) continue;
                Register whole = r.getBaseRegister();
                out.add(whole.getAddress(), whole.getAddress().add(whole.getMinimumByteSize() - 1));
            }
        }
        return out;
    }

    private static void add(AddressSet to, Varnode v) {
        to.add(v.getAddress(), v.getAddress().add(v.getSize() - 1));
    }

    private static boolean on(AddressSet in, Varnode v) {
        return in.intersects(v.getAddress(), v.getAddress().add(v.getSize() - 1));
    }
}
