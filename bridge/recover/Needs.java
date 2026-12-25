package bridge.recover;

import java.util.ArrayDeque;
import java.util.Deque;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

import ghidra.program.model.address.Address;
import ghidra.program.model.data.DataType;
import ghidra.program.model.data.DoubleDataType;
import ghidra.program.model.data.Integer16DataType;
import ghidra.program.model.data.LongDataType;
import ghidra.program.model.lang.PrototypeModel;
import ghidra.program.model.lang.Register;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Program;
import ghidra.program.model.listing.VariableStorage;
import ghidra.program.model.pcode.PcodeOp;
import ghidra.program.model.pcode.Varnode;

/** The registers code needs from what came before it: those it reads on some
 *  path before it writes them. A compiler keeps no value over a call in a
 *  register that calls may change (but for gcc, over one of a function it
 *  has just compiled), so code that needs one of those isn't where a call
 *  comes back to. */
final class Needs {
    private final Program p;
    /** What calls may change: the registers arguments come in, but for
     *  those an answer does. */
    private final Set<Register> changed = new HashSet<>();

    Needs(Program p) {
        this.p = p;
        PrototypeModel c = p.getCompilerSpec().getDefaultCallingConvention();
        for (VariableStorage s : c.getPotentialInputRegisterStorage(p)) if (s.getRegister() != null) changed.add(s.getRegister().getBaseRegister());
        for (DataType t : List.of(Integer16DataType.dataType, DoubleDataType.dataType, LongDataType.dataType)) {
            VariableStorage out = c.getStorageLocations(p, new DataType[] {t}, false, false)[0];
            if (out != null && out.getRegisters() != null) for (Register r : out.getRegisters()) changed.remove(r.getBaseRegister());
        }
    }

    /** Instructions read at most. */
    private static final int MAX = 200;

    private record Path(Address at, Set<Register> written) {}

    /** The code at `a` needs what a call before it would have changed. */
    boolean noCallBefore(Address a) {
        Set<Address> seen = new HashSet<>();
        Deque<Path> paths = new ArrayDeque<>();
        paths.push(new Path(a, new HashSet<>()));
        while (!paths.isEmpty() && seen.size() < MAX) {
            Path path = paths.pop();
            Set<Register> written = path.written;
            Instruction in = p.getListing().getInstructionAt(path.at);
            for (; in != null && seen.add(in.getMinAddress()); in = p.getListing().getInstructionAt(in.getFallThrough())) {
                for (Register r : reads(in, written)) if (changed.contains(r)) return true;
                if (in.getFlowType().isCall()) break; // it takes arguments, nobody knows which
                if (in.getFlowType().isJump()) for (Address to : in.getFlows()) paths.push(new Path(to, new HashSet<>(written)));
                if (in.getFallThrough() == null) break;
            }
        }
        return false;
    }

    /** What `in` reads that isn't in `written`, to which goes what it writes. */
    private Set<Register> reads(Instruction in, Set<Register> written) {
        Set<Register> out = new HashSet<>();
        boolean clears = in.getNumOperands() == 2 && in.getRegister(0) != null && in.getRegister(0).equals(in.getRegister(1))
            && in.getMnemonicString().matches("(?i)xor|sub|sbb");
        for (PcodeOp op : in.getPcode()) {
            if (!clears && !constant(op)) {
                for (Varnode v : op.getInputs()) {
                    Register r = register(v);
                    if (r != null && !written.contains(r)) out.add(r);
                }
            }
            Register r = op.getOutput() == null ? null : register(op.getOutput());
            if (r != null) written.add(r);
        }
        return out;
    }

    /** The result is the same for any input: `or ecx, -1`. */
    private static boolean constant(PcodeOp op) {
        if (op.getOpcode() != PcodeOp.INT_OR && op.getOpcode() != PcodeOp.INT_AND || !op.getInput(1).isConstant()) return false;
        int size = op.getInput(1).getSize();
        long all = size >= 8 ? -1L : (1L << 8 * size) - 1, by = op.getInput(1).getOffset() & all;
        return by == (op.getOpcode() == PcodeOp.INT_OR ? all : 0);
    }

    private Register register(Varnode v) {
        Register r = v.isRegister() ? p.getLanguage().getRegister(v.getAddress(), v.getSize()) : null;
        return r == null ? null : r.getBaseRegister();
    }
}
