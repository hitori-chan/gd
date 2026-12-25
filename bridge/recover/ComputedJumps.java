package bridge.recover;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Program;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

/** Every function's jumps to an address it computes. Reading all code takes
 *  seconds, and a round changes little of it: a function is read again when
 *  its code grew or shrank. */
final class ComputedJumps {
    private record Read(long size, List<Address> jumps) {}

    private final Program p;
    private final Map<Address, Read> read = new HashMap<>();

    ComputedJumps(Program p) {
        this.p = p;
    }

    /** Those of `f`. */
    List<Instruction> of(Function f, TaskMonitor m) throws CancelledException {
        long size = f.getBody().getNumAddresses();
        Read had = read.get(f.getEntryPoint());
        if (had == null || had.size != size) {
            List<Address> jumps = new ArrayList<>();
            for (Instruction in : p.getListing().getInstructions(f.getBody(), true)) {
                m.checkCancelled();
                if (isOne(in)) jumps.add(in.getMinAddress());
            }
            read.put(f.getEntryPoint(), had = new Read(size, jumps));
        }
        List<Instruction> out = new ArrayList<>();
        for (Address a : had.jumps) {
            Instruction in = p.getListing().getInstructionAt(a);
            if (in != null && isOne(in)) out.add(in);
        }
        return out;
    }

    /** Every one, also in code that is no function's. */
    List<Instruction> all(TaskMonitor m) throws CancelledException {
        List<Instruction> out = new ArrayList<>();
        AddressSet rest = new AddressSet(p.getMemory().getLoadedAndInitializedAddressSet());
        AddressSet taken = new AddressSet();
        for (Function f : p.getFunctionManager().getFunctions(true)) {
            if (f.isThunk()) continue;
            out.addAll(of(f, m));
            taken.add(f.getBody());
        }
        for (Instruction in : p.getListing().getInstructions(rest.subtract(taken), true)) {
            m.checkCancelled();
            if (isOne(in)) out.add(in);
        }
        return out;
    }

    private static boolean isOne(Instruction in) {
        return in.getFlowType().isJump() && in.getFlowType().isComputed() && !in.getFlowType().isCall();
    }
}
