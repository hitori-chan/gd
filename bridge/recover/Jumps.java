package bridge.recover;

import java.util.*;

import ghidra.app.cmd.function.CreateFunctionCmd;
import ghidra.app.cmd.function.CreateThunkFunctionCmd;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressFactory;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.lang.Register;
import ghidra.program.model.listing.FlowOverride;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Program;
import ghidra.program.model.listing.CircularDependencyException;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.symbol.RefType;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.SourceType;
import ghidra.program.model.symbol.Symbol;
import ghidra.util.exception.CancelledException;
import ghidra.util.exception.DuplicateNameException;
import ghidra.util.exception.InvalidInputException;
import ghidra.util.task.TaskMonitor;

/** Jumps out of the program's memory, and import stubs. */
final class Jumps {
    private Jumps() {}

    // ── jumps out of memory ─────────────────────────────────────────────────

    /** A jump into another image of the cache the program is out of: a tail
     *  call, where the C stops at bad instructions. */
    static int outside(Program p, TaskMonitor m) throws CancelledException {
        AddressFactory af = p.getAddressFactory();
        AddressSet outside = af.getAddressSet(af.getDefaultAddressSpace().getMinAddress(),
            af.getDefaultAddressSpace().getMaxAddress()).subtract(p.getMemory());
        Set<Instruction> jumps = new LinkedHashSet<>();
        for (Address a : p.getReferenceManager().getReferenceDestinationIterator(outside, true)) {
            for (Reference r : p.getReferenceManager().getReferencesTo(a)) {
                m.checkCancelled();
                Instruction in = p.getListing().getInstructionAt(r.getFromAddress());
                if (in != null && jumps(in, r)) jumps.add(in);
            }
        }
        for (Instruction in : jumps) in.setFlowOverride(FlowOverride.CALL_RETURN);
        return jumps.size();
    }

    /** The same in `code`, read again. */
    static void outside(Program p, AddressSetView code, TaskMonitor m) throws CancelledException {
        for (Instruction in : p.getListing().getInstructions(code, true)) {
            m.checkCancelled();
            for (Reference r : in.getReferencesFrom()) {
                Address to = r.getToAddress();
                if (to.isLoadedMemoryAddress() && !p.getMemory().contains(to) && jumps(in, r)) in.setFlowOverride(FlowOverride.CALL_RETURN);
            }
        }
    }

    private static boolean jumps(Instruction in, Reference by) {
        RefType t = by.getReferenceType();
        return t.isJump() && !t.isComputed() && in.getFlowOverride() == FlowOverride.NONE;
    }

    // ── import stubs ────────────────────────────────────────────────────────

    /** A PLT entry whose jump links a register no function returns through:
     *  RISC-V's `auipc t3; ld t3; jalr t1,t3` and LoongArch's `pcaddu12i;
     *  ld.d; jirl t1,t3`, for the lazy resolver. Ghidra takes it for a call
     *  that comes back, so the stub isn't one of the function it is for,
     *  and calls of it say `FUN_…`, not `printf`. And 64-bit PowerPC's,
     *  which keeps the caller's r2 before it jumps. */
    static int stubs(Program p, TaskMonitor m) throws CancelledException {
        Map<Function, Instruction> found = new LinkedHashMap<>();
        for (Function f : p.getFunctionManager().getFunctions(true)) {
            m.checkCancelled();
            if (f.isThunk()) continue;
            Instruction in = p.getListing().getInstructionAt(f.getEntryPoint());
            Instruction by = GlobalEntries.stub(in);
            if (by != null) found.put(f, by);
            if (by != null || f.getSymbol().getSource() != SourceType.DEFAULT) continue;
            for (int i = 0; i < 2 && in != null && !in.getFlowType().isCall(); i++) in = in.getNext();
            if (in != null && in.getFlowType().isCall() && in.getFlowType().isComputed() && linksT1(in)) found.put(f, in);
        }
        int n = 0;
        for (Map.Entry<Function, Instruction> e : found.entrySet()) {
            Function f = e.getKey();
            Instruction jump = e.getValue();
            Address to = null;
            for (Reference r : jump.getReferencesFrom()) if (r.getReferenceType().isFlow()) to = r.getToAddress();
            if (to == null) continue;
            jump.setFlowOverride(FlowOverride.CALL_RETURN);
            CreateFunctionCmd.fixupFunctionBody(p, f, m);
            if (new CreateThunkFunctionCmd(f.getEntryPoint(), null, to).applyTo(p, m)) n++;
        }
        return n;
    }

    /** A PLT entry code goes to by an address it computed, as a linker's
     *  veneer for a far jump does on ARM, or by tail calls alone, which made
     *  it part of the first function to have one, on RISC-V: Ghidra makes
     *  functions of those called alone. */
    static int reached(Program p, TaskMonitor m) throws CancelledException {
        AddressSet plt = new AddressSet();
        for (MemoryBlock b : p.getMemory().getBlocks()) if (b.getName().startsWith(".plt")) plt.add(b.getStart(), b.getEnd());
        List<Address> found = new ArrayList<>();
        for (Address a : p.getReferenceManager().getReferenceDestinationIterator(plt, true)) {
            m.checkCancelled();
            Function in = p.getFunctionManager().getFunctionContaining(a);
            if (in != null && plt.contains(in.getEntryPoint())) continue;
            for (Reference r : p.getReferenceManager().getReferencesTo(a)) {
                if (!r.getReferenceType().isFlow() || plt.contains(r.getFromAddress())) continue;
                found.add(a);
                break;
            }
        }
        int n = 0;
        for (Address a : found) if (Entries.make(p, a, m)) n++;
        return n;
    }

    // ── functions named for a switch's case ─────────────────────────────────

    /** A switch's case that is another function's start, where the code
     *  jumps there: Ghidra's label for it (`switchD_…::caseD_3`) became the
     *  function's name. It has none, or its import's. */
    static void names(Program p, TaskMonitor m) throws CancelledException {
        for (Function f : p.getFunctionManager().getFunctions(true)) {
            m.checkCancelled();
            Symbol s = f.getSymbol();
            if (s.getSource() != SourceType.ANALYSIS || !s.getParentNamespace().getName().startsWith("switchD_")) continue;
            try {
                f.setParentNamespace(p.getGlobalNamespace());
                f.setName(null, SourceType.DEFAULT);
            } catch (DuplicateNameException | InvalidInputException | CircularDependencyException e) {
                // it keeps the label
            }
        }
    }

    private static boolean linksT1(Instruction in) {
        Register to = in.getNumOperands() > 1 ? in.getRegister(0) : null;
        return to != null && to.getName().equals("t1") && Set.of("jalr", "jirl").contains(in.getMnemonicString());
    }
}
