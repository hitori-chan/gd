package bridge.program;

import java.util.ArrayDeque;
import java.util.Deque;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.stream.Stream;

import ghidra.app.util.PseudoDisassembler;
import ghidra.app.util.bin.format.golang.rtti.GoRttiMapper;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.lang.InsufficientBytesException;
import ghidra.program.model.lang.UnknownContextException;
import ghidra.program.model.lang.UnknownInstructionException;
import ghidra.program.model.listing.CommentType;
import ghidra.program.model.listing.Data;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.scalar.Scalar;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.ReferenceManager;
import ghidra.program.model.symbol.SourceType;
import ghidra.program.model.symbol.Symbol;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

/** Exception handlers Ghidra has in no function: the unwinder alone goes
 *  there, by a table, though each is code of the function it is in. So is
 *  where a Go function that has recovered from a panic goes on.
 *  `pads`: how many the tables name; `code`: theirs, with what they jump
 *  to that no function has. */
public record Handlers(int pads, AddressSet code) {
    /** What Ghidra's labels for those of Go's tables end in. */
    private static final String RECOVERED = "_deferreturn";

    /** Where the tables say the unwinder goes, in a function or not. */
    public static Set<Address> landings(Program p, TaskMonitor m) throws CancelledException {
        ReferenceManager refs = p.getReferenceManager();
        Set<Address> pads = new HashSet<>();
        if (go(p)) {
            for (Symbol s : p.getSymbolTable().getAllSymbols(false)) {
                m.checkCancelled();
                if (labelled(s)) pads.add(s.getAddress());
            }
            for (Function f : p.getFunctionManager().getFunctions(true)) {
                for (Reference r : f.hasNoReturn() ? refs.getReferencesTo(f.getEntryPoint()) : List.<Reference>of()) {
                    m.checkCancelled();
                    Instruction call = r.getReferenceType().isCall() ? p.getListing().getInstructionAt(r.getFromAddress()) : null;
                    if (call != null && recovered(call)) pads.add(behind(call));
                }
            }
            for (GoFunctions.Fn f : GoFunctions.of(p, m).values()) if (f.resumes() != null) pads.add(withNop(p, f.resumes()));
        }
        for (MemoryBlock b : p.getMemory().getBlocks()) {
            if (!b.getName().equals(".gcc_except_table") && !b.getName().equals("__gcc_except_tab")) continue;
            for (Address from : refs.getReferenceSourceIterator(new AddressSet(b.getStart(), b.getEnd()), true)) {
                m.checkCancelled();
                if (!landing(p.getListing().getDataAt(from))) continue;
                for (Reference r : refs.getReferencesFrom(from)) pads.add(r.getToAddress());
            }
        }
        return pads;
    }

    /** Ghidra's label for where a Go function goes on. */
    public static boolean labelled(Symbol s) {
        return s.getSource() == SourceType.IMPORTED && s.getName().endsWith(RECOVERED);
    }

    /** Behind `call`, which never returns, a Go function goes on once it has
     *  recovered: with a `nop` and a call, of `runtime.deferreturn`, where no
     *  code leads. No function of Go's starts so but `runtime.goexit`, which
     *  is behind no call. Ghidra has labels there for x86-64 and arm64, and
     *  reads no code there where it knew that the call never returns. */
    public static boolean recovered(Instruction call) {
        Program p = call.getProgram();
        Instruction nop = read(p, behind(call));
        if (nop == null || !Gaps.nop(nop)) return false;
        Instruction next = read(p, nop.getMaxAddress().next());
        if (next == null || !next.getFlowType().isCall()) return false;
        for (Address a : List.of(nop.getMinAddress(), next.getMinAddress())) {
            for (Reference r : p.getReferenceManager().getReferencesTo(a)) if (r.getReferenceType().isFlow()) return false;
        }
        return true;
    }

    /** Ghidra knows Go's calling convention for x86-64 and arm64 alone; a
     *  program for another processor has its sections. */
    public static boolean go(Program p) {
        return GoRttiMapper.isGolangProgram(p) || GoRttiMapper.hasGolangSections(Stream.of(p.getMemory().getBlocks()).map(MemoryBlock::getName).toList());
    }

    /** The NOP Go's compiler puts before the call at `a`, else `a`. */
    private static Address withNop(Program p, Address a) {
        for (int length : new int[] {1, 2, 4}) {
            Instruction in = read(p, a.subtractWrap(length));
            if (in != null && in.getLength() == length && Gaps.nop(in)) return in.getMinAddress();
        }
        return a;
    }

    /** The instruction at `a`, also where nobody has read it yet. */
    public static Instruction read(Program p, Address a) {
        Instruction in = a == null ? null : p.getListing().getInstructionAt(a);
        if (in != null || a == null || p.getListing().getUndefinedDataAt(a) == null) return in;
        try {
            return new PseudoDisassembler(p).disassemble(a);
        } catch (InsufficientBytesException | UnknownInstructionException | UnknownContextException e) {
            return null;
        }
    }

    /** Past `call` and its delay slot. */
    private static Address behind(Instruction call) {
        return call.getMinAddress().addWrap(call.getDefaultFallThroughOffset());
    }

    public static Handlers of(Program p, TaskMonitor m) throws CancelledException {
        Set<Address> pads = landings(p, m);
        pads.removeIf(a -> !free(p, a));
        AddressSet code = new AddressSet();
        Deque<Address> todo = new ArrayDeque<>(pads);
        while (!todo.isEmpty()) {
            m.checkCancelled();
            Address a = todo.pop();
            Instruction in = code.contains(a) || !free(p, a) ? null : p.getListing().getInstructionAt(a);
            if (in == null) continue;
            code.add(in.getMinAddress(), in.getMaxAddress());
            if (in.getFallThrough() != null) todo.push(in.getFallThrough());
            if (in.getFlowType().isJump()) todo.addAll(List.of(in.getFlows()));
        }
        return new Handlers(pads.size(), code);
    }

    /** Ghidra refers to the code a call covers too, and to a handler at no
     *  distance, which is none. */
    private static boolean landing(Data d) {
        if (d == null || !(d.getValue() instanceof Scalar s) || s.getUnsignedValue() == 0) return false;
        String says = d.getComment(CommentType.EOL);
        return says != null && says.contains("Landing Pad");
    }

    /** The unwinder goes to `a`. */
    public static boolean landing(Program p, Address a) {
        for (Reference r : p.getReferenceManager().getReferencesTo(a)) if (landing(p.getListing().getDataAt(r.getFromAddress()))) return true;
        return false;
    }

    private static boolean free(Program p, Address a) {
        return p.getFunctionManager().getFunctionContaining(a) == null;
    }
}
