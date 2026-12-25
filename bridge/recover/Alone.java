package bridge.recover;

import java.util.HashSet;
import java.util.List;
import java.util.NavigableMap;
import java.util.Set;

import bridge.program.Handlers;
import bridge.program.Unread;

import ghidra.app.util.PseudoDisassembler;
import ghidra.app.util.opinion.BinaryLoader;
import ghidra.app.util.opinion.PeLoader;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.lang.InsufficientBytesException;
import ghidra.program.model.lang.Register;
import ghidra.program.model.lang.UnknownContextException;
import ghidra.program.model.lang.UnknownInstructionException;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionIterator;
import ghidra.program.model.listing.FunctionManager;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.pcode.PcodeOp;
import ghidra.program.model.pcode.Varnode;
import ghidra.program.model.symbol.Reference;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

/** Functions nothing refers to and no unwind table names: what is left
 *  between the others once all code is known, right behind the end of one,
 *  that reads as code up to an end of its own, right before the next. In a
 *  Windows program with a table they are {@link Leaves}. */
final class Alone {
    private final Program p;
    private final FunctionManager fm;
    /** The functions whose code may go on behind them. */
    private final Set<Address> goesOn = new HashSet<>();

    private Alone(Program p) {
        this.p = p;
        fm = p.getFunctionManager();
    }

    /** How many there are. */
    static int run(Program p, NavigableMap<Address, UnwindTable.Entry> unwound, TaskMonitor m) throws CancelledException {
        return PeLoader.PE_NAME.equals(p.getExecutableFormat()) && !unwound.isEmpty() ? 0 : new Alone(p).all(unwound, m);
    }

    private int all(NavigableMap<Address, UnwindTable.Entry> unwound, TaskMonitor m) throws CancelledException {
        AddressSet known = new AddressSet(Handlers.of(p, m).code()), code = new AddressSet();
        for (MemoryBlock b : p.getMemory().getBlocks()) {
            if (b.isExecute() && b.isInitialized() && !b.isExternalBlock() && !b.getName().startsWith(".plt")) code.add(b.getStart(), b.getEnd());
        }
        for (Function f : fm.getFunctions(true)) {
            m.checkCancelled();
            known.add(f.getBody());
        }
        int align = Entries.alignment(p);
        List<Unread.Run> runs = new Unread(p, m).all(code.subtract(known));
        AddressSet starts = new AddressSet();
        for (Unread.Run r : runs) starts.add(r.start());
        int n = 0;
        for (Unread.Run r : runs) {
            m.checkCancelled();
            if (r.back() || r.hop() || r.start().getOffset() % align != 0 || fm.getFunctionContaining(r.start()) != null) continue;
            if (UnwindTable.around(unwound, r.start()) != null || handler(r.start()) || guard(r)) continue;
            if (!opens(r.start()) && !Words.begins(p, r.start()) || !ends(r, starts) || entered(r) || behind(r)) continue;
            if (Unread.inThumb(p, r.start())) PseudoDisassembler.setTargetContextForDisassembly(p, r.start().add(1));
            if (Entries.make(p, r.start(), m)) n++;
        }
        return n;
    }

    /** The first of a section of code; a raw image may start with anything. */
    private boolean opens(Address start) {
        return !BinaryLoader.BINARY_NAME.equals(p.getExecutableFormat()) && start.equals(p.getMemory().getBlock(start).getStart());
    }

    /** Behind it come fill and a function, another of these, or nothing. */
    private boolean ends(Unread.Run r, AddressSet starts) {
        MemoryBlock b = p.getMemory().getBlock(r.end());
        Address a = Words.pastFill(p, r.behind(), b.getEnd());
        return a == null || !b.contains(a) || starts.contains(a) || fm.getFunctionAt(a) != null;
    }

    /** Code outside goes on in it: a part of a function, known or not. */
    private boolean entered(Unread.Run r) {
        for (Address to : p.getReferenceManager().getReferenceDestinationIterator(new AddressSet(r.start(), r.end()), true)) {
            for (Reference ref : p.getReferenceManager().getReferencesTo(to)) {
                Address from = ref.getFromAddress();
                if (from.compareTo(r.start()) >= 0 && from.compareTo(r.end()) <= 0) continue;
                if (ref.getReferenceType().isJump() && p.getListing().getInstructionAt(from) != null) return true;
            }
        }
        return false;
    }

    /** It may be more of the code before it: right behind a call, which an
     *  exception's handler is; behind a switch whose cases nobody read
     *  (glibc's `strcpy` has thirty), or an interpreter's jump to its next
     *  label, which each of those ends in. So may be all that follows it, up
     *  to the next function known. */
    private boolean behind(Unread.Run r) {
        Instruction last = p.getListing().getInstructionBefore(r.start());
        if (last == null) return false;
        boolean next = r.start().equals(last.getMaxAddress().next());
        while (last.isInDelaySlot() && last.getPrevious() != null) last = last.getPrevious();
        if (next && last.getFlowType().isCall()) return true;
        FunctionIterator it = fm.getFunctions(r.start(), false);
        if (!it.hasNext()) return false;
        Address f = it.next().getEntryPoint();
        if (goesOn.contains(f)) return true;
        int loaded = 0;
        for (Instruction in : p.getListing().getInstructions(new AddressSet(f, r.start().previous()), true)) {
            Boolean sum = picks(in);
            if (sum == null) continue;
            if (sum || ++loaded > 1 || r.away()) return goesOn.add(f);
        }
        return false;
    }

    /** x86-64 code that takes what a function returns before it calls one:
     *  an exception's handler. */
    private boolean handler(Address start) {
        Register returns = p.getRegister("RAX");
        if (returns == null) return false;
        Instruction in = read(start);
        if (in != null && in.getMnemonicString().equals("ENDBR64")) in = read(in.getMaxAddress().next());
        return in != null && in.getMnemonicString().equals("MOV") && in.getInputObjects().length == 1 && returns.equals(in.getInputObjects()[0]);
    }

    private boolean guard(Unread.Run r) {
        Instruction in = r.insns() == 1 ? read(r.start()) : null;
        return in != null && Unread.guards(p, in);
    }

    private Instruction read(Address a) {
        try {
            return new PseudoDisassembler(p).disassemble(a);
        } catch (InsufficientBytesException | UnknownInstructionException | UnknownContextException e) {
            return null;
        }
    }

    /** A jump to what a register says, with less than two places known: to
     *  one of a table, or to a sum, a table's offset and where that counts
     *  from; or not. Null for any other instruction, and where a pointer at
     *  a fixed address says it. */
    private static Boolean picks(Instruction in) {
        List<Register> by = in == null || in.getFlows().length > 1 ? List.of() : Unread.by(in);
        if (by.isEmpty()) return null;
        if (scaled(in) || sum(in)) return true;
        if (by.size() > 1) return false;
        Register to = by.get(0);
        Instruction set = in.getPrevious();
        for (int i = 0; i < NEAR && set != null; i++, set = set.getPrevious()) {
            if (!sets(set, to)) continue;
            PcodeOp[] ops = set.getPcode();
            Register from = ops.length == 1 && ops[0].getOpcode() == PcodeOp.COPY ? set.getProgram().getRegister(ops[0].getInput(0)) : null;
            if (from == null) return has(set, PcodeOp.LOAD) && fixed(set) ? null : (Boolean) (scaled(set) || sum(set));
            to = from; // PowerPC's `mtctr`
        }
        return false;
    }

    private static boolean sets(Instruction in, Register to) {
        for (Object o : in.getResultObjects()) if (o instanceof Register r && r.getBaseRegister().equals(to.getBaseRegister())) return true;
        return false;
    }

    /** It adds two things up: Go's `add pc,r1,#0` doesn't. */
    private static boolean sum(Instruction in) {
        boolean out = false;
        for (PcodeOp o : in.getPcode()) {
            if (o.getOpcode() == PcodeOp.LOAD) return false;
            out |= o.getOpcode() == PcodeOp.INT_ADD && !zero(o.getInput(0)) && !zero(o.getInput(1));
        }
        return out;
    }

    private static boolean zero(Varnode v) {
        return v.isConstant() && v.getOffset() == 0;
    }

    /** No register says what it reads: a pointer to one function. */
    private static boolean fixed(Instruction in) {
        for (Object o : in.getInputObjects()) if (o instanceof Register r && !r.isProgramCounter()) return false;
        return true;
    }

    /** It reads a table's entry, by its number. */
    private static boolean scaled(Instruction in) {
        return has(in, PcodeOp.LOAD) && (has(in, PcodeOp.INT_MULT) || has(in, PcodeOp.INT_LEFT));
    }

    private static boolean has(Instruction in, int op) {
        for (PcodeOp o : in.getPcode()) if (o.getOpcode() == op) return true;
        return false;
    }

    private static final int NEAR = 4;
}
