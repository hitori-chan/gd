package bridge.recover;

import java.math.BigInteger;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.Iterator;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;

import bridge.program.Conventions;
import bridge.program.Prog;
import bridge.work.ByHand;

import ghidra.app.cmd.function.CreateFunctionCmd;
import ghidra.app.plugin.core.analysis.AutoAnalysisManager;
import ghidra.app.util.opinion.ElfLoader;
import ghidra.program.database.function.OverlappingFunctionException;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.address.AddressSpace;
import ghidra.program.model.lang.Register;
import ghidra.program.model.lang.RegisterValue;
import ghidra.program.model.listing.CommentType;
import ghidra.program.model.listing.ContextChangeException;
import ghidra.program.model.listing.FlowOverride;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionManager;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.Memory;
import ghidra.program.model.mem.MemoryAccessException;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.symbol.RefType;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.ReferenceManager;
import ghidra.program.model.symbol.SourceType;
import ghidra.program.model.symbol.Symbol;
import ghidra.util.exception.CancelledException;
import ghidra.util.exception.InvalidInputException;
import ghidra.util.task.TaskMonitor;

/** 64-bit PowerPC's functions with two entries (ELFv2): the global one
 *  computes r2, the TOC's address, from its own in r12; code with the same
 *  r2 calls the local one behind that. Ghidra makes two functions of it,
 *  the first a thunk of the second (`walk`, `.walk`), and puts r2 at the
 *  start of `.toc`, where the linker (LLVM's) has it 0x8000 past `.got`:
 *  every address code makes of r2 is wrong then, linkers' stubs too.
 *  After a call by such a stub the caller loads r2 from 24(r1), where the
 *  stub kept it. Ghidra's convention has the ABI's version 1, with r2 at
 *  40 and the ninth argument at 112, not 96: r2 is lost at the first call. */
public final class GlobalEntries {
    private GlobalEntries() {}

    /** From the global entry to the local one. */
    private static final int LOCAL = 8;
    // addis r2,r12,X; addi r2,r2,Y, and ld r2,-8(r12); add r2,r2,r12
    private static final int ADDIS = 0x3c4c0000, ADDI = 0x38420000, LD = 0xe84cfff8, ADD = 0x7c426214;

    private static boolean in(Program p) {
        return p.getLanguage().getProcessor().toString().equals("PowerPC")
            && p.getDefaultPointerSize() == 8 && ElfLoader.isElf(p);
    }

    /** Before analysis: r2 as the code computes it, r12 at each global
     *  entry, and functions there. How many functions it made. */
    public static int before(Program p, TaskMonitor m) throws CancelledException {
        Map<Address, Long> entries = find(p, m);
        if (entries.isEmpty()) return 0;
        convention(p);
        Register r2 = p.getRegister("r2"), r12 = p.getRegister("r12");
        long toc = most(entries);
        if (toc != 0) {
            for (MemoryBlock b : p.getMemory().getBlocks()) {
                if (b.isExecute() && !b.isExternalBlock()) assume(p, r2, b.getStart(), b.getEnd(), toc);
            }
            symbol(p, toc);
        }
        int n = 0;
        for (Map.Entry<Address, Long> e : entries.entrySet()) {
            m.checkCancelled();
            Address g = e.getKey();
            assume(p, r12, g, g, g.getOffset());
            // A big program has more than one.
            if (e.getValue() != toc && e.getValue() != 0) assume(p, r2, g, g, e.getValue());
            if (p.getFunctionManager().getFunctionContaining(g) == null && Entries.make(p, g, m)) n++;
        }
        return n;
    }

    /** The default one with version 2's places on the stack. */
    private static void convention(Program p) {
        if (Conventions.has(p, Conventions.ELFV2)) return;
        try {
            String own = Conventions.own(p), v2 = own.replace("<addr offset=\"112\" space=\"stack\"/>", "<addr offset=\"96\" space=\"stack\"/>")
                .replace("saveR2ptr = r1 + 0x28;", "saveR2ptr = r1 + 0x18;");
            if (!v2.equals(own)) Conventions.add(p, Conventions.ELFV2, v2);
        } catch (Exception e) {
            throw new IllegalStateException("Ghidra's convention for PowerPC isn't as expected: " + e.getMessage(), e);
        }
    }

    /** Give each function that convention; the code of those that had
     *  another is read again. */
    static void conventions(Program p, TaskMonitor m) throws CancelledException {
        if (!in(p) || !Conventions.has(p, Conventions.ELFV2)) return;
        AddressSet again = new AddressSet();
        for (Iterator<Function> it : List.of(p.getFunctionManager().getFunctions(true), p.getFunctionManager().getExternalFunctions())) {
            while (it.hasNext()) {
                m.checkCancelled();
                Function f = it.next();
                if (f.isThunk() || !Conventions.unset(f)) continue;
                try {
                    f.setCallingConvention(Conventions.ELFV2);
                } catch (InvalidInputException e) {
                    throw new IllegalStateException(e);
                }
                again.add(f.getBody());
            }
        }
        if (!again.isEmpty()) AutoAnalysisManager.getAnalysisManager(p).codeDefined(again);
    }

    private static long most(Map<Address, Long> entries) {
        Map<Long, Integer> n = new HashMap<>();
        for (long toc : entries.values()) if (toc != 0) n.merge(toc, 1, Integer::sum);
        return n.entrySet().stream().max(Map.Entry.comparingByValue()).map(Map.Entry::getKey).orElse(0L);
    }

    /** One function of the two: how many were cut. */
    static int join(Program p, TaskMonitor m) throws CancelledException {
        FunctionManager fm = p.getFunctionManager();
        List<Function> cut = new ArrayList<>();
        for (Address g : find(p, m).keySet()) {
            Function f = fm.getFunctionAt(g);
            if (f == null) continue;
            Address l = g.add(LOCAL);
            calls(p, f, l, m);
            Function local = fm.getFunctionAt(l);
            if (local != null && !ByHand.has(local)) cut.add(f);
        }
        for (Function f : cut) {
            m.checkCancelled();
            Address l = f.getEntryPoint().add(LOCAL);
            if (f.isThunk()) f.setThunkedFunction(null);
            for (Symbol s : p.getSymbolTable().getSymbols(l)) {
                if (s.getName().equals("." + f.getName())) p.getListing().setComment(l, CommentType.PRE, null);
            }
            Prog.remove(p, l);
            for (Symbol s : p.getSymbolTable().getSymbols(l)) if (s.getName().equals("." + f.getName())) s.delete();
            try {
                f.setBody(CreateFunctionCmd.getFunctionBody(p, f.getEntryPoint(), m));
                AutoAnalysisManager.getAnalysisManager(p).codeDefined(f.getBody());
            } catch (OverlappingFunctionException e) {
                // another function has some of it: `f` stays as short as it was
            }
        }
        return cut.size();
    }

    /** Calls of `f`'s local entry, and jumps there from others, which are
     *  calls at their end, are calls of the function: by the reference the
     *  decompiler, too, takes a call's target from. */
    private static void calls(Program p, Function f, Address l, TaskMonitor m) throws CancelledException {
        ReferenceManager rm = p.getReferenceManager();
        for (Reference r : rm.getReferencesTo(l)) {
            RefType t = r.getReferenceType();
            Instruction in = p.getListing().getInstructionAt(r.getFromAddress());
            if (in == null || t.isComputed() || !t.isCall() && t != RefType.UNCONDITIONAL_JUMP) continue;
            Function by = t.isCall() ? null : p.getFunctionManager().getFunctionContaining(in.getMinAddress());
            if (!t.isCall()) {
                // `f`'s own is a loop's.
                if (by == null || by.equals(f)) continue;
                in.setFlowOverride(FlowOverride.CALL_RETURN);
            }
            Address at = in.getMinAddress();
            for (Reference old : rm.getReferencesFrom(at)) if (old.getToAddress().equals(l)) rm.delete(old);
            Reference to = rm.addMemoryReference(at, f.getEntryPoint(), in.getFlowType(), SourceType.ANALYSIS, Reference.MNEMONIC);
            rm.setPrimary(to, true);
            if (by != null) CreateFunctionCmd.fixupFunctionBody(p, by, m);
        }
    }

    // std r2,24(r1); ld r2,24(r1), right after the call; bctr
    private static final int KEEP = 0xf8410018, RESTORE = 0xe8410018, BCTR = 0x4e800420;

    /** What is at `a`, read as code or not, gives the caller its r2 back:
     *  part of the call before it. */
    static boolean restores(Program p, Address a) {
        try {
            return in(p) && p.getMemory().getInt(a) == RESTORE;
        } catch (MemoryAccessException e) {
            return false;
        }
    }

    /** The jump of a linker's stub that starts with `in`, or null: `std
     *  r2,24(r1); addis r12,r2,X; ld r12,Y(r12); mtctr r12; bctr`, or
     *  without the `addis`. */
    static Instruction stub(Instruction in) {
        try {
            if (in == null || in.getLength() != 4 || !in(in.getProgram()) || in.getInt(0) != KEEP) return null;
            for (int i = 0; i < 4 && in != null; i++) {
                in = in.getNext();
                if (in != null && in.getInt(0) == BCTR) return in;
            }
        } catch (MemoryAccessException e) {
            // no code there
        }
        return null;
    }

    /** The global entries, with the r2 each computes: 0 in an object file
     *  whose relocations aren't applied. */
    private static Map<Address, Long> find(Program p, TaskMonitor m) throws CancelledException {
        Map<Address, Long> out = new TreeMap<>();
        if (!in(p)) return out;
        Memory mem = p.getMemory();
        for (MemoryBlock b : mem.getBlocks()) {
            if (!b.isExecute() || !b.isInitialized() || b.isExternalBlock()) continue;
            Address a = b.getStart();
            a = a.add(-a.getOffset() & 3);
            for (; a.compareTo(b.getEnd()) < 0 && b.getEnd().subtract(a) >= LOCAL - 1; a = a.add(4)) {
                if ((a.getOffset() & 0xffff) == 0) m.checkCancelled();
                try {
                    int one = mem.getInt(a), two = mem.getInt(a.add(4));
                    if ((one & 0xffff0000) == ADDIS && (two & 0xffff0000) == ADDI) {
                        long by = ((long) (short) one << 16) + (short) two;
                        out.put(a, by == 0 ? 0 : a.getOffset() + by);
                    } else if (one == LD && two == ADD && a.getOffset() >= LOCAL) {
                        out.put(a, a.getOffset() + mem.getLong(a.subtract(LOCAL)));
                    }
                } catch (MemoryAccessException e) {
                    // past the end of what is there
                }
                if (b.getEnd().subtract(a) < 4) break;
            }
        }
        return out;
    }

    private static void assume(Program p, Register r, Address from, Address to, long value) {
        try {
            p.getProgramContext().setRegisterValue(from, to, new RegisterValue(r, BigInteger.valueOf(value)));
        } catch (ContextChangeException e) {
            throw new IllegalStateException(e); // r2 and r12 are no decoding context
        }
    }

    /** The loader's name for where r2 points. */
    private static void symbol(Program p, long toc) {
        AddressSpace space = p.getAddressFactory().getDefaultAddressSpace();
        for (Symbol s : p.getSymbolTable().getGlobalSymbols("TOC_BASE")) {
            if (s.getAddress().getOffset() == toc) return;
            s.delete();
        }
        try {
            p.getSymbolTable().createLabel(space.getAddress(toc), "TOC_BASE", SourceType.IMPORTED);
        } catch (InvalidInputException e) {
            throw new IllegalStateException(e);
        }
    }
}
