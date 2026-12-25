package bridge.recover;

import java.util.*;

import bridge.cxx.Vtables;
import bridge.program.Handlers;
import bridge.program.Names;

import ghidra.app.cmd.disassemble.DisassembleCommand;
import ghidra.app.cmd.function.CreateFunctionCmd;
import ghidra.app.util.PseudoDisassembler;
import ghidra.app.util.opinion.ElfLoader;
import ghidra.app.util.opinion.MachoLoader;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressOutOfBoundsException;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionManager;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Listing;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.Memory;
import ghidra.program.model.mem.MemoryAccessException;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.reloc.Relocation;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.SourceType;
import ghidra.program.model.symbol.Symbol;
import ghidra.program.model.symbol.SymbolType;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

/** Functions analysis left inside other code, or never came to. */
final class Entries {
    private Entries() {}

    /** Where a function starts that analysis made none: a symbol the
     *  loader read (`_vfpthunk_`s, `__start`, block helpers) on code no
     *  function holds, or a mangled one inside another function (a
     *  misread table took it in); a `bti c` landing pad that data points
     *  to, or that no function holds. In a Mach-O object, which doesn't say
     *  what is a function, also one whose first instruction has a
     *  relocation (`b _puts`): Ghidra trusts none there. */
    static int inCode(Program p, NavigableMap<Address, UnwindTable.Entry> unwound, TaskMonitor m) throws CancelledException {
        FunctionManager fm = p.getFunctionManager();
        Listing l = p.getListing();
        Set<Address> starts = new TreeSet<>();
        Set<Address> pads = Handlers.landings(p, m);
        boolean macho = p.getExecutableFormat().equals(MachoLoader.MACH_O_NAME);
        for (Symbol s : p.getSymbolTable().getAllSymbols(false)) {
            m.checkCancelled();
            if (s.getSource() != SourceType.IMPORTED || s.isExternal() || s.getSymbolType() != SymbolType.LABEL) continue;
            Address a = s.getAddress();
            if (s.getName().startsWith(".L") || Labels.room(s.getName())) continue; // the assembler's own, and Linux's NOPs
            if (!executable(p, a) || pads.contains(a)) continue;
            boolean unread = macho && s.isExternalEntryPoint() && l.isUndefined(a, a) && p.getRelocationTable().hasRelocation(a);
            if (!unread && l.getInstructionAt(a) == null) continue;
            if (UnwindTable.partial(unwound, a)) continue; // Unwind's: a part of a function
            Function in = fm.getFunctionContaining(a);
            if (in == null || (!in.getEntryPoint().equals(a) && Names.looksMangled(s.getName()))) starts.add(a);
        }
        boolean arm = p.getLanguage().getProcessor().toString().equals("AARCH64");
        for (Instruction in : arm ? l.getInstructions(true) : List.<Instruction>of()) {
            m.checkCancelled();
            if (!in.getMnemonicString().equalsIgnoreCase("bti") || in.getNumOperands() != 1) continue;
            String kind = in.getDefaultOperandRepresentation(0).toLowerCase(Locale.ROOT);
            if (!kind.equals("c") && !kind.equals("jc")) continue;
            Address a = in.getMinAddress();
            Function f = fm.getFunctionContaining(a);
            if (f != null && f.getEntryPoint().equals(a)) continue;
            if (f == null || pointedTo(p, a)) starts.add(a);
        }
        int n = 0;
        for (Address a : starts) {
            if (fm.getFunctionAt(a) == null && make(p, a, m)) n++;
        }
        return n;
    }

    static boolean executable(Program p, Address a) {
        MemoryBlock b = p.getMemory().getBlock(a);
        return b != null && b.isInitialized() && b.isExecute();
    }

    /** Data holds `a`'s address (a table of function pointers). */
    private static boolean pointedTo(Program p, Address a) {
        for (Reference r : p.getReferenceManager().getReferencesTo(a)) {
            if (!r.getReferenceType().isFlow()) return true;
        }
        return false;
    }

    // ── virtual methods no function holds ───────────────────────────────────

    static int inVtables(Program p, TaskMonitor m) throws CancelledException {
        FunctionManager fm = p.getFunctionManager();
        Map<Address, Address> targets = new TreeMap<>(); // the method → the word, whose low bit may say Thumb
        for (Vtables.Cls c : Vtables.of(p, m).classes) {
            for (Vtables.Vtable vt : c.vtables()) {
                for (Vtables.Entry e : vt.entries()) {
                    Address t = e.target();
                    if (t == null || fm.getFunctionContaining(t) != null) continue;
                    if (executable(p, t)) targets.put(t, pointer(p, e.cell(), p.getDefaultPointerSize()));
                }
            }
        }
        int n = 0;
        for (Map.Entry<Address, Address> e : targets.entrySet()) {
            Address t = e.getKey(), raw = e.getValue();
            if (fm.getFunctionContaining(t) != null) continue; // one before it took it in
            if (raw != null && p.getListing().getInstructionAt(t) == null) PseudoDisassembler.setTargetContextForDisassembly(p, raw);
            if (make(p, t, m)) n++;
        }
        return n;
    }

    /** A function at `t`, unless it isn't code. */
    static boolean make(Program p, Address t, TaskMonitor m) throws CancelledException {
        m.checkCancelled();
        if (p.getListing().getInstructionAt(t) == null) new DisassembleCommand(t, null, true).applyTo(p, m);
        return p.getListing().getInstructionAt(t) != null && new CreateFunctionCmd(t).applyTo(p, m);
    }

    // ── functions only a table of pointers has ──────────────────────────────

    /** What data points to in the file's own words, its relocations: a
     *  driver's operations, callbacks, the virtual methods of a class whose
     *  type information is left out. Ghidra reads such tables where every
     *  word is aligned code; on ARM (a word may name Thumb code), on MIPS
     *  and in a PE it leaves what they point to undisassembled.
     *
     *  Not a switch's table: one a jump reads, or whose cases lie behind a
     *  jump Ghidra found no targets for.
     *
     *  A program linked where it runs, or a firmware's image, has no
     *  relocations: {@link Words}. */
    static int inTables(Program p, TaskMonitor m) throws CancelledException {
        int word = p.getDefaultPointerSize();
        if (word != 4 && word != 8) return 0;
        Map<Address, Address> found = new TreeMap<>(); // where the code is → the word, whose low bit may say Thumb
        if (!relocated(p, word, found, m) || fixed(p)) new Words(p, word, found).run(m);
        PseudoDisassembler check = new PseudoDisassembler(p);
        // An atomic read there has a branch to the next instruction, which
        // to Ghidra is no code.
        boolean power = p.getLanguage().getProcessor().toString().equals("PowerPC");
        int n = 0;
        for (Map.Entry<Address, Address> e : found.entrySet()) {
            Address t = e.getKey(), raw = e.getValue();
            m.checkCancelled();
            if (!startsAt(p, t)) continue; // one before it took it in
            if (p.getListing().getInstructionAt(t) == null) {
                if (!check.isValidSubroutine(raw, true) && !(power && Words.begins(p, t))) continue;
                PseudoDisassembler.setTargetContextForDisassembly(p, raw);
            }
            if (make(p, t, m)) n++;
        }
        return n;
    }

    /** An ELF linked where it runs: its relocations, if any, are for what
     *  other files or its own start-up code fill in. */
    private static boolean fixed(Program p) {
        return "executable".equals(p.getOptions(Program.PROGRAM_INFO).getString(ElfLoader.ELF_FILE_TYPE_PROPERTY, null));
    }

    /** The code relocated words point to that may start a function; whether
     *  any points to code at all. */
    private static boolean relocated(Program p, int word, Map<Address, Address> found, TaskMonitor m) throws CancelledException {
        Memory mem = p.getMemory();
        boolean any = false;
        Address last = null;
        boolean jumps = false;
        for (Iterator<Relocation> it = p.getRelocationTable().getRelocations(); it.hasNext(); ) {
            m.checkCancelled();
            Address at = it.next().getAddress();
            MemoryBlock b = mem.getBlock(at);
            if (b == null || !b.isInitialized() || !b.isLoaded() || b.isExecute()) continue;
            boolean goesOn = last != null && last.hasSameAddressSpace(at) && at.subtract(last) == word;
            if (!at.equals(last)) jumps = (goesOn && jumps) || readByJump(p, at);
            last = at;
            if (jumps) continue;
            Address raw = pointer(p, at, word);
            Address t = raw == null ? null : PseudoDisassembler.getNormalizedDisassemblyAddress(p, raw);
            if (t == null || !executable(p, t)) continue;
            any = true;
            if (!found.containsKey(t) && startsAt(p, t)) found.put(t, raw);
        }
        return any;
    }

    // ── a microcontroller's interrupt vectors ───────────────────────────────

    /** Exceptions and interrupts a Cortex-M has at most. */
    private static final int VECTORS = 16 + 480;

    /** A Cortex-M image starts with the stack's top and where the core
     *  starts on reset, then a handler for each exception and interrupt:
     *  the one word on where the code of raw bytes begins. */
    static int inVectors(Program p, TaskMonitor m) throws CancelledException {
        if (!p.getLanguageID().getIdAsString().matches("ARM:.*Cortex")) return 0;
        Memory mem = p.getMemory();
        Address table = p.getMinAddress(), stack = pointer(p, table, 4), reset = pointer(p, table.add(4), 4);
        if (stack == null || (stack.getOffset() & 3) != 0 || executable(p, stack) || !handler(p, reset)) return 0;
        Set<Address> found = new TreeSet<>();
        for (int i = 1; i < VECTORS && mem.contains(table.add(4L * i + 3)); i++) {
            m.checkCancelled();
            Address to = pointer(p, table.add(4L * i), 4);
            if (to == null) continue; // a reserved one
            if (!handler(p, to)) break;
            found.add(to);
        }
        int n = 0;
        for (Address to : found) {
            Address at = to.subtract(1);
            if (p.getFunctionManager().getFunctionContaining(at) != null) continue;
            if (p.getListing().getInstructionAt(at) == null) PseudoDisassembler.setTargetContextForDisassembly(p, to);
            if (make(p, at, m)) n++;
        }
        return n;
    }

    /** Thumb code in memory, as a vector names it: by an odd address. */
    private static boolean handler(Program p, Address a) {
        return a != null && (a.getOffset() & 1) != 0 && executable(p, a);
    }

    /** A function may start at `t`: nothing Ghidra knows of is there, or an
     *  instruction no code runs into, in no function or in one that jumps
     *  there (a tail call of it, taken in). */
    static boolean startsAt(Program p, Address t) {
        Listing l = p.getListing();
        if (p.getFunctionManager().getFunctionAt(t) != null || l.getDefinedDataContaining(t) != null) return false;
        Instruction in = l.getInstructionContaining(t), prev = l.getInstructionBefore(t);
        if (in != null && !in.getMinAddress().equals(t)) return false;
        while (prev != null && prev.isInDelaySlot()) prev = prev.getPrevious();
        if (in != null && prev != null && t.equals(prev.getFallThrough())) return false;
        // A switch's cases: a jump picks them, or they follow one whose
        // targets Ghidra didn't find.
        for (Reference r : p.getReferenceManager().getReferencesTo(t)) {
            if (!r.getReferenceType().isJump() || !r.getReferenceType().isComputed()) continue;
            Instruction jump = l.getInstructionAt(r.getFromAddress());
            if (jump == null || jump.getFlows().length != 1) return false; // else a call by a pointer
        }
        return !unread(p, t) && (prev == null || !unread(p, prev.getMinAddress()));
    }

    private static final int LARGEST = 16;
    private static final int ENOUGH = 8;

    /** What the starts of nearly all functions are a multiple of; 1 where
     *  too few are known to tell it from chance. */
    static int alignment(Program p) {
        int all = 0;
        int[] at = new int[LARGEST + 1];
        for (Function f : p.getFunctionManager().getFunctions(true)) {
            if (f.isThunk()) continue;
            all++;
            for (int n = 1; n <= LARGEST; n *= 2) if (f.getEntryPoint().getOffset() % n == 0) at[n]++;
        }
        for (int n = LARGEST; n > 1; n /= 2) if (all >= ENOUGH && at[n] >= all * 0.9) return n;
        return 1;
    }

    /** The function at `a` has a jump whose targets Ghidra didn't find. */
    private static boolean unread(Program p, Address a) {
        Function f = p.getFunctionManager().getFunctionContaining(a);
        if (f == null) return false;
        for (Instruction x : p.getListing().getInstructions(f.getBody(), true)) {
            if (x.getFlowType().isJump() && x.getFlowType().isComputed() && x.getFlows().length == 0) return true;
        }
        return false;
    }

    /** A jump takes its target from the word at `at`, and may from others. */
    static boolean readByJump(Program p, Address at) {
        for (Reference r : p.getReferenceManager().getReferencesTo(at)) {
            Instruction in = p.getListing().getInstructionAt(r.getFromAddress());
            if (in != null && in.getFlowType().isJump() && in.getFlows().length != 1) return true;
        }
        return false;
    }

    static Address pointer(Program p, Address at, int word) {
        try {
            long v = word == 8 ? p.getMemory().getLong(at) : p.getMemory().getInt(at) & 0xffffffffL;
            return v == 0 ? null : p.getAddressFactory().getDefaultAddressSpace().getAddress(v, true);
        } catch (MemoryAccessException | AddressOutOfBoundsException e) {
            return null;
        }
    }
}
