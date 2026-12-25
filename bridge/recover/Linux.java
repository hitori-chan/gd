package bridge.recover;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.regex.Pattern;

import bridge.program.Gaps;

import ghidra.app.cmd.disassemble.DisassembleCommand;
import ghidra.app.util.opinion.ElfLoader;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressOutOfBoundsException;
import ghidra.program.model.listing.CodeUnit;
import ghidra.program.model.listing.CommentType;
import ghidra.program.model.listing.FlowOverride;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.Memory;
import ghidra.program.model.mem.MemoryAccessException;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.symbol.RefType;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.SourceType;
import ghidra.program.model.symbol.Symbol;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

/** Ways Linux's code goes that only its own tables say, in the kernel and in
 *  each module: `__bug_table`, whose warnings trap (`ud2`, `brk`) and are
 *  gone on from; `__jump_table`, the `nop`s that a static key makes jumps
 *  while the kernel runs, and its jumps that become `nop`s; `__ex_table`,
 *  where code goes on that has read what isn't there. Without them a function
 *  ends at its first warning. */
public final class Linux {
    private Linux() {}

    /** `bug_entry`'s flag for a warning. */
    private static final int WARNING = 1;

    /** An entry of a table: where it is, and the places it starts with. */
    private record Entry(Address at, Address[] to) {}

    /** Before analysis: that code, and references there. How many ways. */
    public static int before(Program p, TaskMonitor m) throws CancelledException {
        if (!ElfLoader.isElf(p)) return 0;
        Address thunk = symbol(p, "__x86_return_thunk");
        if (thunk != null) for (Function f : p.getFunctionManager().getFunctions(true)) returns(p, f.getEntryPoint(), thunk, m);
        Map<Address, List<Address>> ways = new LinkedHashMap<>();
        TreeSet<Address> warnings = new TreeSet<>();
        for (Bug b : bugs(p, m)) if (b.warns) warnings.add(b.at);
        for (Entry e : table(p, "jump_table", 2, List.of(8 + p.getDefaultPointerSize()), m).entries) ways.computeIfAbsent(e.to[0], k -> new ArrayList<>()).add(e.to[1]);
        for (Entry e : table(p, "ex_table", 2, List.of(8, 12, 16), m).entries) ways.computeIfAbsent(e.to[0], k -> new ArrayList<>()).add(e.to[1]);
        int n = 0;
        for (Address trap : warnings) {
            Instruction in = trap(p, trap, m);
            // PowerPC's are conditional: code goes on by itself
            if (in == null || in.getFallThrough() != null || goesOn(in) != null) continue;
            // in place of the exception a jump to what follows: all registers
            // are as they were, which after a call they wouldn't be
            Address next = in.getMaxAddress().next();
            Reference r = p.getReferenceManager().addMemoryReference(in.getMinAddress(), next, RefType.CALLOTHER_OVERRIDE_JUMP, SourceType.ANALYSIS, CodeUnit.MNEMONIC);
            p.getReferenceManager().setPrimary(r, true);
            if (thunk != null) returns(p, next, thunk, m);
            code(p, next, m);
            n++;
        }
        says(p, m).forEach((at, text) -> {
            if (p.getListing().getComment(CommentType.EOL, at) == null) p.getListing().setComment(at, CommentType.EOL, text);
        });
        for (Map.Entry<Address, List<Address>> e : ways.entrySet()) {
            Instruction in = read(p, e.getKey(), m);
            if (in == null) continue;
            List<Address> to = new ArrayList<>(e.getValue());
            if (in.getFlowType().isJump() && in.getFallThrough() == null) to.add(in.getMaxAddress().next()); // the `nop` it becomes
            for (Address a : to) {
                if (a.equals(in.getFallThrough()) || List.of(in.getFlows()).contains(a)) continue;
                p.getReferenceManager().addMemoryReference(in.getMinAddress(), a, RefType.CONDITIONAL_JUMP, SourceType.ANALYSIS, CodeUnit.MNEMONIC);
                code(p, a, m);
                n++;
            }
        }
        return n;
    }

    /** In a linked kernel every return may be a jump to `__x86_return_thunk`,
     *  and what does nothing is that jump alone. Ghidra takes it for a thunk,
     *  which has the call fixup of what it jumps to, a return: code would end
     *  at each call of it. So the jump at `at` is made the return it is. */
    private static void returns(Program p, Address at, Address thunk, TaskMonitor m) throws CancelledException {
        m.checkCancelled();
        Memory mem = p.getMemory();
        try {
            Address jump = (mem.getInt(at) == ENDBR64) ? at.add(4) : at;
            byte op = mem.getByte(jump);
            Address to = op == (byte) 0xe9 ? jump.addWrap(5 + mem.getInt(jump.add(1))) : op == (byte) 0xeb ? jump.addWrap(2 + mem.getByte(jump.add(1))) : null;
            if (jump.equals(thunk) || !thunk.equals(to)) return;
            Instruction in = read(p, jump, m);
            if (in != null && in.getFlowOverride() == FlowOverride.NONE) in.setFlowOverride(FlowOverride.RETURN);
        } catch (MemoryAccessException | AddressOutOfBoundsException e) {
            // no code of the file's: a module has it as another's
        }
    }

    private static final int ENDBR64 = 0xfa1e0ff3;

    /** The trap at `at` or, for a warning with a message (on x86 since 6.19),
     *  that of `__WARN_trap`, which is called there and returns: `ud1; ret`.
     *  A static call goes there by a jump. */
    private static Instruction trap(Program p, Address at, TaskMonitor m) throws CancelledException {
        Instruction in = read(p, at, m);
        if (in == null || !in.getFlowType().isCall()) return in;
        for (int n = 0; n < 4 && in != null && in.getFlows().length == 1 && (n == 0 || in.getFlowType() == RefType.UNCONDITIONAL_JUMP); n++) in = read(p, in.getFlows()[0], m);
        return in != null && Gaps.padding(in) && !Gaps.nop(in) ? in : null;
    }

    /** A trap of `__bug_table`: the source's line and what it warns of, as
     *  far as the table has them. */
    private record Bug(Address at, boolean warns, String says, String format) {}

    private static List<Bug> bugs(Program p, TaskMonitor m) throws CancelledException {
        List<Bug> out = new ArrayList<>();
        try {
            // {address, file, line, flags}, on x86 since 6.19 {address,
            // format, file, line, flags}; without the source's names
            // {address, flags} or {address, format, flags}, both padded
            Table t = table(p, "bug_table", 1, List.of(8, 12, 16), m);
            boolean named = t.size == 16 || t.size == 12 && !formats(p, t, m);
            for (Entry e : t.entries) {
                boolean warns = (p.getMemory().getShort(e.at.add(named ? t.size - 2 : t.size - 4)) & WARNING) != 0;
                String file = named ? text(p, t, e.at.add(t.size - 8)) : null, format = t.size == 16 || t.size == 12 && !named ? text(p, t, e.at.add(4)) : null;
                String says = (file == null || file.isBlank() ? "" : " " + file + ":" + (p.getMemory().getShort(e.at.add(t.size - 4)) & 0xffff))
                    + (format == null || format.isBlank() ? "" : ": " + format.strip());
                out.add(new Bug(e.to[0], warns, says.isEmpty() ? null : (warns ? "WARN" : "BUG") + says, format));
            }
        } catch (MemoryAccessException | AddressOutOfBoundsException e) {
            // cut off: what there was
        }
        return out;
    }

    /** The entries of 12 bytes have a format and no file: their last two are
     *  padding, and not all they name are files. */
    private static boolean formats(Program p, Table t, TaskMonitor m) throws CancelledException, MemoryAccessException {
        boolean files = true;
        for (Entry e : t.entries) {
            m.checkCancelled();
            if (p.getMemory().getShort(e.at.add(10)) != 0) return false;
            String s = text(p, t, e.at.add(4));
            files &= s == null || FILE.matcher(s).matches();
        }
        return !files;
    }

    private static final Pattern FILE = Pattern.compile("[^ ]+\\.(c|h|S|rs)");

    /** What the table says of each trap: its comment, and nobody's note. */
    public static Map<Address, String> says(Program p, TaskMonitor m) throws CancelledException {
        Map<Address, String> out = new TreeMap<>();
        if (ElfLoader.isElf(p)) for (Bug b : bugs(p, m)) if (b.says != null) out.put(b.at, b.says);
        return out;
    }

    /** The message of each warning that is a call, by where that is: the
     *  table has the place its `bug_entry` is named at, and the compiler puts
     *  arguments between the two. */
    static Map<Address, String> messages(Program p, TaskMonitor m) throws CancelledException {
        Map<Address, String> out = new TreeMap<>();
        if (!ElfLoader.isElf(p)) return out;
        for (Bug b : bugs(p, m)) {
            m.checkCancelled();
            if (!b.warns || b.format == null || b.format.length() >= LONGEST) continue;
            Instruction in = p.getListing().getInstructionAt(b.at);
            for (int n = 0; n < BETWEEN && in != null && in.getFlowType().isFallthrough(); n++) in = p.getListing().getInstructionAt(in.getFallThrough());
            if (in != null && in.getFlowType().isCall() && traps(p, in, m)) out.put(in.getMinAddress(), b.format);
        }
        return out;
    }

    private static final int BETWEEN = 40;

    /** A call of `__WARN_trap`: by its code or, in a module, its name. */
    private static boolean traps(Program p, Instruction call, TaskMonitor m) throws CancelledException {
        if (call.getFlows().length != 1) return false;
        Function to = p.getFunctionManager().getFunctionAt(call.getFlows()[0]);
        return to != null && to.getName().matches("__(SCT__)?WARN_trap") || trap(p, call.getMinAddress(), m) != null;
    }

    /** The string an entry's field refers to, or null: none is no reason to
     *  leave out what the entry's trap does. */
    private static String text(Program p, Table t, Address field) {
        StringBuilder out = new StringBuilder();
        try {
            int v = p.getMemory().getInt(field);
            Address at = t.offsets ? field.add(v) : field.getNewAddress(v & 0xffffffffL);
            for (byte c; out.length() < LONGEST && (c = p.getMemory().getByte(at)) != 0; at = at.add(1)) {
                if (c < ' ' && c != '\n' && c != '\t') return null;
                out.append((char) c);
            }
            return out.toString();
        } catch (MemoryAccessException | AddressOutOfBoundsException e) {
            return null;
        }
    }

    /** Of a warning's text; its condition may be long. */
    private static final int LONGEST = 400;

    /** Where code goes on after `trap`, one of a warning; else null. */
    public static Address goesOn(Instruction trap) {
        for (Reference r : trap.getReferencesFrom()) if (r.getReferenceType() == RefType.CALLOTHER_OVERRIDE_JUMP) return r.getToAddress();
        return null;
    }

    /** Where a static key or a fault leads from `f`'s code, which the
     *  decompiler follows none of. */
    public static Set<Address> apart(Function f) {
        Set<Address> out = new TreeSet<>();
        Program p = f.getProgram();
        if (List.of("jump_table", "ex_table").stream().allMatch(t -> p.getMemory().getBlock("__" + t) == null && symbol(p, "__start___" + t) == null)) return out;
        for (Address from : p.getReferenceManager().getReferenceSourceIterator(f.getBody(), true)) {
            for (Reference r : p.getReferenceManager().getReferencesFrom(from)) {
                if (r.getReferenceType() != RefType.CONDITIONAL_JUMP || r.getSource() != SourceType.ANALYSIS) continue;
                Instruction in = p.getListing().getInstructionAt(from);
                if (in != null && !in.getFlowType().isConditional()) out.add(r.getToAddress());
            }
        }
        return out;
    }

    /** The instruction at `a`, and what it goes on to: Ghidra, which comes
     *  there later, stops at what has been read. */
    private static Instruction read(Program p, Address a, TaskMonitor m) throws CancelledException {
        code(p, a, m);
        return p.getListing().getInstructionAt(a);
    }

    private static void code(Program p, Address a, TaskMonitor m) throws CancelledException {
        m.checkCancelled();
        if (p.getListing().getInstructionAt(a) == null) new DisassembleCommand(a, null, true).applyTo(p, m);
    }

    private record Table(int size, boolean offsets, List<Entry> entries) {}

    /** The table by its section or, in the kernel, by the symbols around it,
     *  with entries of the first of `sizes` by which each starts with
     *  `places` of code: offsets from where they are, else addresses. Empty
     *  if there is none like that. */
    private static Table table(Program p, String name, int places, List<Integer> sizes, TaskMonitor m) throws CancelledException {
        Address start = symbol(p, "__start___" + name), stop = symbol(p, "__stop___" + name);
        MemoryBlock b = p.getMemory().getBlock("__" + name);
        if ((start == null || stop == null) && b != null) {
            start = b.getStart();
            stop = b.getEnd().next();
        }
        long length = start == null || stop == null ? 0 : stop.subtract(start);
        if (length <= 0) return new Table(0, true, List.of());
        for (boolean offsets : new boolean[] {true, false}) {
            for (int size : sizes) {
                List<Entry> all = length % size == 0 ? read(p, start, (int) (length / size), size, places, offsets, m) : null;
                if (all != null) return new Table(size, offsets, all);
            }
        }
        return new Table(0, true, List.of());
    }

    private static List<Entry> read(Program p, Address start, int n, int size, int places, boolean offsets, TaskMonitor m) throws CancelledException {
        Memory mem = p.getMemory();
        int word = offsets ? 4 : p.getDefaultPointerSize();
        if (places * word > size) return null;
        List<Entry> out = new ArrayList<>();
        try {
            for (int i = 0; i < n; i++) {
                m.checkCancelled();
                Address at = start.add((long) i * size);
                Address[] to = new Address[places];
                for (int k = 0; k < places; k++) {
                    Address cell = at.add((long) k * word);
                    long v = word == 8 ? mem.getLong(cell) : mem.getInt(cell);
                    to[k] = offsets ? cell.add(v) : start.getNewAddress(word == 8 ? v : v & 0xffffffffL);
                    MemoryBlock b = mem.getBlock(to[k]);
                    if (b == null || !b.isExecute() || !b.isInitialized()) return null;
                }
                out.add(new Entry(at, to));
            }
        } catch (MemoryAccessException | AddressOutOfBoundsException e) {
            return null;
        }
        return out;
    }

    private static Address symbol(Program p, String name) {
        List<Symbol> of = p.getSymbolTable().getGlobalSymbols(name);
        return of.size() == 1 && of.get(0).getAddress().isMemoryAddress() ? of.get(0).getAddress() : null;
    }
}
