package bridge.recover;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.NavigableMap;
import java.util.Set;
import java.util.TreeMap;

import bridge.program.Gaps;
import bridge.program.Prog;
import bridge.program.Unread;

import ghidra.app.util.PseudoDisassembler;
import ghidra.app.util.opinion.BinaryLoader;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressOutOfBoundsException;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.address.AddressSpace;
import ghidra.program.model.lang.InsufficientBytesException;
import ghidra.program.model.lang.UnknownContextException;
import ghidra.program.model.lang.UnknownInstructionException;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionIterator;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Listing;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.MemoryAccessException;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.symbol.Reference;
import ghidra.util.DataConverter;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

/** Functions that words in the data name, where no relocation says which
 *  words are addresses: aligned as nearly all functions are, or right where
 *  the code before has ended, three in a row that each may name one are a
 *  table. One alone may be a number: it has to name such a place. Where the
 *  code is at small addresses, as in a raw image, any number is one: there
 *  one of a row has to name a function, or such a place. */
final class Words {
    /** Words in a row that make a table by themselves. */
    private static final int ROW = 3;
    /** Instructions between one that loads where to jump and the jump. */
    private static final int LOADED = 6;
    /** Functions start at multiples of 64 at most. */
    static final int MAX_FILL = 64;

    /** Go's tables, of offsets and sizes: a word of them that is an address
     *  of code is one by chance. */
    private static final Set<String> GO = Set.of(".gopclntab", "__gopclntab", ".go.type", ".go.module");

    private final Program p;
    private final int word;
    /** Where the code is → the word, whose low bit may say Thumb. */
    private final Map<Address, Address> found;
    private final boolean raw;
    /** Any number may be an address: a raw image starts at 0, and an ELF for
     *  ARM at 0x10000, which Unicode's tables go beyond. */
    private final boolean small;
    private final int align;

    // the row so far
    private final Map<Address, Address> row = new LinkedHashMap<>();
    private int length;
    private boolean anchored;
    /** In a table a jump reads: labels, up to the next word that is none. */
    private boolean jumps;
    /** Where the labels end that a jump loads one of. */
    private Address labels;
    /** The jump, not read as code yet, whose labels these are. */
    private Address from;

    /** A raw image's x86 jumps by a table, as bytes: a table → the jump. No
     *  code may lead there yet, and its cases read as functions. */
    private final NavigableMap<Address, Jump> written = new TreeMap<>();

    /** Where it is, and how many words its table has, 0 if it doesn't say. */
    private record Jump(Address at, long words) {}

    /** A table may start as many words behind the address in the jump, for
     *  a first case that isn't 0. */
    private static final int FIRST = 16;
    /** How far behind its jump a case is at most. */
    private static final int REACH = 1 << 15;

    Words(Program p, int word, Map<Address, Address> found) {
        this.p = p;
        this.word = word;
        this.found = found;
        raw = BinaryLoader.BINARY_NAME.equals(p.getExecutableFormat());
        align = Entries.alignment(p);
        small = raw || p.getMemory().getExecuteSet().isEmpty() || p.getMemory().getExecuteSet().getMinAddress().getOffset() <= Character.MAX_CODE_POINT;
    }

    void run(TaskMonitor m) throws CancelledException {
        AddressSetView code = p.getMemory().getExecuteSet();
        if (code.isEmpty()) return;
        AddressSpace space = p.getAddressFactory().getDefaultAddressSpace();
        DataConverter as = DataConverter.getInstance(p.getMemory().isBigEndian());
        // most words are no address of code
        long lo = Math.max(1, code.getMinAddress().getOffset()), hi = code.getMaxAddress().getOffset();
        byte[] bytes = new byte[1 << 16];
        if (raw && p.getLanguage().getProcessor().toString().equals("x86")) jumps(bytes, m);
        for (MemoryBlock b : p.getMemory().getBlocks()) {
            if (!b.isInitialized() || !b.isLoaded() || b.isExecute() && !raw || Prog.metaBlock(b) || GO.contains(b.getName())) continue;
            labels = b.getStart();
            for (long at = Math.floorMod(-b.getStart().getOffset(), word); at + word <= b.getSize(); ) {
                m.checkCancelled();
                int n = read(b, at, bytes);
                if (n < word) break;
                for (int i = 0; i + word <= n; i += word, at += word) {
                    long v = word == 8 ? as.getLong(bytes, i) : as.getInt(bytes, i) & 0xffffffffL;
                    boolean may = Long.compareUnsigned(v, lo) >= 0 && Long.compareUnsigned(v, hi) <= 0;
                    if (!may || !add(b.getStart().add(at), space.getAddress(v, true))) end();
                }
            }
            end();
        }
    }

    /** `jmp [reg*word + table]`: ff 24, a byte with 5 for no base, and the
     *  table's address in four. */
    private void jumps(byte[] bytes, TaskMonitor m) throws CancelledException {
        AddressSpace space = p.getAddressFactory().getDefaultAddressSpace();
        DataConverter as = DataConverter.getInstance(false);
        for (MemoryBlock b : p.getMemory().getBlocks()) {
            if (!b.isInitialized() || !b.isLoaded() || !b.isExecute()) continue;
            for (long at = 0; at + JUMP <= b.getSize(); at += bytes.length - JUMP - LIMIT) {
                m.checkCancelled();
                int n = read(b, at, bytes);
                for (int i = 0; i + JUMP <= n; i++) {
                    if (bytes[i] != (byte) 0xff || bytes[i + 1] != 0x24 || (bytes[i + 2] & 7) != 5) continue;
                    long table = as.getInt(bytes, i + 3);
                    Address t = space.getAddress(word == 8 ? table : table & 0xffffffffL, true);
                    Address jump = b.getStart().add(at + i);
                    // one read as code has references to its table
                    if (p.getMemory().contains(t) && p.getListing().getInstructionAt(jump) == null) written.putIfAbsent(t, new Jump(jump, words(bytes, i)));
                }
            }
        }
    }

    private static final int JUMP = 7;
    /** The bytes before it to look at for its limit. */
    private static final int LIMIT = 24;

    /** How many words the table of the jump at `i` has: before it is
     *  `cmp reg, last; ja` to what is none of the cases. */
    private static long words(byte[] b, int i) {
        for (int j = i - 2; j >= 6 && j >= i - LIMIT; j--) {
            boolean near = b[j] == 0x0f && b[j + 1] == (byte) 0x87 && j + 6 <= i;
            if (b[j] != 0x77 && !near) continue;
            if (b[j - 3] == (byte) 0x83 && (b[j - 2] & 0xf8) == 0xf8 || b[j - 2] == 0x3c || b[j - 3] == (byte) 0x80 && (b[j - 2] & 0xf8) == 0xf8) {
                return (b[j - 1] & 0xff) + 1;
            }
            if (b[j - 6] == (byte) 0x81 && (b[j - 5] & 0xf8) == 0xf8 || b[j - 5] == 0x3d) {
                return (DataConverter.getInstance(false).getInt(b, j - 4) & 0xffffffffL) + 1;
            }
        }
        return 0;
    }

    /** The word at `at` holds a case of a jump that isn't code yet, `t`: they
     *  lie behind it. */
    private boolean isCase(Address at, Address t) {
        Map.Entry<Address, Jump> table = written.floorEntry(at);
        long n = table == null ? 0 : at.subtract(table.getKey()) / word;
        if (table != null && table.getValue().words() > 0) {
            from = n < table.getValue().words() ? table.getValue().at() : null;
        } else if (table != null && n <= FIRST) {
            from = table.getValue().at();
        }
        if (from == null || t.compareTo(from) <= 0 || t.subtract(from) > REACH) from = null;
        // a table of functions may follow
        Function next = from == null ? null : one(from, true);
        if (next != null && t.compareTo(next.getEntryPoint()) >= 0) from = null;
        return from != null;
    }

    /** The word at `at` holds `to`: into the row, if that may be a
     *  function. */
    private boolean add(Address at, Address to) {
        Address t = PseudoDisassembler.getNormalizedDisassemblyAddress(p, to);
        if (t == null || !Entries.executable(p, t)) return false;
        boolean known = p.getFunctionManager().getFunctionAt(t) != null;
        boolean starts = !known && !t.equals(at) && p.getListing().getInstructionContaining(at) == null && Entries.startsAt(p, t) && (t.getOffset() % align == 0 || begins(p, t)) && !between(t) && !part(t);
        Address jump = isCase(at, t) ? from : null;
        if (jump != null) {
            end();
            from = jump;
            return true;
        }
        boolean read = Entries.readByJump(p, at);
        jumps = read || jumps && (known || starts);
        Address end = labels(at);
        if (end.compareTo(labels) > 0) labels = end;
        if (jumps || at.compareTo(labels) < 0 || !known && !starts) {
            boolean in = jumps;
            end();
            jumps = in;
            return true;
        }
        length++;
        boolean first = starts && begins(p, t);
        anchored |= known || first;
        if (first) found.put(t, to);
        else if (starts) row.put(t, to);
        return true;
    }

    private void end() {
        if (length >= ROW && (anchored || !small)) found.putAll(row);
        row.clear();
        length = 0;
        anchored = jumps = false;
        from = null;
    }

    /** The end of a table of labels at `at`, or `at` where there is none. A
     *  jump there takes its target from the table, and the code right
     *  behind the jump is one of them: nothing else leads to that. All are
     *  in the function that jumps; a table of functions may follow. */
    private Address labels(Address at) {
        Address end = at;
        for (Reference r : p.getReferenceManager().getReferencesTo(at)) {
            Address behind = behindJump(p.getListing().getInstructionAt(r.getFromAddress()));
            if (behind == null) continue;
            Function f = one(behind, false), g = one(behind, true);
            boolean theirs = false;
            Address a = at;
            for (; ; a = a.add(word)) {
                Address to = Entries.pointer(p, a, word), t = to == null ? null : PseudoDisassembler.getNormalizedDisassemblyAddress(p, to);
                if (t == null || !Entries.executable(p, t)) break;
                if (f != null && t.compareTo(f.getEntryPoint()) <= 0 || g != null && t.compareTo(g.getEntryPoint()) >= 0) break;
                theirs |= t.equals(behind);
            }
            if (theirs && a.compareTo(end) > 0) end = a;
        }
        return end;
    }

    /** The function that starts next after `a`, or last before it. */
    private Function one(Address a, boolean after) {
        FunctionIterator it = p.getFunctionManager().getFunctions(after ? a.next() : a.previous(), after);
        return it.hasNext() ? it.next() : null;
    }

    /** Where the code goes on behind the jump to an address that `in`
     *  loads, or takes itself; null where there is no such jump. */
    private Address behindJump(Instruction in) {
        for (int n = 0; in != null && n <= LOADED; n++, in = in.getNext()) {
            if (in.getFlowType().isJump() && in.getFlowType().isComputed()) {
                for (int i = in.getDelaySlotDepth(); i > 0 && in.getNext() != null; i--) in = in.getNext();
                return aligned(in.getMaxAddress().next());
            }
            if (!in.getFlowType().isFallthrough()) return null;
        }
        return null;
    }

    /** `a`, or the end of the `nop`s there. */
    private Address aligned(Address a) {
        PseudoDisassembler read = new PseudoDisassembler(p);
        try {
            while (a != null) {
                Instruction in = read.disassemble(a);
                if (in == null || !Gaps.nop(in)) break;
                a = a.add(in.getLength());
            }
        } catch (InsufficientBytesException | UnknownInstructionException | UnknownContextException | AddressOutOfBoundsException e) {
            // no code there
        }
        return a;
    }

    private static int read(MemoryBlock b, long at, byte[] into) {
        try {
            return b.getBytes(b.getStart().add(at), into);
        } catch (MemoryAccessException e) {
            return 0;
        }
    }

    /** The code before `t`, but for what fills the space up to it, is known,
     *  and ends there. */
    static boolean begins(Program p, Address t) {
        Listing l = p.getListing();
        Instruction prev = l.getInstructionBefore(t);
        while (prev != null && Gaps.padding(prev)) prev = prev.getPrevious();
        while (prev != null && prev.isInDelaySlot()) prev = prev.getPrevious();
        if (prev == null || prev.hasFallthrough() || !prev.getMinAddress().hasSameAddressSpace(t)) return false;
        Address end = prev.getMaxAddress();
        for (int i = prev.getDelaySlotDepth(); i > 0 && l.getInstructionAfter(end) != null; i--) end = l.getInstructionAfter(end).getMaxAddress();
        return t.subtract(end) <= MAX_FILL && filled(p, end.next(), t);
    }

    /** Nothing is from `a` up to `t` but fill, and the constants the code
     *  before keeps behind itself. */
    private static boolean filled(Program p, Address a, Address t) {
        PseudoDisassembler read = new PseudoDisassembler(p);
        while (a != null && a.compareTo(t) < 0) {
            int n = Unread.constant(p, a);
            if (n == 0) n = fill(p, a, read);
            if (n == 0) return false;
            a = Unread.step(a, n);
        }
        return t.equals(a);
    }

    /** What comes behind such from `a` on; null: nothing up to `end`. */
    static Address pastFill(Program p, Address a, Address end) {
        PseudoDisassembler read = new PseudoDisassembler(p);
        while (a != null && a.compareTo(end) <= 0) {
            int n = Unread.constant(p, a);
            if (n == 0) n = fill(p, a, read);
            if (n == 0) return a;
            a = Unread.step(a, n);
        }
        return null;
    }

    /** The function that has `t` jumps there on a condition, and nothing
     *  else does. */
    private boolean part(Address t) {
        Function f = p.getFunctionManager().getFunctionContaining(t);
        boolean any = false;
        for (Reference r : f == null ? List.<Reference>of() : p.getReferenceManager().getReferencesTo(t)) {
            if (!r.getReferenceType().isFlow()) continue;
            if (!r.getReferenceType().isConditional() || !f.getBody().contains(r.getFromAddress())) return false;
            any = true;
        }
        return any;
    }

    /** `t` is in the fill before a function. */
    private boolean between(Address t) {
        Address a = pastFill(p, t, p.getMemory().getBlock(t).getEnd());
        return a == null || !a.equals(t) && p.getFunctionManager().getFunctionAt(a) != null;
    }

    /** The length of the fill at `a`, or 0. ARM's is told by its bytes, as
     *  nothing says there which of its two instruction sets to read; x86's
     *  is read as code, where one can be longer than a byte. */
    private static int fill(Program p, Address a, PseudoDisassembler read) {
        int align = Unread.alignment(p);
        String cpu = p.getLanguage().getProcessor().toString();
        try {
            if (align == 2) {
                int half = p.getMemory().getShort(a) & 0xffff;
                if (half == 0 || cpu.equals("ARM") && THUMB_FILL.contains(half)) return 2;
            }
            if (align > 1 && a.getOffset() % 4 == 0) {
                int whole = p.getMemory().getInt(a);
                if (whole == 0 || cpu.equals("ARM") && ARM_FILL.contains(whole) || cpu.equals("MIPS") && whole == LLD_MIPS) return 4;
            }
            if (align == 1 && Unread.filler(p, a)) return 1;
            Instruction in = p.getListing().getInstructionAt(a);
            if (in == null) in = read.disassemble(a);
            return in != null && (Gaps.padding(in) || Unread.guards(p, in)) ? in.getLength() : 0;
        } catch (MemoryAccessException | InsufficientBytesException | UnknownInstructionException | UnknownContextException | AddressOutOfBoundsException e) {
            return 0;
        }
    }

    /** `nop`, `mov r8,r8`, and what lld puts between functions. */
    private static final Set<Integer> THUMB_FILL = Set.of(0xbf00, 0x46c0, 0xd4d4);
    /** `nop`, `mov r0,r0`. */
    private static final Set<Integer> ARM_FILL = Set.of(0xe320f000, 0xe1a00000);
    private static final int LLD_MIPS = 0xefefefef;
}
