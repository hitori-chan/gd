package bridge.recover;

import java.util.List;
import java.util.Map;
import java.util.NavigableMap;

import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressOutOfBoundsException;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.Memory;
import ghidra.program.model.mem.MemoryAccessException;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.symbol.Reference;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

/** A 64-bit Windows program's exception directory (`.pdata`, `.xdata`), and
 *  the jumps its linker puts between the parts of an ARM64 function. */
final class Pdata {
    private Pdata() {}

    /** A 64-bit PE's: where each function starts and ends, and how it
     *  unwinds. A part the compiler moved away has an entry that goes on
     *  from another's. One right behind the code it goes on from, where a
     *  function saves registers in steps, is more of the same; but parts of
     *  many functions lie behind each other too. x64's says whose it is. On
     *  ARM64 it is the code before it that runs on into more of the same. */
    static void read(Program p, NavigableMap<Address, UnwindTable.Entry> out, TaskMonitor m) throws CancelledException, MemoryAccessException {
        Memory mem = p.getMemory();
        String cpu = p.getLanguage().getProcessor().toString();
        boolean arm = cpu.equals("AARCH64");
        if (!arm && !(cpu.equals("x86") && p.getDefaultPointerSize() == 8)) return;
        // where the header says: an ARM64X program's section has another table
        // behind it, of its code for x64
        Address header = image(p, mem.getInt(image(p, 0x3c)) + 24);
        Address directory = header.add(mem.getShort(header) == 0x20b ? 112 + 3 * 8 : 96 + 3 * 8);
        Address table = image(p, mem.getInt(directory));
        int length = mem.getInt(directory.add(4)), size = arm ? 8 : 12;
        for (int i = 0; i + size <= length; i += size) {
            m.checkCancelled();
            Address at = table.add(i);
            int begin = mem.getInt(at), how = mem.getInt(at.add(size - 4));
            if (begin == 0) return;
            Address start = image(p, begin), end, of = null;
            boolean part;
            try {
                if (arm) {
                    Extent e = extent(p, how);
                    part = e.part();
                    end = start.addWrap(e.size());
                } else {
                    of = chained(p, how);
                    part = of != null;
                    end = image(p, mem.getInt(at.add(4)));
                }
            } catch (MemoryAccessException e) {
                continue; // what it leads to isn't in the file
            }
            if (!code(p, start, end)) continue;
            Map.Entry<Address, UnwindTable.Entry> before = part ? out.lowerEntry(start) : null;
            if (before != null && start.equals(before.getValue().end()) && more(p, before, start, of)) {
                out.put(before.getKey(), new UnwindTable.Entry(before.getValue().function(), end, true, before.getValue().of()));
            } else {
                out.put(start, new UnwindTable.Entry(!part, end, true, of));
            }
        }
        if (arm) islands(p, out, m);
    }

    /** From `start` to `end` may be a function's code: a packed program's
     *  table can hold anything. */
    private static boolean code(Program p, Address start, Address end) {
        MemoryBlock b = p.getMemory().getBlock(start);
        return b != null && b.isExecute() && end.compareTo(start) > 0 && b.contains(end.previous());
    }

    /** What the entry `how` is chained to, and that one and so on: where a
     *  function starts; null for one that is a function's itself. */
    private static Address chained(Program p, int how) throws MemoryAccessException {
        Memory mem = p.getMemory();
        Address of = null;
        for (int n = 0; n < MAX_CHAIN; n++) {
            Address info = image(p, how & ~1), next = info;
            if ((how & 1) == 0) {
                if ((mem.getByte(info) >> 3 & 4) == 0) return of; // UNW_FLAG_CHAININFO
                next = info.add(4 + ((mem.getByte(info.add(2)) & 0xff) + 1 & ~1) * 2L);
            }
            of = image(p, mem.getInt(next));
            how = mem.getInt(next.add(8));
        }
        return of;
    }

    private static final int MAX_CHAIN = 32;

    /** The part at `start` goes on with the code of the entry before it. */
    private static boolean more(Program p, Map.Entry<Address, UnwindTable.Entry> before, Address start, Address of) {
        if (of != null) return of.equals(before.getValue().function() ? before.getKey() : before.getValue().of());
        Instruction in = before.getValue().function() ? p.getListing().getInstructionAt(start) : null;
        return in != null && in.getFallFrom() != null;
    }

    /** The table has a linker's jump to a part, not one from a part back to
     *  its function; those lie behind other code too. Only branches on a
     *  condition need one: what is called, or jumped to by a plain branch,
     *  is lld's way to a function far off. */
    private static void islands(Program p, NavigableMap<Address, UnwindTable.Entry> out, TaskMonitor m) throws CancelledException {
        for (UnwindTable.Entry e : List.copyOf(out.values())) {
            m.checkCancelled();
            for (Address a = e.end(), next; !out.containsKey(a) && island(p, a); a = next) {
                next = a.addWrap(ISLAND);
                if (!used(p, a)) out.put(a, new UnwindTable.Entry(false, next, true, null));
            }
        }
    }

    /** `in` is the `br` of a linker's jump to a part, or back from one. */
    static boolean fromIsland(Program p, NavigableMap<Address, UnwindTable.Entry> starts, Instruction in) {
        Map.Entry<Address, UnwindTable.Entry> e = UnwindTable.around(starts, in.getMinAddress());
        return e != null && e.getValue().sure() && !e.getValue().function() && island(p, e.getKey());
    }

    /** Code calls `a`, or a plain jump leads there. */
    private static boolean used(Program p, Address a) {
        for (Reference r : p.getReferenceManager().getReferencesTo(a)) {
            Instruction in = r.getReferenceType().isFlow() ? p.getListing().getInstructionAt(r.getFromAddress()) : null;
            if (in != null && !in.getPrototype().getFlowType(in.getInstructionContext()).isConditional()) return true;
        }
        return false;
    }

    /** ARM64's `adrp x16, …`, with which a linker's jumps start: x16 is its. */
    static boolean linkers(Program p, Address a) {
        try {
            return (p.getMemory().getInt(a) & 0x9f00001f) == 0x90000010;
        } catch (MemoryAccessException | AddressOutOfBoundsException e) {
            return false;
        }
    }

    /** `adrp x16, …; add x16, x16, …; br x16` is at `a`. */
    static boolean island(Program p, Address a) {
        Memory mem = p.getMemory();
        try {
            return linkers(p, a) && (mem.getInt(a.add(4)) & 0xffc003ff) == 0x91000210 && mem.getInt(a.add(8)) == 0xd61f0200;
        } catch (MemoryAccessException | AddressOutOfBoundsException e) {
            return false;
        }
    }

    private static Address image(Program p, int offset) {
        return p.getImageBase().addWrap(offset & 0xffffffffL);
    }

    /** What an ARM64 entry's second word says of its code. */
    private record Extent(long size, boolean part) {}

    /** How long the linker's jump is where a branch doesn't reach. */
    private static final int ISLAND = 12;

    private static Extent extent(Program p, int how) throws MemoryAccessException {
        int kind = how & 3;
        if (kind == 3) return new Extent(ISLAND, true);
        if (kind != 0) return new Extent((how >> 2 & 0x7ff) * 4L, kind == 2);
        Memory mem = p.getMemory();
        Address info = image(p, how);
        int head = mem.getInt(info);
        long size = (head & 0x3ffff) * 4L;
        int ends = head >>> 22 & 31, words = head >>> 27;
        Address codes = info.add(4);
        if (ends == 0 && words == 0) {
            int more = mem.getInt(codes);
            ends = more & 0xffff;
            words = more >>> 16 & 0xff;
            codes = codes.add(4);
        }
        if ((head >>> 21 & 1) == 0) codes = codes.add(4L * ends); // where each epilogue is
        // A part's prologue ran elsewhere: `end_c`, then what it did, and `end`.
        for (int i = 0; i < words * 4; ) {
            int code = mem.getByte(codes.add(i)) & 0xff;
            if (code == END || code == END_C) return new Extent(size, code == END_C);
            i += code < 0xc0 ? 1 : code < 0xe0 || code == 0xe2 ? 2 : code == 0xe0 ? 4 : code == 0xe7 ? 3 : 1;
        }
        return new Extent(size, false);
    }

    /** ARM64's unwind codes that end the list, and a part's own. */
    private static final int END = 0xe4, END_C = 0xe5;
}
