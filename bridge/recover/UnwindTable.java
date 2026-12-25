package bridge.recover;

import java.util.Map;
import java.util.NavigableMap;
import java.util.TreeMap;

import bridge.program.Gaps;
import bridge.program.GoFunctions;
import bridge.program.Handlers;

import ghidra.app.util.opinion.PeLoader;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressOutOfBoundsException;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.listing.CommentType;
import ghidra.program.model.listing.Data;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Listing;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.Memory;
import ghidra.program.model.mem.MemoryAccessException;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.SourceType;
import ghidra.program.model.symbol.Symbol;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

/** The tables an exception is unwound with, as every program has them: where
 *  its functions start and end. Of ELF's this reads `.eh_frame`, as Ghidra
 *  lays it out, and 32-bit ARM's index; a 64-bit Windows program's is
 *  {@link Pdata}, Go's own {@link GoFunctions}. An ELF file without any may
 *  have symbols that say it, {@link Extents}. */
public final class UnwindTable {
    private UnwindTable() {}

    /** What the tables say of an address: that a function starts there, or,
     *  if not, that maybe none does (the one before ends, or a part of one
     *  starts); and where its code ends, null where they don't. `sure`: they
     *  tell parts from functions, so that it is what they say; `of`: the
     *  function a part is of, null where they don't say. */
    record Entry(boolean function, Address end, boolean sure, Address of) {
        boolean surely() {
            return sure && function;
        }
    }

    /** The entry whose code `a` is. */
    static Map.Entry<Address, Entry> around(NavigableMap<Address, Entry> starts, Address a) {
        Map.Entry<Address, Entry> e = starts.floorEntry(a);
        return e == null || e.getValue().end() == null || a.compareTo(e.getValue().end()) >= 0 ? null : e;
    }

    /** The table says `a` is in a part. */
    static boolean partial(NavigableMap<Address, Entry> starts, Address a) {
        Map.Entry<Address, Entry> e = around(starts, a);
        return e != null && e.getValue().sure() && !e.getValue().function();
    }

    /** An .eh_frame entry's bytes from its code's start to its rules. */
    private static final int MAX_FIELDS = 64;
    /** DW_CFA_…: rules that place the frame, or a register saved in it. */
    private static final int OFFSET_EXTENDED = 5, DEF_CFA = 0xc, DEF_CFA_OFFSET = 0xe, OFFSET = 0x80;
    /** EXIDX_CANTUNWIND. */
    private static final int CANT_UNWIND = 1;

    /** Every address the tables say something of. */
    static NavigableMap<Address, Entry> read(Program p, TaskMonitor m) throws CancelledException {
        TreeMap<Address, Entry> out = new TreeMap<>();
        for (MemoryBlock b : p.getMemory().getBlocks()) {
            try {
                switch (b.getName()) {
                    case ".eh_frame", "__eh_frame" -> frames(p, b, out, m);
                    case ".ARM.exidx" -> index(p, b, out, m);
                    default -> { }
                }
            } catch (MemoryAccessException e) {
                // cut short: those before it
            }
        }
        for (var e : GoFunctions.of(p, m).entrySet()) out.put(e.getKey(), new Entry(true, e.getValue().end(), true, null));
        try {
            if (PeLoader.PE_NAME.equals(p.getExecutableFormat())) Pdata.read(p, out, m);
        } catch (MemoryAccessException e) {
            // as above
        }
        return out.isEmpty() ? new TreeMap<>(Extents.of(p, m)) : out;
    }

    /** The same, also before analysis has laid .eh_frame out: what a repair
     *  of the flow after a call that doesn't return must leave alone.
     *  Ghidra's follows the calls it meets, too, so in a program without
     *  symbols, where nothing else says what is a function, each such call
     *  takes it through most of the code. */
    public static AddressSet known(Program p, TaskMonitor m) throws CancelledException {
        AddressSet out = new AddressSet();
        for (Address a : read(p, m).keySet()) out.add(a);
        MemoryBlock b = p.getMemory().getBlock(".eh_frame_hdr");
        try {
            if (b != null && b.isInitialized()) sorted(p, b, out, m);
        } catch (MemoryAccessException e) {
            // cut short: those before it
        }
        return out;
    }

    /** The linker's sorted list of what .eh_frame has: where each function
     *  starts and its entry is, from the list's own start, 4 bytes each. */
    private static void sorted(Program p, MemoryBlock b, AddressSet out, TaskMonitor m) throws CancelledException, MemoryAccessException {
        Memory mem = p.getMemory();
        Address at = b.getStart();
        // version 1; .eh_frame's address in 4 bytes, a count in 4, the list
        if (b.getSize() < 12 || mem.getByte(at) != 1 || (mem.getByte(at.add(1)) & 0xf) != 0xb || mem.getByte(at.add(2)) != 3 || mem.getByte(at.add(3)) != 0x3b) return;
        long n = mem.getInt(at.add(8)) & 0xffffffffL;
        for (long i = 12; i + 8 <= b.getSize() && n-- > 0; i += 8) {
            m.checkCancelled();
            out.add(at.addWrap(mem.getInt(at.add(i))));
        }
    }

    /** DWARF's: Ghidra lays each entry out, with a reference to the code. */
    private static void frames(Program p, MemoryBlock b, Map<Address, Entry> out, TaskMonitor m) throws CancelledException {
        var rm = p.getReferenceManager();
        for (Address from : rm.getReferenceSourceIterator(new AddressSet(b.getStart(), b.getEnd()), true)) {
            m.checkCancelled();
            for (Reference r : rm.getReferencesFrom(from)) {
                Address t = r.getToAddress();
                Address end = end(p, from, t);
                if (end != null && (named(p, t) || handles(p, t))) out.put(t, new Entry(false, end, true, null));
                else out.put(pastNop(p, t), new Entry(!part(p, from), end, false, null));
            }
        }
    }

    /** Where the code of the entry with its start at `from` ends: how long
     *  it is comes next, in as many bytes. */
    private static Address end(Program p, Address from, Address start) {
        Data d = p.getListing().getDefinedDataAt(from);
        Address at = d == null ? null : from.add(d.getLength());
        String says = at == null ? null : p.getListing().getComment(CommentType.EOL, at);
        if (says == null || !says.startsWith("(FDE) PcRange")) return null;
        try {
            long n = d.getLength() == 8 ? p.getMemory().getLong(at) : d.getLength() == 4 ? p.getMemory().getInt(at) & 0xffffffffL : 0;
            return n > 0 ? start.add(n) : null;
        } catch (MemoryAccessException | AddressOutOfBoundsException e) {
            return null;
        }
    }

    /** A compiler's name for a part is at `t`. (`f.cold.1` is a function
     *  with clang.) */
    private static boolean named(Program p, Address t) {
        for (Symbol s : p.getSymbolTable().getSymbols(t)) if (s.getSource() == SourceType.IMPORTED && s.getName().endsWith(".cold")) return true;
        return false;
    }

    /** The code from `t` is a part that starts with where the unwinder goes:
     *  a compiler puts a NOP there then, for that at no distance is none. No
     *  function starts so. Its rules may be a function's, for the NOP. */
    private static boolean handles(Program p, Address t) {
        Instruction in = Handlers.read(p, t);
        Address next = in == null || !Gaps.nop(in) ? null : in.getMaxAddress().next();
        return next != null && Handlers.landing(p, next);
    }

    /** Where the function of an entry starting at `t` does: glibc's
     *  trampolines have a NOP before them, for an unwinder that looks up the
     *  byte before the address it returns to. */
    private static Address pastNop(Program p, Address t) {
        Instruction in = t.getOffset() % 16 == 0 ? null : p.getListing().getInstructionAt(t);
        Address next = in == null || !in.getMnemonicString().equalsIgnoreCase("nop") ? null : in.getMaxAddress().next();
        return next != null && next.getOffset() % 16 == 0 ? next : t;
    }

    /** Whether the entry with its code's start at `from` is of a part a
     *  compiler moved away: its first rule is that the frame is there
     *  already. A function's says so after an instruction or more. */
    private static boolean part(Program p, Address from) {
        Listing l = p.getListing();
        Address end = p.getMemory().getBlock(from).getEnd();
        if (end.subtract(from) > MAX_FIELDS) end = from.add(MAX_FIELDS);
        for (Address a : l.getCommentAddressIterator(CommentType.EOL, new AddressSet(from, end), true)) {
            String says = l.getComment(CommentType.EOL, a);
            if (says.startsWith("(FDE) Length")) return false; // the next entry's
            if (!says.startsWith("(FDE) Call Frame Instructions")) continue;
            try {
                int rule = p.getMemory().getByte(a) & 0xff;
                return rule >= DEF_CFA && rule <= DEF_CFA_OFFSET || rule == OFFSET_EXTENDED || (rule & 0xc0) == OFFSET;
            } catch (MemoryAccessException e) {
                return false;
            }
        }
        return false;
    }

    /** 32-bit ARM's: pairs of words, the first a function's distance, the
     *  second how it unwinds. A linker adds one that can't, where a file's
     *  code ends. */
    private static void index(Program p, MemoryBlock b, Map<Address, Entry> out, TaskMonitor m) throws CancelledException, MemoryAccessException {
        for (long i = 0; i + 8 <= b.getSize(); i += 8) {
            m.checkCancelled();
            Address at = b.getStart().add(i);
            out.put(at.addWrap(p.getMemory().getInt(at) << 1 >> 1), new Entry(p.getMemory().getInt(at.add(4)) != CANT_UNWIND, null, false, null));
        }
    }
}
