package bridge.recover;

import java.util.NavigableSet;
import java.util.TreeSet;

import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.data.StringDataType;
import ghidra.program.model.data.Undefined;
import ghidra.program.model.listing.Data;
import ghidra.program.model.listing.DataIterator;
import ghidra.program.model.listing.Listing;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.Memory;
import ghidra.program.model.mem.MemoryAccessException;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.util.CodeUnitInsertionException;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

/** Strings right behind other bytes that may be text: a table whose last
 *  word is 0x7b34 (`{4`). Ghidra's search has them begin inside that, and
 *  leaves them out. Where one starts says the end of the data before it, or
 *  the code that refers to it. */
public final class HiddenStrings {
    private HiddenStrings() {}

    /** As short as Ghidra's search takes. */
    private static final int SHORTEST = 5;
    /** Longer text is many strings without a NUL between them (Go's). */
    private static final int LONGEST = 4096;

    public static int run(Program p, TaskMonitor m) throws CancelledException {
        Listing l = p.getListing();
        Memory mem = p.getMemory();
        NavigableSet<Address> starts = new TreeSet<>();
        for (MemoryBlock b : mem.getBlocks()) {
            if (!b.isInitialized() || !b.isLoaded() || b.isExecute()) continue;
            for (DataIterator it = l.getDefinedData(b.getStart(), true); it.hasNext(); ) {
                m.checkCancelled();
                Data d = it.next();
                Address last = d.getMaxAddress();
                if (last.compareTo(b.getEnd()) >= 0) break;
                // behind a string with no NUL are more of those
                if (!d.hasStringValue()) starts.add(last.next());
            }
            for (Address at : p.getReferenceManager().getReferenceDestinationIterator(new AddressSet(b.getStart(), b.getEnd()), true)) {
                m.checkCancelled();
                starts.add(at);
            }
        }
        int n = 0;
        for (Address at : starts) { // one may be inside the string before it
            m.checkCancelled();
            Address prev = at.previous();
            if (prev == null || !text(mem, prev) || !text(mem, at)) continue;
            int size = length(mem, mem.getBlock(at), at);
            if (size < SHORTEST || !untyped(l, at, at.add(size))) continue;
            try {
                l.clearCodeUnits(at, at.add(size), false);
                l.createData(at, StringDataType.dataType);
                n++;
            } catch (CodeUnitInsertionException e) {
                // something else has a part of it
            }
        }
        return n;
    }

    /** The bytes of text from `at` to the NUL behind them; 0 where other
     *  bytes come first. */
    private static int length(Memory mem, MemoryBlock b, Address at) {
        long most = Math.min(LONGEST, b.getEnd().subtract(at));
        int n = 0;
        while (n < most && text(mem, at.add(n))) n++;
        try {
            return mem.getByte(at.add(n)) == 0 ? n : 0;
        } catch (MemoryAccessException e) {
            return 0;
        }
    }

    /** Nothing from `at` to `end` has a type, but for the size of what code
     *  copies of it (`undefined4`). */
    private static boolean untyped(Listing l, Address at, Address end) {
        Data in = l.getDefinedDataContaining(at);
        if (in != null && !in.getMinAddress().equals(at)) return false;
        for (Data d : l.getDefinedData(new AddressSet(at, end), true)) {
            if (!Undefined.isUndefined(d.getDataType())) return false;
        }
        return l.getInstructionContaining(at) == null;
    }

    private static boolean text(Memory mem, Address a) {
        try {
            int c = mem.getByte(a);
            return c >= ' ' && c < 0x7f || c == '\t' || c == '\n' || c == '\r';
        } catch (MemoryAccessException e) {
            return false;
        }
    }
}
