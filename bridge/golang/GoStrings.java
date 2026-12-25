package bridge.golang;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;

import ghidra.app.util.bin.format.golang.rtti.GoRttiMapper;
import ghidra.app.util.bin.format.golang.rtti.GoSlice;
import ghidra.app.util.bin.format.golang.rtti.GoString;
import ghidra.app.util.bin.format.golang.structmapping.MarkupSession;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressRange;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.data.DataType;
import ghidra.program.model.data.DataUtilities;
import ghidra.program.model.data.Pointer;
import ghidra.program.model.data.Undefined;
import ghidra.program.model.listing.Data;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.Memory;
import ghidra.program.model.mem.MemoryAccessException;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

/** Go's strings and slices in the data, found and typed by the rules of
 *  Ghidra's "Golang Strings", which asks the program about each aligned
 *  address. This looks at the bytes there first: few are a pointer and a
 *  length. */
final class GoStrings {
    private static final int CHUNK = 1 << 16;

    private final Program p;
    private final GoRttiMapper go;
    private final TaskMonitor m;
    private final Memory mem;
    private final MarkupSession session;
    /** Where characters are that no string has yet. */
    private final AddressSet chars;
    private final int ptr;

    private GoStrings(Program p, GoRttiMapper go, TaskMonitor m) {
        this.p = p;
        this.go = go;
        this.m = m;
        mem = p.getMemory();
        session = go.createMarkupSession(m);
        chars = new AddressSet(go.getStringDataRange());
        ptr = go.getPtrSize();
    }

    static void all(Program p, GoRttiMapper go, TaskMonitor m) throws IOException, CancelledException {
        GoStrings s = new GoStrings(p, go, m);
        for (AddressRange r : go.getStringStructRange()) {
            for (AddressRange in : p.getMemory().getLoadedAndInitializedAddressSet().intersectRange(r.getMinAddress(), r.getMaxAddress())) {
                s.range(in);
            }
        }
    }

    private void range(AddressRange r) throws IOException, CancelledException {
        Address at = r.getMinAddress();
        long skew = -at.getOffset() & ptr - 1;
        byte[] raw = new byte[CHUNK + 2 * ptr]; // a slice's words past the last start
        ByteBuffer words = ByteBuffer.wrap(raw).order(mem.isBigEndian() ? ByteOrder.BIG_ENDIAN : ByteOrder.LITTLE_ENDIAN);
        long next = 0; // past what the last one found takes
        for (long done = skew; done < r.getLength(); done += CHUNK) {
            m.checkCancelled();
            int n;
            try {
                n = mem.getBytes(at.add(done), raw, 0, (int) Math.min(raw.length, r.getLength() - done));
            } catch (MemoryAccessException e) {
                throw new IOException(e);
            }
            for (int i = 0; i < CHUNK && i + 2 * ptr <= n; i += ptr) {
                if (done + i < next) continue;
                long to = word(words, i), len = word(words, i + ptr);
                if (to == 0 || len <= 0) continue;
                boolean slice = i + 3 * ptr <= n && len == word(words, i + 2 * ptr) && there(to, len);
                boolean string = len <= GoString.MAX_SANE_STR_LEN && there(to, len) && chars.contains(go.getDataAddress(to));
                if (slice || string) next = done + i + mark(at.add(done + i), slice, string);
            }
        }
    }

    private long word(ByteBuffer b, int at) {
        return ptr == 8 ? b.getLong(at) : Integer.toUnsignedLong(b.getInt(at));
    }

    private boolean there(long to, long len) {
        if (to + len < to) return false;
        Address a = go.getDataAddress(to);
        return a.getAddressSpace().isValidRange(to, len + 1) && mem.contains(a) && mem.contains(a.add(len));
    }

    /** Type a slice or else a string at `a`; the bytes it takes, 0 for
     *  neither. */
    private int mark(Address a, boolean slice, boolean string) throws IOException, CancelledException {
        if (slice && free(a, 3 * ptr)) {
            GoSlice s = go.readStructure(GoSlice.class, a);
            if (s.isValid()) {
                session.markup(s, false);
                return 3 * ptr;
            }
        }
        if (string && free(a, 2 * ptr)) {
            GoString s = go.readStructure(GoString.class, a);
            if (valid(s)) {
                session.markup(s, false);
                chars.delete(s.getStringDataRange());
                return 2 * ptr;
            }
        }
        return 0;
    }

    private boolean valid(GoString s) {
        try {
            return s.isValid(chars, GoStrings::text);
        } catch (IOException e) {
            return false;
        }
    }

    /** Nothing is defined there, or only that its first word is a pointer. */
    private boolean free(Address a, int size) {
        if (DataUtilities.isUndefinedRange(p, a, a.add(size - 1))) return true;
        Data d = p.getListing().getDataAt(a);
        DataType t = d == null ? null : d.getDataType();
        return (t instanceof Pointer to && to.getDataType() == null || t != null && Undefined.isUndefined(t))
            && DataUtilities.isUndefinedRange(p, a.add(ptr), a.add(size - 1));
    }

    private static boolean text(String s) {
        return s != null && s.codePoints().allMatch(c -> c != 0xfffd && (c >= 32 || c == '\n' || c == '\t'));
    }
}
