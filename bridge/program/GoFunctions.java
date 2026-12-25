package bridge.program;

import java.nio.BufferUnderflowException;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.util.Collections;
import java.util.Map;
import java.util.NavigableMap;
import java.util.Set;
import java.util.TreeMap;
import java.util.WeakHashMap;

import ghidra.app.util.opinion.PeLoader;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressOutOfBoundsException;
import ghidra.program.model.address.AddressOverflowException;
import ghidra.program.model.address.AddressRange;
import ghidra.program.model.address.AddressRangeImpl;
import ghidra.program.model.address.AddressSpace;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.Memory;
import ghidra.program.model.mem.MemoryAccessException;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

/** Every function of a Go program, by the table its runtime prints stack
 *  traces with (`pclntab`), which no strip takes away: on every processor,
 *  where Ghidra reads it for x86-64 and ARM64 alone. In Go's own source it
 *  is `internal/abi/symtab.go`, `runtime/symtab.go` (`pcHeader`,
 *  `moduledata`) and `debug/gosym/pclntab.go`. */
public final class GoFunctions {
    /** `end`: where the next one starts; `resumes`: the call it goes on with
     *  once it has recovered from a panic, null when it defers nothing. */
    public record Fn(Address end, String name, Address resumes) {}

    /** `id`: where the linker's build ID is, null when it is nowhere. */
    private record Kept(Address base, NavigableMap<Address, Fn> functions, AddressRange id) {}

    private static final Map<Program, Kept> KEPT = Collections.synchronizedMap(new WeakHashMap<>());

    /** The header's first byte: Go 1.2's, 1.16's, 1.18's and 1.20's, which is
     *  1.27's too. Three of 0xff follow it, two of zero, the least length of
     *  an instruction and a pointer's. */
    private static final int V2 = 0xfb, V16 = 0xfa, V18 = 0xf0, V20 = 0xf1;
    /** Words of `moduledata`: the slices of names and functions, how many
     *  of these there are, the start of the code. */
    private static final int NAMES = 1, FUNCTIONS = 16, COUNT = 17, TEXT = 22;
    /** What the linker lists as the first one: its build ID, a text. */
    private static final Set<String> BUILD_ID = Set.of("go:buildid", "go.buildid");
    private static final int MAX_BUILD_ID = 1024;

    private GoFunctions() {}

    /** By where they start; none when `p` isn't Go's. */
    public static NavigableMap<Address, Fn> of(Program p, TaskMonitor m) throws CancelledException {
        return kept(p, m).functions();
    }

    /** The text before the first of them, `\xff Go build ID: "…"\n \xff`;
     *  null when there is none. */
    public static AddressRange buildId(Program p, TaskMonitor m) throws CancelledException {
        AddressRange in = kept(p, m).id();
        if (in == null) return null;
        try {
            byte[] text = new byte[(int) Math.min(in.getLength(), MAX_BUILD_ID)];
            p.getMemory().getBytes(in.getMinAddress(), text);
            int end = 1;
            while (end < text.length && text[end] != -1) end++;
            return text[0] != -1 || end == text.length ? null : new AddressRangeImpl(in.getMinAddress(), end + 1);
        } catch (MemoryAccessException | AddressOverflowException e) {
            return null;
        }
    }

    private static Kept kept(Program p, TaskMonitor m) throws CancelledException {
        Kept k = KEPT.get(p);
        if (k == null || !k.base().equals(p.getImageBase())) {
            NavigableMap<Address, Fn> read = new TreeMap<>();
            try {
                Address at = table(p, m);
                if (at != null) read(p, at, read, m);
            } catch (MemoryAccessException | BufferUnderflowException | IndexOutOfBoundsException | IllegalArgumentException | AddressOutOfBoundsException e) {
                read.clear(); // cut short, or no such table
            }
            Map.Entry<Address, Fn> first = read.firstEntry();
            boolean id = first != null && BUILD_ID.contains(first.getValue().name());
            if (id) read.pollFirstEntry();
            KEPT.put(p, k = new Kept(p.getImageBase(), read, id ? new AddressRangeImpl(first.getKey(), first.getValue().end().previous()) : null));
        }
        return k;
    }

    /** Where the table is. An ELF or Mach-O file has a section for it, a PE
     *  file and one without its sections have it among other constants. */
    private static Address table(Program p, TaskMonitor m) throws CancelledException {
        boolean pe = PeLoader.PE_NAME.equals(p.getExecutableFormat());
        for (MemoryBlock b : p.getMemory().getBlocks()) if (b.getName().contains("gopclntab") && b.isInitialized()) return b.getStart();
        for (MemoryBlock b : p.getMemory().getBlocks()) {
            if (!b.isInitialized() || b.isExecute() || !(pe ? b.getName().equals(".rdata") : b.getName().startsWith("segment_"))) continue;
            m.checkCancelled();
            int w = p.getDefaultPointerSize();
            boolean big = p.getMemory().isBigEndian();
            byte ff = (byte) 0xff, f0 = (byte) 0xf0;
            byte[] header = {big ? ff : f0, ff, ff, big ? f0 : ff, 0, 0, 0, (byte) w};
            byte[] mask = {big ? ff : f0, ff, ff, big ? f0 : ff, ff, ff, (byte) 0xf8, ff};
            for (Address a = b.getStart(); (a = p.getMemory().findBytes(a, b.getEnd(), header, mask, true, m)) != null; a = a.add(1)) {
                if (a.getOffset() % w == 0) return a;
            }
        }
        return null;
    }

    private static void read(Program p, Address at, NavigableMap<Address, Fn> out, TaskMonitor m) throws MemoryAccessException, CancelledException {
        Memory mem = p.getMemory();
        MemoryBlock block = mem.getBlock(at);
        byte[] bytes = new byte[Math.toIntExact(block.getEnd().subtract(at) + 1)];
        mem.getBytes(at, bytes);
        ByteBuffer b = ByteBuffer.wrap(bytes).order(mem.isBigEndian() ? ByteOrder.BIG_ENDIAN : ByteOrder.LITTLE_ENDIAN);
        int version = b.getInt(0) & 0xff, w = b.get(7);
        if (b.getInt(0) >>> 8 != 0xffffff || w != p.getDefaultPointerSize()) return;
        // Each function: where it starts, and its record, that way too.
        int count = word(b, 8, w), names, records, list, field = w;
        long text = 0;
        switch (version) {
            case V20, V18 -> {
                names = word(b, 8 + 3 * w, w);
                list = records = word(b, 8 + 7 * w, w);
                field = 4;
                text = text(p, at, names, records, count, b, m);
            }
            case V16 -> {
                names = word(b, 8 + 2 * w, w);
                list = records = word(b, 8 + 6 * w, w);
            }
            case V2 -> {
                names = records = 0;
                list = 8 + w;
            }
            default -> {
                return;
            }
        }
        AddressSpace space = at.getAddressSpace();
        for (int i = 0; i < count; i++) {
            m.checkCancelled();
            int row = list + 2 * i * field;
            Address start = space.getAddress(text + number(b, row, field)), end = space.getAddress(text + number(b, row + 2 * field, field));
            int record = records + word(b, row + field, field);
            String name = string(bytes, names + b.getInt(record + field));
            int defers = b.getInt(record + field + 8);
            MemoryBlock in = mem.getBlock(start);
            if (in == null || !in.isExecute() || end.compareTo(start) < 0) throw new IllegalArgumentException("no code at " + start);
            out.put(start, new Fn(end, name, defers == 0 ? null : start.add(defers)));
        }
    }

    /** What the starts are from: Go's linker had it in the header up to
     *  1.25, now only `moduledata` has it, which points to this table and
     *  its parts. */
    private static long text(Program p, Address at, int names, int records, int count, ByteBuffer b, TaskMonitor m) throws MemoryAccessException {
        int w = p.getDefaultPointerSize();
        Memory mem = p.getMemory();
        byte[] pointer = new byte[w];
        ByteBuffer to = ByteBuffer.wrap(pointer).order(b.order());
        if (w == 8) to.putLong(at.getOffset());
        else to.putInt((int) at.getOffset());
        for (MemoryBlock block : mem.getBlocks()) {
            if (!block.isInitialized() || block.isExecute()) continue;
            for (Address a = block.getStart(); (a = mem.findBytes(a, block.getEnd(), pointer, null, true, m)) != null; a = a.add(1)) {
                if (a.getOffset() % w != 0 || block.getEnd().subtract(a) < (TEXT + 1L) * w) continue;
                if (at(mem, a, NAMES, w) == at.getOffset() + names && at(mem, a, FUNCTIONS, w) == at.getOffset() + records && at(mem, a, COUNT, w) == count + 1L) return at(mem, a, TEXT, w);
            }
        }
        long old = number(b, 8 + 2 * w, w);
        if (old == 0) throw new IllegalArgumentException("no module table");
        return old;
    }

    private static long at(Memory mem, Address a, int word, int w) throws MemoryAccessException {
        Address at = a.add((long) word * w);
        return w == 8 ? mem.getLong(at) : mem.getInt(at) & 0xffffffffL;
    }

    private static long number(ByteBuffer b, int at, int size) {
        return size == 8 ? b.getLong(at) : b.getInt(at) & 0xffffffffL;
    }

    private static int word(ByteBuffer b, int at, int size) {
        return Math.toIntExact(number(b, at, size));
    }

    private static String string(byte[] bytes, int at) {
        int end = at;
        while (bytes[end] != 0) end++;
        return new String(bytes, at, end - at, StandardCharsets.UTF_8);
    }
}
