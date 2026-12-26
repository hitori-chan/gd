package bridge.program;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.Iterator;
import java.util.List;

import bridge.Err;

import ghidra.program.database.mem.FileBytes;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressRange;
import ghidra.program.model.address.AddressRangeImpl;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.MemoryAccessException;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.mem.MemoryBlockSourceInfo;
import ghidra.program.model.reloc.Relocation;
import ghidra.program.model.util.IntPropertyMap;
import ghidra.program.model.util.PropertyMapManager;
import ghidra.util.exception.NoValueException;
import ghidra.util.task.TaskMonitor;

/** What patches wrote: the program's bytes that differ from the file's it
 *  was imported from, or from what its loader made of those. */
public final class Patches {
    private Patches() {}

    /** A run of patched bytes: where it is in memory and in the file, the
     *  bytes before and the program's. */
    public record Run(Address start, FileBytes file, long offset, byte[] original, byte[] patched) {
        public Address end() {
            return start.add(patched.length - 1);
        }
    }

    /** The bytes a loader's relocations wrote, by address, that a patch has
     *  written over: the file has others, so nothing else tells the two. */
    private static final String LOADED = "gd patched relocations";

    /** How many bytes each patch wrote, by its first: some may be what they
     *  were, and tell nothing. */
    private static final String SIZES = "gd patch sizes";

    /** Where relocations wrote. One that waited for the next (MIPS's `HI16`
     *  for its `LO16`) says of no length: it is an instruction's. */
    public static AddressSet relocated(Iterator<Relocation> relocations) {
        AddressSet out = new AddressSet();
        while (relocations.hasNext()) {
            Relocation rel = relocations.next();
            int len = Math.max(rel.getLength(), rel.getBytes() == null ? 0 : rel.getBytes().length);
            if (len == 0 && rel.getStatus() == Relocation.Status.PARTIAL) len = 4;
            if (len > 0) {
                try {
                    out.add(rel.getAddress(), rel.getAddress().add(len - 1));
                } catch (Exception ignored) {}
            }
        }
        return out;
    }

    /** Every patched run in address order: bytes that differ from the
     *  file's or, where a relocation is, from what the loader wrote. */
    public static List<Run> runs(Program p, TaskMonitor m) throws Exception {
        AddressSet relocated = relocated(p.getRelocationTable().getRelocations());
        IntPropertyMap loaded = p.getUsrPropertyManager().getIntPropertyMap(LOADED);
        List<Run> out = new ArrayList<>();
        byte[] o = new byte[1 << 16], mod = new byte[1 << 16];
        for (MemoryBlock b : p.getMemory().getBlocks()) {
            for (MemoryBlockSourceInfo si : b.getSourceInfos()) {
                FileBytes fb = si.getFileBytes().orElse(null);
                if (fb == null) continue;
                long base = si.getFileBytesOffset(), len = si.getLength();
                Address a0 = si.getMinAddress();
                Address start = null;
                long startOff = 0;
                ByteArrayOutputStream was = new ByteArrayOutputStream(), now = new ByteArrayOutputStream();
                for (long i = 0; i < len; i += o.length) {
                    m.checkCancelled();
                    int c = (int) Math.min(o.length, len - i);
                    fb.getOriginalBytes(base + i, o, 0, c);
                    fb.getModifiedBytes(base + i, mod, 0, c);
                    for (int k = 0; k < c; k++) {
                        Address a = a0.add(i + k);
                        if (relocated.contains(a)) o[k] = loaded != null && loaded.hasProperty(a) ? (byte) loaded.getInt(a) : mod[k];
                        boolean differs = o[k] != mod[k];
                        if (differs && start == null) {
                            start = a;
                            startOff = base + i + k;
                        }
                        if (differs) {
                            was.write(o[k]);
                            now.write(mod[k]);
                        } else if (start != null) {
                            out.add(new Run(start, fb, startOff, was.toByteArray(), now.toByteArray()));
                            start = null;
                            was.reset();
                            now.reset();
                        }
                    }
                }
                if (start != null) out.add(new Run(start, fb, startOff, was.toByteArray(), now.toByteArray()));
            }
        }
        out.sort(Comparator.comparing(Run::start));
        return out;
    }

    /** The patches as they were made: of code, runs in the same instruction
     *  or in one and the next, by the listing or by what was there before,
     *  are one, though a byte between them is the file's; so are those that
     *  were written at once. */
    public static List<Run> made(Program p, TaskMonitor m) throws Exception {
        List<Run> out = new ArrayList<>();
        List<AddressRange> written = written(p);
        Address reach = null; // the end of the last one's code
        for (Run run : runs(p, m)) {
            AddressRange code = code(p, run.start());
            Address end = code(p, run.end()).getMaxAddress();
            Run last = out.isEmpty() ? null : out.getLast();
            long gap = last == null || !last.start().hasSameAddressSpace(run.start()) ? -1 : run.start().subtract(last.end()) - 1;
            if (gap >= 0 && run.file().equals(last.file()) && run.offset() - last.offset() == run.start().subtract(last.start())
                && (code.getMinAddress().subtract(reach) <= 1 || written.stream().anyMatch(w -> w.contains(last.end()) && w.contains(run.start())))) {
                byte[] same = new byte[(int) gap];
                p.getMemory().getBytes(last.end().next(), same);
                out.set(out.size() - 1, new Run(last.start(), last.file(), last.offset(),
                    join(last.original(), same, run.original()), join(last.patched(), same, run.patched())));
            } else {
                out.add(run);
            }
            reach = end;
        }
        return out;
    }

    /** `run` is of the patch at `a`: there it is, or the instruction it is
     *  in, or `a` was written with it. */
    public static boolean at(Program p, Run run, Address a) throws NoValueException {
        if (code(p, run.start()).getMinAddress().compareTo(a) <= 0 && a.compareTo(code(p, run.end()).getMaxAddress()) <= 0) return true;
        return written(p).stream().anyMatch(w -> w.contains(a) && w.contains(run.start()));
    }

    /** What each patch there is wrote. */
    public static List<AddressRange> written(Program p) throws NoValueException {
        List<AddressRange> out = new ArrayList<>();
        IntPropertyMap sizes = p.getUsrPropertyManager().getIntPropertyMap(SIZES);
        if (sizes != null) for (Address a : sizes.getPropertyIterator()) out.add(new AddressRangeImpl(a, a.add(sizes.getInt(a) - 1)));
        return out;
    }

    /** A patch wrote `range`, or put it back (in the write's transaction). */
    public static void wrote(Program p, AddressRange range) throws Exception {
        PropertyMapManager maps = p.getUsrPropertyManager();
        IntPropertyMap sizes = maps.getIntPropertyMap(SIZES);
        if (sizes == null) sizes = maps.createIntPropertyMap(SIZES);
        Address a = range.getMinAddress();
        sizes.add(a, Math.max((int) range.getLength(), sizes.hasProperty(a) ? sizes.getInt(a) : 0));
        for (AddressRange w : written(p)) {
            if (w.intersects(range) && !any(p, w)) sizes.remove(w.getMinAddress());
        }
    }

    /** There are patches. */
    public static boolean any(Program p) {
        IntPropertyMap sizes = p.getUsrPropertyManager().getIntPropertyMap(SIZES);
        return sizes != null && sizes.getPropertyIterator().hasNext();
    }

    /** A patch changed a byte of `range`. */
    public static boolean any(Program p, AddressRange range) throws MemoryAccessException, NoValueException {
        for (Address a : range) if (p.getMemory().getBlock(a) != null && original(p, a) != p.getMemory().getByte(a)) return true;
        return false;
    }

    /** The `n` bytes from `a` on, or as many as its block has, before any
     *  patch; null when none is there. */
    public static byte[] before(Program p, Address a, int n) throws MemoryAccessException, NoValueException {
        byte[] had = new byte[(int) Math.min(n, p.getMemory().getBlock(a).getEnd().subtract(a) + 1)];
        boolean any = false;
        for (int i = 0; i < had.length; i++) {
            had[i] = original(p, a.add(i));
            any |= had[i] != p.getMemory().getByte(a.add(i));
        }
        return any ? had : null;
    }

    /** The byte that was at `a` before any patch: the file's, or what the
     *  loader made of it. */
    static byte original(Program p, Address a) throws MemoryAccessException, NoValueException {
        IntPropertyMap loaded = p.getUsrPropertyManager().getIntPropertyMap(LOADED);
        if (loaded != null && loaded.hasProperty(a)) return (byte) loaded.getInt(a);
        MemoryBlock b = p.getMemory().getBlock(a);
        for (MemoryBlockSourceInfo from : b.getSourceInfos()) {
            if (!from.contains(a) || !(from.getFileBytes().orElse(null) instanceof FileBytes file)) continue;
            try {
                byte had = file.getOriginalByte(from.getFileBytesOffset(a));
                return had == b.getByte(a) || !relocated(p, new AddressSet(a, a)).contains(a) ? had : b.getByte(a);
            } catch (IOException e) {
                throw Err.internal(a + ": " + e.getMessage());
            }
        }
        return b.getByte(a);
    }

    /** The instruction at `a`, and the one that was there; else `a` alone. */
    private static AddressRange code(Program p, Address a) {
        Instruction in = p.getListing().getInstructionContaining(a);
        AddressRange was = Rewritten.before(p, a);
        Address lo = a, hi = a;
        if (in != null) {
            lo = in.getMinAddress();
            hi = in.getMaxAddress();
        }
        if (was != null && was.getMinAddress().compareTo(lo) < 0) lo = was.getMinAddress();
        if (was != null && was.getMaxAddress().compareTo(hi) > 0) hi = was.getMaxAddress();
        return new AddressRangeImpl(lo, hi);
    }

    private static byte[] join(byte[]... parts) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        for (byte[] b : parts) out.writeBytes(b);
        return out.toByteArray();
    }

    /** Keep what relocations wrote in `range`, before a patch's first write. */
    public static void keep(Program p, AddressSet range) throws Exception {
        AddressSet at = relocated(p, range);
        if (at.isEmpty()) return;
        PropertyMapManager maps = p.getUsrPropertyManager();
        IntPropertyMap loaded = maps.getIntPropertyMap(LOADED);
        if (loaded == null) loaded = maps.createIntPropertyMap(LOADED);
        for (Address a : at.getAddresses(true)) if (!loaded.hasProperty(a)) loaded.add(a, p.getMemory().getByte(a));
    }

    /** Where in `range` relocations wrote. */
    private static AddressSet relocated(Program p, AddressSet range) {
        Address from = range.getMinAddress(), low = from.getAddressSpace().getMinAddress();
        AddressSet near = new AddressSet(from.subtract(low) < WIDEST ? low : from.subtract(WIDEST), range.getMaxAddress());
        return relocated(p.getRelocationTable().getRelocations(near)).intersect(range);
    }

    /** No relocation writes more bytes. */
    private static final int WIDEST = 64;
}
