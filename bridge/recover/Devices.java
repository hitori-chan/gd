package bridge.recover;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;

import bridge.program.Constants;
import bridge.program.Prog;
import bridge.program.Registers;
import bridge.program.Widths;

import ghidra.app.util.opinion.MachoLoader;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.address.AddressSpace;
import ghidra.program.model.data.Undefined;
import ghidra.program.model.listing.CodeUnit;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.symbol.RefType;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.ReferenceManager;
import ghidra.program.model.symbol.SourceType;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

/** Memory that code reads and writes and the file says nothing of: a
 *  device's registers, the RAM of a raw image. To the decompiler it is a
 *  variable like any: of two writes to a register it shows the last, of two
 *  reads one, and none that nobody uses. So it gets blocks, volatile where
 *  it isn't RAM, and the C has every access in order. */
public final class Devices {
    /** Below this it is a field of a null pointer. A program an operating
     *  system runs has nothing in the first 64 KB: Go's runtime writes to
     *  0x1006 so that it crashes there. Nor in the last page, whose addresses
     *  are Linux's error numbers; a small chip may have registers there. */
    private static final long NULL = 0x1000, HOSTED = 0x10000, ERRORS = 0x1000;
    /** The sections only such a program has. */
    private static final List<String> HOST = List.of(".interp", ".note.ABI-tag", ".note.go.buildid");
    /** What a block is made of; RAM is one with holes of up to HOLE. */
    private static final long PAGE = 0x1000, HOLE = 0x10000;
    /** So far behind a block of the program, it is that one's own. */
    private static final long BEHIND = 0x1000000;
    /** More blocks than any code needs: those are no addresses. */
    private static final int MOST = 2000;

    private final Program p;
    private final boolean cortexM;
    private final Address least, most;
    /** How far an address's lowest bits reach; those above are all alike. */
    private final int bits;

    private Devices(Program p) {
        this.p = p;
        cortexM = p.getLanguageID().getIdAsString().matches("ARM:.*Cortex");
        boolean hosted = HOST.stream().anyMatch(n -> p.getMemory().getBlock(n) != null);
        AddressSpace space = p.getAddressFactory().getDefaultAddressSpace();
        least = space.getAddress(hosted ? HOSTED : NULL);
        String processor = p.getLanguage().getProcessor().toString();
        bits = space.getSize() < 64 ? 64 : processor.equals("x86") ? 48 : processor.equals("AARCH64") ? 52 : 64;
        most = hosted || space.getSize() == 64 ? space.getMaxAddress().subtract(ERRORS) : space.getMaxAddress();
    }

    /** How many registers there are now. */
    public static int run(Program p, TaskMonitor m) throws Exception {
        // A kext's code reads the kernel's memory: that is no device.
        if (MachoLoader.MACH_O_NAME.equals(p.getExecutableFormat())) return 0;
        // Nor does one of Linux's modules know its device's address; what it
        // has are values to crash by, as a deleted list entry's.
        if (p.getMemory().getBlock(".modinfo") != null && p.getRelocationTable().isRelocatable()) return 0;
        // Nor is there one at what an address without its relocation leads to.
        if (!Relocations.left(p).isEmpty()) return 0;
        return new Devices(p).run(m);
    }

    private int run(TaskMonitor m) throws Exception {
        TreeMap<Address, Integer> at = touched(m);
        if (at.isEmpty()) return 0;
        follow(at, m);
        TreeMap<Address, Address> blocks = new TreeMap<>(); // first page to last
        int count = 0;
        Address last = null;
        for (Address a : at.keySet()) {
            Address page = a.getNewAddress(a.getOffset() & -PAGE);
            if (last != null) {
                Address end = blocks.get(last);
                if (page.equals(end)) continue;
                boolean ram = ram(page);
                if (ram == ram(last) && page.subtract(end) <= (ram ? HOLE : PAGE)) {
                    blocks.put(last, page);
                    continue;
                }
            }
            if (++count > MOST) return 0;
            blocks.put(page, page);
            last = page;
        }
        ReferenceManager refs = p.getReferenceManager();
        for (Access a : unreferred) refs.addMemoryReference(a.from(), a.to(), a.writes() ? RefType.WRITE : RefType.READ, SourceType.ANALYSIS, CodeUnit.MNEMONIC);
        for (Map.Entry<Address, Address> b : blocks.entrySet()) {
            m.checkCancelled();
            make(b.getKey(), b.getValue().subtract(b.getKey()) + PAGE);
        }
        int registers = 0;
        for (Map.Entry<Address, Integer> a : at.entrySet()) {
            MemoryBlock b = p.getMemory().getBlock(a.getKey());
            if (b == null) continue;
            if (b.isVolatile()) registers++;
            // so that the C names it as gd does, by its address
            Address next = at.higherKey(a.getKey());
            int size = a.getValue();
            if (size < 1 || size > 8 || next != null && next.subtract(a.getKey()) < size || !b.contains(a.getKey().addWrap(size - 1))) continue;
            if (p.getListing().isUndefined(a.getKey(), a.getKey().add(size - 1))) {
                p.getListing().createData(a.getKey(), Undefined.getUndefinedDataType(size));
            }
        }
        return registers;
    }

    /** Each address outside memory that a function's code reads or writes,
     *  and how many bytes at most. */
    private TreeMap<Address, Integer> touched(TaskMonitor m) throws CancelledException {
        AddressSet none = new AddressSet(least, most).subtract(p.getMemory());
        TreeMap<Address, Integer> out = new TreeMap<>();
        for (var it = p.getReferenceManager().getReferenceDestinationIterator(none, true); it.hasNext(); ) {
            m.checkCancelled();
            Address a = it.next();
            if (!possible(a.getOffset())) continue;
            for (Reference r : p.getReferenceManager().getReferencesTo(a)) {
                boolean writes = r.getReferenceType().isWrite();
                if (!writes && !r.getReferenceType().isRead() || r.getReferenceType().isFlow()) continue;
                Instruction in = p.getListing().getInstructionAt(r.getFromAddress());
                if (in == null || Prog.containing(p, r.getFromAddress()) == null) continue;
                out.merge(a, Widths.of(in, writes), Math::max);
            }
        }
        return out;
    }

    private record Access(Address from, Address to, boolean writes) {}

    private final List<Access> unreferred = new ArrayList<>();

    /** Adds what Ghidra has no reference to: it drops one to an address it
     *  has doubts about (put together in two instructions) when nothing is
     *  there yet. Along straight-line code, by what the registers hold. */
    private void follow(TreeMap<Address, Integer> at, TaskMonitor m) throws CancelledException {
        for (Function f : p.getFunctionManager().getFunctions(true)) {
            Registers r = new Registers(p);
            Instruction last = null;
            for (Instruction in : p.getListing().getInstructions(f.getBody(), true)) {
                m.checkCancelled();
                if (last != null && (last.getFlowType().isCall() || !in.getMinAddress().equals(last.getFallThrough()) || Constants.jumpedTo(p, in))) {
                    r = new Registers(p);
                }
                last = in;
                Registers.Load read = r.loads(in);
                if (read != null) found(at, in, read.at(), false);
                Long written = r.stores(in);
                if (written != null) found(at, in, written, true);
                r.run(in);
            }
        }
    }

    private void found(TreeMap<Address, Integer> at, Instruction in, long offset, boolean writes) {
        AddressSpace space = p.getAddressFactory().getDefaultAddressSpace();
        if (Long.compareUnsigned(offset, least.getOffset()) < 0 || Long.compareUnsigned(offset, most.getOffset()) > 0 || !possible(offset)) return;
        Address a = space.getAddress(offset);
        if (p.getMemory().contains(a)) return;
        at.merge(a, Widths.of(in, writes), Math::max);
        for (Reference r : in.getReferencesFrom()) if (r.getToAddress().equals(a)) return;
        if (unreferred.isEmpty() || !unreferred.getLast().from().equals(in.getMinAddress()) || !unreferred.getLast().to().equals(a)) {
            unreferred.add(new Access(in.getMinAddress(), a, writes));
        }
    }

    /** The processor takes it for an address. Text read as one is none. */
    private boolean possible(long offset) {
        long above = offset >> bits - 1;
        return bits == 64 || above == 0 || above == -1;
    }

    /** RAM: where a Cortex-M has it, or what comes behind the program, also
     *  in the page it ends in. */
    private boolean ram(Address page) {
        long at = page.getOffset();
        if (cortexM) return at < 0x40000000L || at >= 0x60000000L && at < 0xa0000000L;
        Address a = page.getNewAddress(at | PAGE - 1);
        for (MemoryBlock b : p.getMemory().getBlocks()) {
            if (b.isLoaded() && !b.isVolatile() && !b.getName().startsWith("ram_") && a.hasSameAddressSpace(b.getEnd()) && a.compareTo(b.getEnd()) > 0
                && a.subtract(b.getEnd()) <= BEHIND) return true;
        }
        return false;
    }

    /** As much of it as the program has no memory at. */
    private void make(Address from, long size) throws Exception {
        boolean ram = ram(from);
        for (var r : new AddressSet(from, from.addNoWrap(size - 1)).subtract(p.getMemory())) {
            MemoryBlock b = p.getMemory().createUninitializedBlock((ram ? "ram_" : "io_") + Long.toHexString(r.getMinAddress().getOffset()),
                r.getMinAddress(), r.getLength(), false);
            b.setPermissions(true, true, false);
            b.setVolatile(!ram);
            b.setComment(ram ? "code reads and writes here; the file has nothing" : "a device's registers: outside the file");
        }
    }
}
