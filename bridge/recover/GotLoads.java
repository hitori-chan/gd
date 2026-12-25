package bridge.recover;

import java.util.*;

import ghidra.app.util.opinion.ElfLoader;
import ghidra.app.util.opinion.MachoLoader;
import ghidra.framework.store.LockException;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressOverflowException;
import ghidra.program.model.lang.Register;
import ghidra.program.model.listing.Program;
import ghidra.program.model.listing.ProgramContext;
import ghidra.program.model.mem.Memory;
import ghidra.program.model.mem.MemoryAccessException;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.mem.MemoryConflictException;
import ghidra.program.model.reloc.Relocation;
import ghidra.program.model.reloc.Relocation.Status;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

/** An object file's code that reads a symbol's address from the GOT, which
 *  the file doesn't have yet. For most processors Ghidra points the load at
 *  the symbol, so that it reads what is there. The linker, for a symbol of
 *  the program's own, makes the load compute the address, and so does gd;
 *  where one instruction can't, the GOT is made. So it is for another
 *  image's vtable, into which `super::method()` goes far: Ghidra has 256
 *  bytes for an import, and the next ones after it. */
final class GotLoads {
    /** Ghidra's, of the slots an object file needs. */
    private static final String GOT = "%got";
    private static final int ARM64_GOT_LOAD_PAGE21 = 5, ARM64_GOT_LOAD_PAGEOFF12 = 6, X86_64_GOT_LOAD = 3;
    private static final int AARCH64_LD64_GOT_LO12 = 312;
    private static final int RISCV_GOT_HI20 = 20, RISCV_PCREL_HI20 = 23, RISCV_PCREL_LO12_I = 24;
    private static final int ARM_GOTOFF32 = 24, ARM_BASE_PREL = 25, ARM_GOT_BREL = 26, ARM_GOT_PREL = 96;

    private final Program p;
    private final Memory mem;
    private final TaskMonitor m;

    private GotLoads(Program p, TaskMonitor m) {
        this.p = p;
        mem = p.getMemory();
        this.m = m;
    }

    /** How many were made right. */
    static int finish(Program p, TaskMonitor m) throws CancelledException {
        GotLoads g = new GotLoads(p, m);
        String cpu = p.getLanguage().getProcessor().toString(), format = p.getExecutableFormat();
        boolean wide = p.getDefaultPointerSize() == 8;
        try {
            if (format.equals(MachoLoader.MACH_O_NAME)) {
                if (!wide || !cpu.equals("AARCH64") && !cpu.equals("x86")) return 0;
                Set<Integer> types = cpu.equals("x86") ? Set.of(X86_64_GOT_LOAD) : Set.of(ARM64_GOT_LOAD_PAGE21, ARM64_GOT_LOAD_PAGEOFF12);
                return g.macho(g.of(Status.APPLIED, types), cpu.equals("x86"));
            }
            if (!format.equals(ElfLoader.ELF_NAME)) return 0;
            return switch (cpu) {
                case "AARCH64" -> wide ? g.aarch64() : 0;
                case "RISCV" -> g.riscv();
                case "ARM" -> g.arm();
                default -> 0;
            };
        } catch (MemoryAccessException | AddressOverflowException e) {
            return 0;
        }
    }

    private List<Relocation> of(Status status, Set<Integer> types) throws CancelledException {
        List<Relocation> out = new ArrayList<>();
        for (Iterator<Relocation> it = p.getRelocationTable().getRelocations(); it.hasNext(); ) {
            m.checkCancelled();
            Relocation r = it.next();
            if (r.getStatus() == status && types.contains(r.getType()) && mem.contains(r.getAddress())) out.add(r);
        }
        return out;
    }

    private int macho(List<Relocation> all, boolean x86) throws CancelledException, MemoryAccessException, AddressOverflowException {
        Map<String, Address> to = new HashMap<>(), vtables = new LinkedHashMap<>();
        for (Relocation r : all) {
            Address at = Relocations.named(p, r.getSymbolName());
            if (at == null) continue;
            to.put(r.getSymbolName(), at);
            if (r.getSymbolName().startsWith("__ZTV") && mem.getBlock(at).isExternalBlock()) vtables.put(r.getSymbolName(), at);
        }
        Map<String, Address> slots = vtables.isEmpty() ? Map.of() : slots(vtables, 8, false);
        int n = 0;
        for (Relocation r : all) {
            Address at = r.getAddress(), sym = to.get(r.getSymbolName()), slot = slots.get(r.getSymbolName());
            if (sym == null) continue;
            if (x86) {
                if (slot != null) mem.setInt(at, (int) slot.subtract(at.add(4)));
                if (slot != null || Relocations.relax(p, at, 0xc7, 0x05)) n++; // `mov rax, [rip + slot]` to `lea rax, [rip + sym]`
                continue;
            }
            int in = mem.getInt(at);
            if (r.getType() == ARM64_GOT_LOAD_PAGE21) {
                if (slot == null) continue; // Ghidra's is the symbol's
                int pages = (int) ((slot.getOffset() >> 12) - (at.getOffset() >> 12));
                mem.setInt(at, in & 0x9f00001f | (pages & 3) << 29 | (pages >> 2 & 0x7ffff) << 5);
            } else if ((in & 0xffc00000) == 0xf9400000) { // `ldr x8, [x8, slot]` to `add x8, x8, sym`
                mem.setInt(at, slot != null ? in & 0xffc003ff | (int) (slot.getOffset() & 0xfff) / 8 << 10
                    : 0x91000000 | (int) (sym.getOffset() & 0xfff) << 10 | in & 0x3ff);
                n++;
            }
        }
        return n;
    }

    /** A GOT after the program, with a slot for each; `constant`: the C may
     *  read them. */
    private Map<String, Address> slots(Map<String, Address> to, int word, boolean constant) throws CancelledException, MemoryAccessException, AddressOverflowException {
        Address got = p.getImageBase();
        for (MemoryBlock b : mem.getBlocks()) if (b.getEnd().getAddressSpace() == got.getAddressSpace() && b.getEnd().compareTo(got) > 0) got = b.getEnd();
        got = got.addNoWrap(0x1000 - (got.getOffset() & 0xfff));
        MemoryBlock block;
        try {
            block = mem.createInitializedBlock(GOT, got, (long) word * Math.max(1, to.size()), (byte) 0, m, false);
        } catch (LockException | MemoryConflictException e) {
            throw new AddressOverflowException(e.getMessage()); // no room after the program
        }
        block.setPermissions(true, !constant, false);
        Map<String, Address> slots = new HashMap<>();
        for (Map.Entry<String, Address> e : to.entrySet()) {
            Address slot = got.add((long) word * slots.size());
            if (word == 8) mem.setLong(slot, e.getValue().getOffset());
            else mem.setInt(slot, pointer(e.getValue()));
            p.getRelocationTable().add(slot, Status.APPLIED_OTHER, 0, null, word, e.getKey());
            slots.put(e.getKey(), slot);
        }
        return slots;
    }

    private int aarch64() throws CancelledException, MemoryAccessException {
        int n = 0;
        for (Relocation r : of(Status.APPLIED, Set.of(AARCH64_LD64_GOT_LO12))) if (scaled(r)) n++;
        return n;
    }

    /** `ldr x8, [x8, slot]`: its offset is in words of 8 bytes, and Ghidra
     *  writes it in bytes. */
    private boolean scaled(Relocation r) throws MemoryAccessException {
        MemoryBlock got = mem.getBlock(GOT);
        int in = mem.getInt(r.getAddress()), off = in >> 10 & 0xfff;
        if (got == null || (in & 0xffc00000) != 0xf9400000 || off == 0 || off % 8 != 0) return false;
        Address to = Relocations.named(p, r.getSymbolName());
        for (Address page = got.getStart().subtract(got.getStart().getOffset() & 0xfff); page != null && page.compareTo(got.getEnd()) <= 0; page = page.add(0x1000)) {
            Address slot = page.add(off);
            if (!got.contains(slot) || to != null && mem.getLong(slot) != to.getOffset()) continue;
            mem.setInt(r.getAddress(), in & 0xffc003ff | off / 8 << 10);
            return true;
        }
        return false;
    }

    /** `auipc a0, sym@GOT` and `ld a0, (a0)`, the second to `addi`. Its
     *  relocation is against a label at the first, whose name others may
     *  have too. */
    private int riscv() throws CancelledException, MemoryAccessException {
        NavigableMap<Address, Relocation> high = new TreeMap<>();
        for (Relocation r : of(Status.APPLIED, Set.of(RISCV_GOT_HI20, RISCV_PCREL_HI20))) high.put(r.getAddress(), r);
        int load = p.getDefaultPointerSize() == 8 ? 0x3003 : 0x2003, n = 0;
        if (high.isEmpty()) return 0;
        for (Relocation r : of(Status.APPLIED, Set.of(RISCV_PCREL_LO12_I))) {
            int in = mem.getInt(r.getAddress()), base = in >> 15 & 31;
            if ((in & 0x707f) != load) continue;
            Address at = Relocations.named(p, r.getSymbolName());
            if (at == null || !high.containsKey(at)) {
                at = high.lowerKey(r.getAddress());
                while (at != null && (mem.getInt(at) >> 7 & 31) != base) at = high.lowerKey(at);
            }
            if (at == null || high.get(at).getType() != RISCV_GOT_HI20) continue;
            mem.setInt(r.getAddress(), in & ~0x707f | 0x13);
            n++;
        }
        return n;
    }

    /** 32-bit ARM's code has a word with how far the slot is, or the GOT and
     *  the slot in it. */
    private int arm() throws CancelledException, MemoryAccessException, AddressOverflowException {
        List<Relocation> all = of(Status.UNSUPPORTED, Set.of(ARM_GOTOFF32, ARM_BASE_PREL, ARM_GOT_BREL, ARM_GOT_PREL));
        if (all.isEmpty() || mem.getBlock(GOT) != null) return 0;
        Map<String, Address> to = new LinkedHashMap<>();
        for (Relocation r : all) {
            Address at = r.getType() == ARM_BASE_PREL ? null : Relocations.named(p, r.getSymbolName());
            if (at != null) to.putIfAbsent(r.getSymbolName(), at);
        }
        Map<String, Address> slots = slots(to, 4, true);
        int n = 0, base = (int) mem.getBlock(GOT).getStart().getOffset();
        for (Relocation r : all) {
            Address at = r.getAddress(), slot = slots.get(r.getSymbolName());
            if (slot == null && r.getType() != ARM_BASE_PREL) continue;
            int value = switch (r.getType()) {
                case ARM_BASE_PREL -> base - (int) at.getOffset();
                case ARM_GOT_BREL -> (int) slot.getOffset() - base;
                case ARM_GOT_PREL -> (int) slot.getOffset() - (int) at.getOffset();
                default -> pointer(to.get(r.getSymbolName())) - base;
            };
            mem.setInt(at, mem.getInt(at) + value);
            Relocations.applied(p, r, 4);
            n++;
        }
        return n;
    }

    /** As a pointer has it: to Thumb code, with its low bit. */
    private int pointer(Address a) {
        ProgramContext context = p.getProgramContext();
        Register thumb = context.getRegister("TMode");
        java.math.BigInteger mode = thumb == null ? null : context.getValue(thumb, a, false);
        return (int) a.getOffset() | (mode != null && mode.signum() != 0 && mem.getBlock(a).isExecute() ? 1 : 0);
    }
}
