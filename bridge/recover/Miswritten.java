package bridge.recover;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.Iterator;
import java.util.List;
import java.util.Map;
import java.util.Set;

import ghidra.app.util.bin.format.elf.ElfRelocation;
import ghidra.app.util.bin.format.elf.ElfRelocationTable;
import ghidra.app.util.bin.format.elf.ElfSymbol;
import ghidra.app.util.opinion.ElfLoader;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressOutOfBoundsException;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.Memory;
import ghidra.program.model.mem.MemoryAccessException;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.reloc.Relocation;
import ghidra.program.model.reloc.Relocation.Status;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

/** An object file's relocations that Ghidra's loader writes wrongly, or
 *  leaves though it has what they need: a store on RISC-V and the addresses
 *  in its unwind tables, the TOC on 64-bit PowerPC, a wide difference on
 *  x86-64, an eBPF program's calls of its kernel. */
final class Miswritten {
    private Miswritten() {}

    private static final int RISCV_PCREL_LO12_S = 25, RISCV_SET16 = 55, RISCV_SET32 = 56, RISCV_32_PCREL = 57, X86_64_PC64 = 24;
    private static final int PPC64_ADDR16_DS = 56, PPC64_ADDR16_LO_DS = 57, PPC64_TOC16_DS = 63, PPC64_TOC16_LO_DS = 64;
    private static final int PPC64_REL16_LO = 250, PPC64_REL16_HA = 252;
    private static final int BPF_64_32 = 10;

    /** How many were made right. */
    static int finish(Program p, TaskMonitor m) throws CancelledException {
        if (!p.getExecutableFormat().equals(ElfLoader.ELF_NAME)) return 0;
        String cpu = p.getLanguage().getProcessor().toString();
        if (cpu.equals("x86") && p.getDefaultPointerSize() == 8) return again(p, Set.of(X86_64_PC64), m);
        boolean riscv = cpu.equals("RISCV"), power = cpu.equals("PowerPC") && p.getLanguage().getLanguageDescription().getSize() == 64;
        boolean bpf = cpu.equals("eBPF");
        if (!riscv && !power && !bpf) return 0;
        List<Relocation> all = new ArrayList<>();
        for (Iterator<Relocation> it = p.getRelocationTable().getRelocations(); it.hasNext(); ) {
            m.checkCancelled();
            Relocation r = it.next();
            MemoryBlock b = p.getMemory().getBlock(r.getAddress());
            if (b != null && b.isExecute() && b.isInitialized()) all.add(r);
        }
        // Addresses only the linker sets: `ld r3, x@toc(r2)` is x.
        MemoryBlock toc = p.getMemory().getBlock(".toc");
        if (power && toc != null && !all.isEmpty()) toc.setWrite(false);
        int n = riscv ? again(p, Set.of(RISCV_SET16, RISCV_SET32, RISCV_32_PCREL), m) : 0;
        for (Relocation r : all) {
            m.checkCancelled();
            try {
                if (riscv ? store(p, r) : bpf ? call(p, r) : toc(p, r)) n++;
            } catch (MemoryAccessException e) {
                // cut off by the block's end: as it was
            }
        }
        return n;
    }

    /** `sw a0, %pcrel_lo(x)(a1)`: seven bits of the offset at the top of the
     *  instruction, five at bit 7. Ghidra puts the low seven at the top. */
    private static boolean store(Program p, Relocation r) throws MemoryAccessException {
        if (r.getType() != RISCV_PCREL_LO12_S || r.getStatus() != Status.APPLIED) return false;
        Memory mem = p.getMemory();
        int in = mem.getInt(r.getAddress()), offset = in >>> 25 | in & 0xf80;
        mem.setInt(r.getAddress(), in & 0x1fff07f | (offset & 0xfe0) << 20 | (offset & 0x1f) << 7);
        return true;
    }

    /** `call bpf_dynptr_size`: Ghidra says it applied one of a symbol that is
     *  not in the file, and leaves the call going to itself. */
    private static boolean call(Program p, Relocation r) throws MemoryAccessException {
        Memory mem = p.getMemory();
        Address at = r.getAddress(), to = r.getType() != BPF_64_32 || mem.getInt(at.add(4)) != -1 ? null : Relocations.named(p, r.getSymbolName());
        if (to == null || !mem.getBlock(to).isExternalBlock()) return false;
        mem.setInt(at.add(4), (int) (to.subtract(at.add(8)) / 8));
        return true;
    }

    /** Those of `types`, by the file: Ghidra keeps no addend. */
    private static int again(Program p, Set<Integer> types, TaskMonitor m) throws CancelledException {
        Map<Address, Relocation> todo = new HashMap<>();
        for (Iterator<Relocation> it = p.getRelocationTable().getRelocations(); it.hasNext(); ) {
            m.checkCancelled();
            Relocation r = it.next();
            // x86-64's is left undone, RISC-V's done wrongly
            if (types.contains(r.getType()) && (r.getType() == X86_64_PC64) == (r.getStatus() != Status.APPLIED)) todo.put(r.getAddress(), r);
        }
        ElfFile file = todo.isEmpty() ? null : ElfFile.of(p);
        if (file == null || !file.elf.isRelocatable()) return 0;
        int n = 0;
        try {
            for (ElfRelocationTable t : file.elf.getRelocationTables()) {
                Address start = file.start(t.getSectionToBeRelocated());
                if (start == null || t.getAssociatedSymbolTable() == null) continue;
                for (ElfRelocation r : t.getRelocations()) {
                    if (!types.contains(r.getType())) continue;
                    m.checkCancelled();
                    Address at = start.add(r.getOffset());
                    Relocation of = todo.get(at);
                    ElfSymbol s = of == null || of.getType() != r.getType() ? null : t.getAssociatedSymbolTable().getSymbol(r.getSymbolIndex());
                    Address to = s == null ? null : file.at(s);
                    if (to == null && s != null && !s.isSection()) to = Relocations.named(p, s.getNameAsString());
                    if (to == null) continue;
                    write(p, at, of, to.getOffset() + r.getAddend());
                    n++;
                }
            }
        } catch (MemoryAccessException | AddressOutOfBoundsException e) {
            // the rest is as the loader left it
        }
        return n;
    }

    /** `to` for the relocation `r` at `at`. Of RISC-V's, Ghidra has the
     *  value and writes a 0 in its place; one that subtracts from it may
     *  have been applied on that. */
    private static void write(Program p, Address at, Relocation r, long to) throws MemoryAccessException {
        Memory mem = p.getMemory();
        switch (r.getType()) {
            case RISCV_SET16 -> mem.setShort(at, (short) (mem.getShort(at) + to));
            case RISCV_SET32 -> mem.setInt(at, (int) (mem.getInt(at) + to));
            case RISCV_32_PCREL -> mem.setInt(at, (int) (to - at.getOffset()));
            default -> { // `.quad key - .`, as each of Linux's static keys has one
                mem.setLong(at, to - at.getOffset());
                Relocations.applied(p, r, 8);
            }
        }
    }

    private static boolean toc(Program p, Relocation r) throws MemoryAccessException {
        Memory mem = p.getMemory();
        Address at = r.getAddress();
        byte[] file = r.getBytes();
        switch (r.getType()) {
            case PPC64_ADDR16_DS, PPC64_ADDR16_LO_DS, PPC64_TOC16_DS, PPC64_TOC16_LO_DS -> {
                // The low two bits say `ld` or `lwa`, `std` or `stdu`: the
                // file's. Ghidra has the other half's, but for big-endian.
                if (r.getStatus() != Status.APPLIED || mem.isBigEndian() || file == null || file.length < 1) return false;
                mem.setByte(at, (byte) (mem.getByte(at) & ~3 | file[0] & 3));
                return true;
            }
            case PPC64_REL16_LO, PPC64_REL16_HA -> { // `addis r2, r12, (.TOC. - f)@ha; addi r2, r2, (.TOC. - f)@l`
                Address base = ".TOC.".equals(r.getSymbolName()) ? Relocations.named(p, "TOC_BASE") : null;
                if (base == null || r.getStatus() == Status.APPLIED) return false;
                // big-endian's is for the instruction's second half
                Address in = at.getNewAddress(at.getOffset() & ~3);
                long to = base.subtract(in) + (r.getType() == PPC64_REL16_LO ? 4 : 0); // the second instruction's
                mem.setShort(at, (short) (r.getType() == PPC64_REL16_LO ? to : to + 0x8000 >> 16));
                Relocations.applied(p, r, 2);
                return true;
            }
            default -> {
                return false;
            }
        }
    }
}
