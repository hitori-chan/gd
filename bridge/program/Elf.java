package bridge.program;

import java.util.ArrayList;
import java.util.List;

import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.Memory;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.symbol.Symbol;
import ghidra.util.task.TaskMonitor;

/** ELF structures read straight from bytes (loader independent). */
public final class Elf {
    private Elf() {}

    /** Parse .dynsym directly from the memory map: the exact, loader
     *  independent export list (matches `nm -D`): Ghidra's symbols don't say
     *  which of them .dynsym defines. Null when the program has no
     *  .dynsym/.dynstr. */
    public static List<Address> dynsymExports(Program p, TaskMonitor m) throws Exception {
        Memory mem = p.getMemory();
        MemoryBlock symBlock = mem.getBlock(".dynsym"), strBlock = mem.getBlock(".dynstr");
        if (symBlock == null || strBlock == null) return null;
        byte[] syms = new byte[(int) symBlock.getSize()], strs = new byte[(int) strBlock.getSize()];
        mem.getBytes(symBlock.getStart(), syms);
        mem.getBytes(strBlock.getStart(), strs);
        // Elf32_Sym: name@0 value@4 size@8 info@12 shndx@14 (16 bytes)
        // Elf64_Sym: name@0 info@4 shndx@6 value@8 size@16 (24 bytes)
        boolean is64 = p.getDefaultPointerSize() == 8, big = p.getLanguage().isBigEndian();
        int symSize = is64 ? 24 : 16;
        Address base = p.getImageBase();
        boolean absolute = isExec(p, big);
        List<Address> out = new ArrayList<>();
        for (int off = 0; off + symSize <= syms.length; off += symSize) {
            m.checkCancelled();
            long shndx = Bytes.rd(syms, off + (is64 ? 6 : 14), 2, big);
            long value = Bytes.rd(syms, off + (is64 ? 8 : 4), is64 ? 8 : 4, big);
            // SHN_UNDEF (0) = import; SHN_ABS (0xfff1) = absolute constant
            // (e.g. version-definition names).
            if (shndx == 0 || shndx == 0xfff1) continue;
            String name = Bytes.cstring(strs, (int) Bytes.rd(syms, off, 4, big));
            if (name.isEmpty()) continue;
            // The address Ghidra itself assigned; else by arithmetic (ET_EXEC
            // values are absolute, ET_DYN ones relative to the load base
            // Ghidra chose). A name of several is the one at the entry's own.
            Address at = null, addr = null;
            try {
                at = base.getNewAddress(absolute ? value : base.getOffset() + value);
            } catch (Exception e) {
                // no address of this program
            }
            for (Symbol sym : p.getSymbolTable().getGlobalSymbols(name)) {
                if (!sym.isExternal() && (addr == null || sym.getAddress().equals(at))) addr = sym.getAddress();
            }
            if (addr == null) addr = at;
            if (addr != null) out.add(addr);
        }
        return out;
    }

    /** ELF e_type == ET_EXEC (absolute symbol values), read from the ELF
     *  header Ghidra maps at the image base; anything unreadable → false. */
    static boolean isExec(Program p, boolean big) {
        try {
            byte[] h = new byte[18];
            p.getMemory().getBytes(p.getImageBase(), h);
            return h[0] == 0x7f && h[1] == 'E' && h[2] == 'L' && h[3] == 'F' && Bytes.rd(h, 16, 2, big) == 2;
        } catch (Exception e) {
            return false;
        }
    }
}
