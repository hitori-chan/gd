package bridge.recover;

import java.io.IOException;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import ghidra.app.util.bin.FileBytesProvider;
import ghidra.app.util.bin.format.elf.ElfException;
import ghidra.app.util.bin.format.elf.ElfHeader;
import ghidra.app.util.bin.format.elf.ElfSectionHeader;
import ghidra.app.util.bin.format.elf.ElfSectionHeaderConstants;
import ghidra.app.util.bin.format.elf.ElfSymbol;
import ghidra.app.util.opinion.ElfLoader;
import ghidra.program.database.mem.FileBytes;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.MemoryBlock;

/** The ELF file a program was loaded from, for what Ghidra keeps none of: a
 *  relocation's addend, a symbol's size. */
final class ElfFile {
    final ElfHeader elf;
    private final Program p;
    private final Map<ElfSectionHeader, Address> starts = new HashMap<>();

    private ElfFile(Program p, ElfHeader elf) {
        this.p = p;
        this.elf = elf;
        for (ElfSectionHeader s : elf.getSections()) starts.put(s, find(s));
    }

    /** Null when it is no ELF file, or isn't whole. */
    static ElfFile of(Program p) {
        List<FileBytes> files = p.getMemory().getAllFileBytes();
        if (!ElfLoader.isElf(p) || files.size() != 1) return null;
        try {
            ElfHeader elf = new ElfHeader(new FileBytesProvider(files.get(0)), e -> {});
            elf.parse();
            return new ElfFile(p, elf);
        } catch (ElfException | IOException e) {
            return null;
        }
    }

    /** Where a section is; null for one that isn't in memory. */
    Address start(ElfSectionHeader s) {
        return starts.get(s);
    }

    /** By its bytes, or one without any by its name. */
    private Address find(ElfSectionHeader s) {
        if (s.getSize() == 0) return null;
        if (s.getType() == ElfSectionHeaderConstants.SHT_NOBITS) return Relocations.named(p, s.getNameAsString());
        for (Address a : p.getMemory().locateAddressesForFileOffset(s.getOffset())) {
            MemoryBlock b = p.getMemory().getBlock(a);
            if (b != null && b.isLoaded()) return a;
        }
        return null;
    }

    /** Where a symbol is by its section, for a name may be several's; null
     *  for one that is in none. */
    Address at(ElfSymbol s) {
        int index = s.getSectionHeaderIndex();
        ElfSectionHeader in = index > 0 && index < elf.getSections().length ? elf.getSections()[index] : null;
        Address start = in == null ? null : starts.get(in);
        return start == null ? null : start.addWrap(s.getValue() - in.getAddress());
    }
}
