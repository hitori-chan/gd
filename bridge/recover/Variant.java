package bridge.recover;

import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.nio.file.AccessMode;

import ghidra.app.util.bin.ByteProvider;
import ghidra.app.util.bin.FileByteProvider;
import ghidra.app.util.bin.format.elf.ElfException;
import ghidra.app.util.bin.format.elf.ElfHeader;
import ghidra.app.util.bin.format.elf.ElfSectionHeader;
import ghidra.app.util.importer.LoadSpecChooser;
import ghidra.app.util.opinion.ElfLoader;
import ghidra.app.util.opinion.LoadSpec;
import ghidra.app.util.opinion.LoaderMap;
import ghidra.app.util.opinion.LoaderService;
import ghidra.program.model.lang.LanguageCompilerSpecPair;
import ghidra.util.task.TaskMonitor;

/** Which of a processor's variants a file is for, where Ghidra's opinion
 *  leaves several and its loader takes any: a 32-bit PowerPC program is an
 *  e500's, which has no floating-point registers, and loses all that is in
 *  them; one for a 68000 is a ColdFire's, one for 32-bit RISC-V Andes'. */
public final class Variant {
    private Variant() {}

    private static final short M68K = 4, POWERPC = 20, RISCV = 243;

    /** The ordinary processor, by the same loader; null where that is its
     *  choice, isn't among them, or the file itself says it is a variant's. */
    public static LoadSpec ordinary(File f, TaskMonitor m) throws IOException {
        try (ByteProvider b = new FileByteProvider(f, null, AccessMode.READ)) {
            LoaderMap all = LoaderService.getSupportedLoadSpecs(b, LoaderService.ACCEPT_ALL, m);
            LoadSpec first = LoadSpecChooser.CHOOSE_THE_FIRST_PREFERRED.choose(all);
            LanguageCompilerSpecPair any = first == null ? null : first.getLanguageCompilerSpec();
            if (any == null || ordinary(any)) return null;
            for (LoadSpec s : all.get(first.getLoader())) {
                LanguageCompilerSpecPair of = s.getLanguageCompilerSpec();
                if (s.isPreferred() && of != null && ordinary(of) && family(of).equals(family(any)) && of.compilerSpecID.equals(any.compilerSpecID)) {
                    return first.getLoader() instanceof ElfLoader && says(b) ? null : s;
                }
            }
            return null;
        }
    }

    /** Not so the 64-bit PowerPC: that is an older one, without what the
     *  others have since. */
    private static boolean ordinary(LanguageCompilerSpecPair l) {
        String id = l.languageID.getIdAsString();
        return id.endsWith(":default") && !id.matches("PowerPC:.E:64:.*");
    }

    /** Processor and byte order. */
    private static String family(LanguageCompilerSpecPair l) {
        String[] parts = l.languageID.getIdAsString().split(":");
        return parts[0] + ":" + parts[1];
    }

    /** An ELF file says it is for a variant. */
    private static boolean says(ByteProvider b) {
        try {
            ElfHeader elf = new ElfHeader(b, e -> {});
            elf.parse();
            return switch (elf.e_machine()) {
                case M68K -> (elf.e_flags() & 0xff) != 0; // ColdFire's instructions, MAC and floats
                case POWERPC -> spe(ByteBuffer.wrap(bytes(elf, ".PPC.EMB.apuinfo")).order(elf.isBigEndian() ? ByteOrder.BIG_ENDIAN : ByteOrder.LITTLE_ENDIAN));
                case RISCV -> new String(bytes(elf, ".riscv.attributes"), StandardCharsets.ISO_8859_1).contains("_xandes");
                default -> false;
            };
        } catch (ElfException | IOException e) {
            return false;
        }
    }

    /** The assembler's note has a unit of the e500: its vectors, or floats
     *  in the integers' registers. */
    private static boolean spe(ByteBuffer note) {
        // name's size, that of what is said, type, "APUinfo"; a unit (upper half) and its version each
        for (int at = 20; at + 4 <= note.limit(); at += 4) {
            int unit = note.getInt(at) >>> 16;
            if (unit >= 0x100 && unit <= 0x102) return true;
        }
        return false;
    }

    private static byte[] bytes(ElfHeader elf, String section) throws IOException {
        ElfSectionHeader s = elf.getSection(section);
        if (s == null) return new byte[0];
        try (InputStream in = s.getRawInputStream()) {
            return in.readNBytes(0x10000);
        }
    }
}
