package bridge.program;

import java.util.List;
import java.util.Set;
import java.util.function.Predicate;

import ghidra.app.plugin.assembler.sleigh.sem.AssemblyPatternBlock;
import ghidra.app.plugin.assembler.sleigh.sem.AssemblyResolvedPatterns;

/** Which of x86's encodings of a text is meant, and the bits of it that
 *  Ghidra's definition of the processor reads past. Its assembler writes 0
 *  there: a register an AVX instruction doesn't have is said with ones, and so
 *  is the ModRM of one that takes registers alone. Found by comparing with
 *  LLVM. */
final class X86Bits {
    private static final Set<Integer> PREFIXES = Set.of(0x26, 0x2e, 0x36, 0x3e, 0x64, 0x65, 0x66, 0x67, 0xf0, 0xf2, 0xf3);

    private final boolean x64;

    X86Bits(boolean x64) {
        this.x64 = x64;
    }

    /** Of `all`, encodings of one text, those it means. */
    List<AssemblyResolvedPatterns> meant(List<AssemblyResolvedPatterns> all) {
        List<Predicate<byte[]>> others = List.of(
            b -> has(b, 0x66),                                       // a number or place of 16 bits, which the text doesn't say
            b -> has(b, 0x67),
            b -> has(b, 0xf2),                                       // `.REP`, which Ghidra also calls f3
            b -> hint(b),                                            // `prefetchnta`, which Ghidra calls NOP
            b -> (has(b, 0x64) || has(b, 0x65)) && relative(b));     // FS:[0x28] is no place in the program
        for (Predicate<byte[]> other : others) {
            List<AssemblyResolvedPatterns> rest = all.stream().filter(e -> !other.test(e.getInstruction().getVals())).toList();
            if (!rest.isEmpty()) all = rest;
        }
        return all;
    }

    private static int prefixes(byte[] code) {
        int n = 0;
        while (n < code.length && PREFIXES.contains(code[n] & 0xff)) n++;
        return n;
    }

    private static boolean has(byte[] code, int prefix) {
        for (int i = prefixes(code) - 1; i >= 0; i--) if ((code[i] & 0xff) == prefix) return true;
        return false;
    }

    private static boolean hint(byte[] code) {
        int op = prefixes(code);
        return op + 1 < code.length && code[op] == 0x0f && code[op + 1] >= 0x18 && code[op + 1] < 0x1f;
    }

    private boolean relative(byte[] code) {
        int at = new Parts(code).operands;
        return x64 && at < code.length && (code[at] & 0xc7) == 0x05;
    }

    /** Where in an instruction its AVX prefix is, and what comes behind the
     *  opcode: ModRM, or a number. */
    private final class Parts {
        final int avx, operands;
        /** 0xc5, 0xc4 or 0x62; 0 for none. */
        final int kind;

        Parts(byte[] code) {
            int at = prefixes(code);
            if (x64 && at < code.length && (code[at] & 0xf0) == 0x40) at++; // REX
            int first = at < code.length ? code[at] & 0xff : 0;
            // in 32 bits the same byte is `lds`, `les` or `bound`, of memory
            boolean is = at + 1 < code.length && (x64 || (code[at + 1] & 0xc0) == 0xc0);
            kind = is && (first == 0xc5 || first == 0xc4 || first == 0x62) ? first : 0;
            avx = at;
            if (kind != 0) at += kind == 0xc5 ? 2 : kind == 0xc4 ? 3 : 4;
            else if (first == 0x0f) at += at + 1 < code.length && (code[at + 1] == 0x38 || code[at + 1] == 0x3a) ? 2 : 1;
            operands = at + 1;
        }
    }

    /** `in` with every bit said; null when one is open that says what the
     *  instruction does. */
    AssemblyPatternBlock filled(AssemblyPatternBlock in) {
        byte[] is = in.getVals().clone(), mask = in.getMask();
        Parts parts = new Parts(is);
        int avx = parts.avx, at = parts.operands;
        if (is.length < at) return null;
        switch (parts.kind) {
            case 0xc5 -> ones(is, mask, avx + 1, 0xf8); // the registers of a prefix are said upside down
            case 0xc4 -> {
                ones(is, mask, avx + 1, 0xe0);
                ones(is, mask, avx + 2, 0x78);
            }
            case 0x62 -> {
                ones(is, mask, avx + 1, 0xf0);
                ones(is, mask, avx + 2, 0x7c);
                ones(is, mask, avx + 3, 0x08);
            }
            default -> { }
        }
        if (mask[at - 1] != -1) return null;
        if (at < is.length && mask[at] != 0 && (mask[at] & 0xc0) == 0) ones(is, mask, at, 0xc0);
        // Ghidra's `VPBROADCASTQ YMM28` leaves out of what; not so `LFENCE`
        if (parts.kind != 0 && at < is.length && (mask[at] & 0x3f) != 0x3f) return null;
        return AssemblyPatternBlock.fromBytes(in.getOffset(), is);
    }

    private static void ones(byte[] is, byte[] mask, int at, int bits) {
        if (at < is.length) is[at] |= (byte) (bits & ~mask[at]);
    }
}
