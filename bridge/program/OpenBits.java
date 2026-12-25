package bridge.program;

import java.math.BigInteger;

import ghidra.app.plugin.assembler.sleigh.sem.AssemblyPatternBlock;
import ghidra.program.model.address.Address;
import ghidra.program.model.lang.Endian;
import ghidra.program.model.lang.Register;
import ghidra.program.model.listing.Program;

/** The bits of ARM's instructions that Ghidra's definition of the processor
 *  leaves open, as it reads past them. Its assembler writes 0, where the
 *  processor wants 1 or the register once more, and an operand that Ghidra
 *  misreads isn't written at all. An encoding with bits open that no rule
 *  here knows is not taken. Found by comparing with LLVM. */
final class OpenBits {
    private enum Fill { ZERO, ONE, THUMB_CLZ, THUMB_AGAIN }

    /** An encoding is the rule's when `bits & mask == value` and none but
     *  `open` are open. */
    private record Rule(long mask, long value, long open, Fill fill) {}

    private static final Rule[] A64 = {
        new Rule(0x3f000000, 0x08000000, 0x001f7c00, Fill.ONE),       // ldxr, stlr, …: Rs, Rt2
        new Rule(0x7f600000, 0x1b400000, 0x00007c00, Fill.ONE),       // smulh, umulh: Ra
        new Rule(0xff3fe000, 0x0414a000, 0x00c00000, Fill.ONE),       // SVE sxtw: size
        new Rule(0xff90e000, 0xe580e000, 0x00600000, Fill.ONE),       // SVE st1d: size
        new Rule(0x1f800000, 0x12000000, 0x003ffc00, Fill.ZERO),      // logical, with a constant that repeats
        new Rule(0x1f800000, 0x12800000, 0x00600000, Fill.ZERO),      // mov of 0 or -1, shifted
        new Rule(0xbfe0fc00, 0x0e000c00, 0x001f0000, Fill.ZERO),      // dup
        new Rule(0xff20fc07, 0x1e202000, 0x001f0000, Fill.ZERO),      // fcmp with 0
        new Rule(0x3f000000, 0x19000000, 0xc0000000, Fill.ZERO),      // cpyf…
        new Rule(0x3f000000, 0x1d000000, 0xc0000000, Fill.ZERO),      // cpy…, set…
        new Rule(0xbf800000, 0x91800000, 0x0000c000, Fill.ZERO),      // addg, subg
        new Rule(0xfffff0ff, 0xd50330ff, 0x00000f00, Fill.ZERO),      // sb
    };

    private static final Rule[] A32 = {
        new Rule(0x0fb000f0, 0x06b000b0, 0x000f0f00, Fill.ONE),       // rev16, revsh
        new Rule(0x0f000090, 0x00000090, 0x00200000, Fill.ZERO),      // ldrh, ldrd, …, with the register moved on
        new Rule(0x0e000f00, 0x0c000b00, 0x00400000, Fill.ZERO),      // fldmiax, fstmiax
        new Rule(0x0f8000f0, 0x06800070, 0x00000300, Fill.ZERO),      // sxtb, uxtah, …
        new Rule(0xfeb80090, 0xf2800010, 0x00000100, Fill.ZERO),      // vmov, vmvn of a constant
        new Rule(0xfea00f10, 0xf2000e00, 0x00200000, Fill.ZERO),      // vceq.f32
    };

    /** The first halfword is the upper. */
    private static final Rule[] T32 = {
        new Rule(0xffffff00L, 0x0000bf00, 0x00000008, Fill.ONE),      // it: the end of its mask
        new Rule(0xffffff00L, 0x00004700, 0x00000007, Fill.ZERO),     // bx, blx
        new Rule(0xf800d000L, 0xf000c000L, 0x00000001, Fill.ZERO),    // blx to a place
        new Rule(0xffe00000L, 0xe8c00000L, 0x00000f0f, Fill.ONE),     // stlexb, …
        new Rule(0xfff0f000L, 0xfab0f000L, 0x000000ff, Fill.THUMB_CLZ),
        new Rule(0xfff0f0c0L, 0xfa90f080L, 0x0000000f, Fill.THUMB_AGAIN), // rev.w, rbit, …: Rm, twice
        new Rule(0xfb800000L, 0xf3000000L, 0x04000020, Fill.ZERO),    // sbfx, bfi, …
        new Rule(0xefb80090L, 0xef800010L, 0x00000100, Fill.ZERO),    // vmov, vmvn of a constant
        new Rule(0xefa00f10L, 0xef000e00L, 0x00200000, Fill.ZERO),    // vceq.f32
    };

    private final Rule[] rules;
    private final boolean big;

    private OpenBits(Rule[] rules, boolean big) {
        this.rules = rules;
        this.big = big;
    }

    /** What to fill at `at`; null for a processor whose definition leaves
     *  nothing to say. */
    static OpenBits at(Program p, Address at) {
        String processor = p.getLanguage().getProcessor().toString();
        if (!processor.equals("AARCH64") && !processor.equals("ARM")) return null;
        boolean big = p.getLanguage().getLanguageDescription().getInstructionEndian() == Endian.BIG;
        if (processor.equals("AARCH64")) return new OpenBits(A64, big);
        Register mode = p.getRegister("TMode");
        BigInteger thumb = mode == null ? null : p.getProgramContext().getValue(mode, at, false);
        return new OpenBits(thumb != null && thumb.signum() != 0 ? T32 : A32, big);
    }

    /** `in` with every bit said; null when a bit is open and no rule knows it. */
    AssemblyPatternBlock filled(AssemblyPatternBlock in) {
        byte[] vals = in.getVals(), mask = in.getMask();
        long is = word(vals), open = ~word(mask) & (vals.length < 4 ? 0xffffL : 0xffffffffL);
        if (rules == A64 && wide(is)) return null;
        if (open == 0) return in.fillMask();
        for (Rule r : rules) {
            if ((is & r.mask) != (r.value & 0xffffffffL & r.mask) || (open & ~r.open) != 0) continue;
            long set = switch (r.fill) {
                case ZERO -> 0;
                case ONE -> open;
                case THUMB_CLZ -> 0x80 | is >> 16 & 0xf;
                case THUMB_AGAIN -> is >> 16 & 0xf;
            };
            return AssemblyPatternBlock.fromBytes(in.getOffset(), bytes(is | set, vals.length));
        }
        return null;
    }

    /** SVE's comparison with wide elements, of wide elements: there is none,
     *  and Ghidra reads one with the text of the plain comparison. */
    private static boolean wide(long is) {
        return (is & 0xffe04000L) == 0x24c04000L || (is & 0xffe0e000L) == 0x24c02000L;
    }

    /** `b`, unless Ghidra has it wrong: its Thumb `push.w` is `stmia.w sp!`,
     *  which stores upwards. */
    byte[] mended(String text, byte[] b) {
        if (rules != T32 || b.length != 4 || !text.startsWith("push") || word(b) >> 16 != 0xe8ad) return b;
        return bytes(word(b) & 0xffff | 0xe92d0000L, 4);
    }

    private long word(byte[] b) {
        long w = 0;
        for (int i = 0; i < b.length; i++) w = w << 8 | b[place(i, b.length)] & 0xff;
        return w;
    }

    private byte[] bytes(long w, int n) {
        byte[] b = new byte[n];
        for (int i = n - 1; i >= 0; i--, w >>= 8) b[place(i, n)] = (byte) w;
        return b;
    }

    /** Where the `i`th byte from the top is: Thumb's are by halfwords. */
    private int place(int i, int n) {
        return big ? i : rules == T32 ? i ^ 1 : n - 1 - i;
    }
}
