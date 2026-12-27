package bridge.recover;

/** What an AArch64 instruction does with the general registers and the
 *  flags, from its bits. Its p-code won't do for a proof: `svc`'s reads
 *  nothing. rda has the same (`recover/a64.py`). */
final class A64 {
    static final int SP = 31;
    private static final int LR = 30;

    /** The registers it reads, and sets, a bit each; and what it does with
     *  the flags. */
    record Uses(long reads, long writes, boolean readsFlags, boolean setsFlags) {}

    private A64() {}

    /** A bit for each; 31 is the stack pointer or zero, and none. */
    static long bits(int... registers) {
        long out = 0;
        for (int r : registers) out |= 1L << r;
        return out & 0x7FFFFFFFL;
    }

    /** Those from `from` to before `to`. */
    static long range(int from, int to) {
        return (1L << to) - (1L << from);
    }

    /** Null: nothing certain is known of it, as of `svc`. */
    static Uses uses(int w) {
        int d = w & 31, n = w >>> 5 & 31, a = w >>> 10 & 31, m = w >>> 16 & 31, group = w >>> 25 & 15;
        if (group >>> 1 == 0b100) return withNumber(w, d, n, m);
        if (group >>> 1 == 0b101) return system(w, d, n);
        if ((group & 7) == 0b101) return withRegisters(w, d, n, a, m);
        if ((group & 5) == 0b100) return ofMemory(w, d, n, a, m);
        return (group & 7) == 0b111 ? simd(w, d, n) : null;
    }

    private static Uses of(long reads, long writes) {
        return new Uses(reads, writes, false, false);
    }

    private static boolean at(int w, int bit) {
        return (w >>> bit & 1) == 1;
    }

    private static Uses withNumber(int w, int d, int n, int m) {
        int opc = w >>> 29 & 3;
        return switch (w >>> 23 & 7) {
            case 0, 1 -> of(0, bits(d)); // adr, adrp
            case 2 -> new Uses(bits(n), bits(d), false, (opc & 1) == 1); // add, sub
            case 4 -> new Uses(bits(n), bits(d), false, opc == 3); // and, orr, eor, ands
            case 5 -> opc == 1 ? null : of(opc == 3 ? bits(d) : 0, bits(d)); // mov; movk keeps the rest
            case 6 -> opc == 3 ? null : of(opc == 1 ? bits(n, d) : bits(n), bits(d)); // sbfm, ubfm; bfm keeps the rest
            case 7 -> opc != 0 || at(w, 21) ? null : of(bits(n, m), bits(d)); // extr
            default -> null;
        };
    }

    private static Uses system(int w, int d, int n) {
        if (w >>> 26 == 0b000101) return of(0, 0); // b
        if (leaves(w)) return of(at(w, 11) ? bits(n, d) : bits(n), 0); // the signed ones have a second
        if ((w & 0xFFFFF01F) == 0xD503201F) {
            int hint = w >>> 5 & 0x7F;
            if (hint == 7 || hint >= 24 && hint < 32) return of(bits(LR), bits(LR)); // xpaclri, paciasp …
            return switch (hint) { // `nop`, `yield`, `bti` …
                case 0, 1, 2, 3, 4, 5, 20, 32, 34, 36, 38 -> of(0, 0);
                default -> null;
            };
        }
        if ((w & 0xFFFFF01F) == 0xD503301F) return of(0, 0); // dmb, isb …
        int top = w >>> 20;
        if ((top == 0xD51 || top == 0xD53) && (w >>> 12 & 0xFF) != 0xB4) { // msr, mrs, but for the flags'
            return top == 0xD53 ? of(0, bits(d)) : of(bits(d), 0);
        }
        return w >>> 19 == 0xD508 >>> 3 ? of(bits(d), 0) : null; // dc, tlbi …
    }

    private static Uses withRegisters(int w, int d, int n, int a, int m) {
        boolean sets = at(w, 29);
        if (!at(w, 28)) {
            if (!at(w, 24)) return new Uses(bits(n, m), bits(d), false, (w >>> 29 & 3) == 3); // and, orr, eor, ands
            return at(w, 21) && (w >>> 22 & 3) != 0 ? null : new Uses(bits(n, m), bits(d), false, sets); // add, sub
        }
        int kind = w >>> 21 & 7, op = w >>> 10 & 63;
        if (at(w, 24)) { // madd, msub; smull, umulh and those like them
            return (w >>> 29 & 3) == 0 && kind != 3 && kind != 4 && kind != 7 ? of(bits(n, m, a), bits(d)) : null;
        }
        if (kind == 0 && op == 0) return new Uses(bits(n, m), bits(d), true, sets); // adc, sbc
        if (kind == 2 && (op & 1) == 0 && !at(w, 4) && sets) { // ccmp, ccmn
            return new Uses((op & 2) != 0 ? bits(n) : bits(n, m), 0, true, true);
        }
        if (kind == 4 && (op & 2) == 0 && !sets) return new Uses(bits(n, m), bits(d), true, false); // csel, csinc …
        if (kind != 6 || sets) return null;
        if (!at(w, 30)) { // of two sources: divisions, shifts, `pacga`, checksums
            return op == 2 || op == 3 || op >= 8 && op <= 12 || op >= 16 && op < 24 ? of(bits(n, m), bits(d)) : null;
        }
        if (m == 0 && op < 6) return of(bits(n), bits(d)); // rbit, rev, clz, cls
        return m == 1 && op < 18 ? of(bits(n, d), bits(d)) : null; // pacia …
    }

    private static Uses ofMemory(int w, int d, int n, int a, int m) {
        int size = w >>> 30, opc = w >>> 22 & 3;
        boolean simd = at(w, 26), load = at(w, 22);
        switch (w >>> 28 & 3) {
            case 0:
                return exclusive(w, d, n, a, m);
            case 1:
                if (!at(w, 24)) return of(0, simd || size == 3 ? 0 : bits(d)); // ldr from beside the code; prfm
                if (simd || at(w, 21) || (w >>> 10 & 3) != 0 || size == 3 && at(w, 23)) return null;
                return opc != 0 ? of(bits(n), bits(d)) : of(bits(n, d), 0); // ldapur, stlur
            case 2: { // a pair
                if (!simd && (size == 3 || size == 1 && !load)) return null;
                long back = at(w, 23) ? bits(n) : 0;
                if (simd) return of(bits(n), back);
                return load ? of(bits(n), bits(d, a) | back) : of(bits(n, d, a), back);
            }
            default:
        }
        long reads = bits(n), back = 0;
        if (!at(w, 24)) {
            int how = w >>> 10 & 3;
            if (at(w, 21)) {
                if (how == 0) return atomic(w, d, n, m);
                if (how != 2) return null;
                reads |= bits(m);
            } else if ((how & 1) == 1) {
                back = bits(n);
            }
        }
        if (simd) return of(reads, back);
        if (size == 3 && opc == 2) return back != 0 ? null : of(reads, 0); // prfm
        if (size > 1 && opc == 3) return null;
        return opc != 0 ? of(reads, back | bits(d)) : of(reads | bits(d), back);
    }

    private static Uses exclusive(int w, int d, int n, int a, int m) {
        boolean load = at(w, 22);
        if (at(w, 26)) { // ld1, st1 and those like them, on SIMD's
            return at(w, 31) || at(w, 25) ? null : at(w, 23) ? of(bits(n, m), bits(n)) : of(bits(n), 0);
        }
        if ((w >>> 24 & 63) != 0b001000) return null;
        if (at(w, 23)) {
            if (at(w, 21)) return of(bits(n, d, m), bits(m)); // cas
            return load ? of(bits(n), bits(d)) : of(bits(n, d), 0); // ldar, stlr
        }
        if (at(w, 21)) {
            if (!at(w, 31)) return null; // casp: two of each
            return load ? of(bits(n), bits(d, a)) : of(bits(n, d, a), bits(m));
        }
        return load ? of(bits(n), bits(d)) : of(bits(n, d), bits(m));
    }

    private static Uses atomic(int w, int d, int n, int m) {
        int op = w >>> 12 & 15;
        if (at(w, 26)) return null;
        if (op <= 8) return of(bits(n, m), bits(d)); // ldadd, swp and those like them
        return op == 12 && m == 31 ? of(bits(n), bits(d)) : null; // ldapr
    }

    private static Uses simd(int w, int d, int n) {
        int op = w >>> 16 & 31;
        if ((w & 0x5F200000) == 0x1E000000) { // to and from numbers with a fixed point
            return at(w, 29) ? null : op == 24 || op == 25 ? of(0, bits(d)) : op == 2 || op == 3 ? of(bits(n), 0) : null;
        }
        if ((w >>> 24 & 0x5F) == 0x1E) {
            int rest = w >>> 10 & 63;
            if (at(w, 29) || at(w, 31) && rest != 0) return null;
            if ((rest & 3) == 1) return new Uses(0, 0, true, true); // fccmp
            if ((rest & 3) == 3) return new Uses(0, 0, true, false); // fcsel
            if ((rest & 15) == 8) return new Uses(0, 0, false, true); // fcmp
            if (rest != 0) return of(0, 0);
            int rounds = op >>> 3;
            op &= 7;
            if (op < 2 || op < 6 && op > 3 && rounds == 0 || op == 6 && rounds < 2) return of(0, bits(d)); // fcvtzs, fmov
            return op < 4 && rounds == 0 || op == 7 && rounds < 2 ? of(bits(n), 0) : null; // scvtf, fmov
        }
        if (at(w, 31)) return null;
        if ((w & 0x9FE0FC00) == 0x0E000C00 || (w & 0xFFE0FC00) == 0x4E001C00) return at(w, 29) ? null : of(bits(n), 0); // dup, ins
        return (w & 0xBFE0FC00) == 0x0E002C00 || (w & 0xBFE0FC00) == 0x0E003C00 ? of(0, bits(d)) : of(0, 0); // smov, umov
    }

    /** `b`, `br`, `ret`, and those that check a signature. */
    static boolean leaves(int w) {
        return w >>> 26 == 0b000101 || w >>> 25 == 0b1101011 && ((w >>> 21 & 7) == 0 || (w >>> 21 & 7) == 2);
    }

    /** `b.cond`, `cbz`, `tbz`. */
    static boolean branches(int w) {
        return w >>> 24 == 0x54 || (w >>> 26 & 0b11111) == 0b01101;
    }

    static boolean calls(int w) {
        return w >>> 26 == 0b100101 || w >>> 25 == 0b1101011 && (w >>> 21 & 7) == 1;
    }

    /** `mov Rd, #0`: a compiler may clear what a function used. */
    static boolean zeroes(int w) {
        return (w & 0x7FFFFFE0) == 0x52800000 || (w & 0x7FFFFFE0) == 0x2A1F03E0;
    }

    static boolean memory(int w) {
        return (w >>> 25 & 5) == 4;
    }

    /** It reads memory; or a system register (`mrs`): either may be read for
     *  what the reading does. */
    static boolean loads(int w) {
        if (w >>> 20 == 0xD53) return true;
        if (!memory(w)) return false;
        int kind = w >>> 28 & 3;
        if (kind == 1) return !at(w, 24) || (w >>> 22 & 3) != 0; // from beside the code; ldapur, stlur
        if (kind == 2 || at(w, 26)) return at(w, 22); // a pair; SIMD's
        if (kind == 0) return (w >>> 21 & 7) != 0b100; // what fails or not (`stxr`) counts as one that reads, as an atomic does
        return (w >>> 22 & 3) != 0 || (w >>> 21 & 9) == 1 && (w >>> 10 & 3) != 2;
    }

    /** How far the instruction moves the stack pointer; null: its code
     *  doesn't say. */
    static Long moves(int w) {
        boolean sets = (w & 31) == SP, from = (w >>> 5 & 31) == SP;
        if ((w >>> 24 & 0x1F) == 0x11 && sets && (w >>> 29 & 1) == 0) { // add, sub with a number
            long n = (long) (w >>> 10 & 0xFFF) << ((w >>> 22 & 1) == 1 ? 12 : 0);
            return !from ? null : (w >>> 30 & 1) == 1 ? -n : n;
        }
        if ((w >>> 24 & 0x1F) == 0x0B && (w >>> 21 & 1) == 1 && sets && (w >>> 29 & 1) == 0) return null; // with a register
        if ((w >>> 23 & 0x3F) == 0b100100 && sets && (w >>> 29 & 3) != 3) return null; // and sp, x9, #-16
        if (!from || !memory(w)) return 0L;
        if ((w >>> 28 & 3) == 2 && (w >>> 23 & 1) == 1) { // a pair, before or after which it moves
            return signed(w, 15, 7) * ((w >>> 26 & 1) == 1 ? 4L << (w >>> 30) : w >>> 31 == 1 ? 8 : 4);
        }
        return (w >>> 28 & 3) == 3 && (w >>> 24 & 1) == 0 && (w >>> 21 & 1) == 0 && (w >>> 10 & 1) == 1 ? signed(w, 12, 9) : 0;
    }

    static long signed(int w, int at, int bits) {
        return (long) (w << 32 - at - bits) >> 32 - bits;
    }
}
