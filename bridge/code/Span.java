package bridge.code;

import java.util.Arrays;

import bridge.program.Registers;

import ghidra.program.model.pcode.PcodeOp;
import ghidra.program.model.pcode.Varnode;

/** The values an index may have, as far as its making says: `from`, and what
 *  is a multiple of `step` away from it (0: `from` alone), from `lo` to
 *  `hi`. `(i & 7) * 4` is 0 to 0x1c by 4. LEAST and MOST: no end is known. */
record Span(long from, long step, long lo, long hi) {
    static final long LEAST = Long.MIN_VALUE, MOST = Long.MAX_VALUE;
    /** Of a value nothing is known of: seldom one below 0. */
    private static final Span ANY = new Span(0, 1, 0, MOST);
    /** So many merges are looked into: one may lead back to itself. */
    private static final int MERGES = 8, DEEP = 12;
    /** A larger end is none anybody meant. */
    private static final long FAR = Integer.MAX_VALUE;

    Span {
        if (step < 0) step = 1L << 62; // 1 << 63: a product that wrapped
    }

    static Span one(long n) {
        return new Span(n, 0, n, n);
    }

    /** One of these. */
    static Span choice(long[] few) {
        long step = 0;
        for (long n : few) step = Place.gcd(step, n - few[0]);
        return new Span(few[0], step, Arrays.stream(few).min().getAsLong(), Arrays.stream(few).max().getAsLong());
    }

    /** Any number of a loop's turns: what each adds to what it began as. */
    static Span turns(Merge m) {
        return new Span(0, Math.abs(m.step()), (m.goes() & Place.DOWN) == 0 ? 0 : LEAST, m.goes() == Place.DOWN ? 0 : MOST);
    }

    static Span of(Varnode v) {
        return of(v, 0, new int[] {MERGES});
    }

    /** Which ways from 0 it goes; merges aren't looked into. */
    static int ways(Varnode v) {
        Span s = of(v, 0, new int[1]);
        return (s.hi > 0 ? Place.UP : 0) | (s.lo < 0 ? Place.DOWN : 0);
    }

    private static Span of(Varnode v, int depth, int[] left) {
        if (v.isConstant()) return one(Place.signed(v));
        PcodeOp d = v.getDef();
        int size = v.getSize();
        if (d == null || depth > DEEP) return unknown(size);
        Varnode a = d.getInput(0), b = d.getNumInputs() > 1 ? d.getInput(1) : null;
        boolean by = b != null && b.isConstant();
        long n = by ? Place.signed(b) : 0;
        return switch (d.getOpcode()) {
            case PcodeOp.CAST, PcodeOp.COPY, PcodeOp.INT_SEXT -> of(a, depth + 1, left);
            case PcodeOp.INT_ZEXT -> of(a, depth + 1, left).unsigned(a.getSize());
            case PcodeOp.SUBPIECE -> n == 0 ? low(a, size, depth + 1, left) : unknown(size);
            case PcodeOp.INT_ADD -> sum(a, b, 1, depth + 1, left).within(size);
            case PcodeOp.INT_SUB -> sum(a, b, -1, depth + 1, left).within(size);
            case PcodeOp.INT_2COMP -> of(a, depth + 1, left).times(-1).within(size);
            case PcodeOp.INT_NEGATE -> of(a, depth + 1, left).times(-1).plus(one(-1)).within(size);
            case PcodeOp.INT_MULT -> (by ? of(a, depth + 1, left).times(n) : of(a, depth + 1, left).times(of(b, depth + 1, left))).within(size);
            case PcodeOp.INT_LEFT -> by && n >= 0 && n < 63 ? of(a, depth + 1, left).times(1L << n).within(size) : unknown(size);
            case PcodeOp.INT_AND -> by ? masked(a, n, size, depth + 1, left) : unknown(size);
            case PcodeOp.INT_OR, PcodeOp.INT_XOR -> of(a, depth + 1, left).bits(of(b, depth + 1, left), d.getOpcode() == PcodeOp.INT_XOR).within(size);
            case PcodeOp.INT_RIGHT -> by && n > 0 && n < 8 * size ? shifted(a, (int) n, depth + 1, left) : unknown(size);
            case PcodeOp.INT_SRIGHT -> by && n > 0 && n < 8 * size ? of(a, depth + 1, left).sright((int) n, size) : unknown(size);
            case PcodeOp.INT_DIV -> n > 0 ? of(a, depth + 1, left).whole(size).over(n) : unknown(size);
            case PcodeOp.INT_SDIV -> n > 0 ? of(a, depth + 1, left).over(n) : unknown(size);
            case PcodeOp.INT_REM -> n > 0 ? of(a, depth + 1, left).whole(size).rest(n) : unknown(size);
            case PcodeOp.INT_SREM -> n > 0 ? of(a, depth + 1, left).rest(n) : unknown(size);
            case PcodeOp.MULTIEQUAL -> left[0]-- > 0 ? merged(v, depth, left) : unknown(size);
            case PcodeOp.BOOL_NEGATE -> new Span(0, 1, 0, 1);
            default -> Place.isCondition(d) ? new Span(0, 1, 0, 1) : unknown(size);
        };
    }

    /** The low `size` bytes of `v`: what is above them, as an extension's or
     *  a mask's, goes. */
    private static Span low(Varnode v, int size, int depth, int[] left) {
        PcodeOp d = v.getDef();
        if (v.getSize() == size) return of(v, depth, left);
        if (d == null || depth > DEEP) return of(v, depth, left).cut(size);
        Varnode a = d.getInput(0), b = d.getNumInputs() > 1 ? d.getInput(1) : null;
        boolean by = b != null && b.isConstant();
        long all = size >= 8 ? -1 : (1L << 8 * size) - 1;
        return switch (d.getOpcode()) {
            case PcodeOp.CAST, PcodeOp.COPY -> low(a, size, depth + 1, left);
            case PcodeOp.INT_ZEXT, PcodeOp.INT_SEXT -> a.getSize() >= size ? low(a, size, depth + 1, left) : of(v, depth, left).cut(size);
            case PcodeOp.INT_AND -> by && (b.getOffset() & all) == all ? low(a, size, depth + 1, left) : of(v, depth, left).cut(size);
            case PcodeOp.INT_LEFT -> by && b.getOffset() < 63 ? low(a, size, depth + 1, left).times(1L << b.getOffset()).within(size) : unknown(size);
            case PcodeOp.INT_MULT -> by ? low(a, size, depth + 1, left).times(Place.signed(b)).within(size) : of(v, depth, left).cut(size);
            case PcodeOp.INT_ADD -> low(a, size, depth + 1, left).plus(low(b, size, depth + 1, left)).within(size);
            case PcodeOp.INT_SUB -> low(a, size, depth + 1, left).plus(low(b, size, depth + 1, left).times(-1)).within(size);
            default -> of(v, depth, left).cut(size);
        };
    }

    /** `a & mask`; an extension's bits a mask has none of don't count. */
    private static Span masked(Varnode a, long mask, int size, int depth, int[] left) {
        PcodeOp d = a.getDef();
        if (mask > 0 && d != null && (d.getOpcode() == PcodeOp.INT_ZEXT || d.getOpcode() == PcodeOp.INT_SEXT)) {
            int in = d.getInput(0).getSize();
            if (in < 8 && mask >>> 8 * in == 0) return of(d.getInput(0), depth, left).masked(mask, size);
        }
        return of(a, depth, left).masked(mask, size);
    }

    /** `a >> n`, unsigned. */
    private static Span shifted(Varnode a, int n, int depth, int[] left) {
        PcodeOp d = a.getDef();
        if (d != null && d.getOpcode() == PcodeOp.INT_ZEXT) {
            int in = d.getInput(0).getSize();
            return n >= 8 * in ? one(0) : of(d.getInput(0), depth, left).whole(in).right(n, in);
        }
        return of(a, depth, left).whole(a.getSize()).right(n, a.getSize());
    }

    /** `a + b * sign`; `x + x * 4` is five of one. */
    private static Span sum(Varnode a, Varnode b, long sign, int depth, int[] left) {
        long[] most = {1}, more = {sign};
        Varnode x = product(a, most);
        if (!x.isConstant() && same(x, product(b, more))) return of(x, depth, left).times(most[0] + more[0]);
        return of(a, depth, left).plus(of(b, depth, left).times(sign));
    }

    /** What `v` is a multiple of, that into `times`. */
    private static Varnode product(Varnode v, long[] times) {
        for (PcodeOp d = v.getDef(); d != null; d = v.getDef()) {
            int op = d.getOpcode();
            boolean by = d.getNumInputs() > 1 && d.getInput(1).isConstant();
            if (op == PcodeOp.INT_MULT && by) times[0] *= Place.signed(d.getInput(1));
            else if (op == PcodeOp.INT_LEFT && by && d.getInput(1).getOffset() < 32) times[0] <<= d.getInput(1).getOffset();
            else if (op != PcodeOp.CAST && op != PcodeOp.COPY) break;
            v = d.getInput(0);
        }
        return v;
    }

    /** One value, also when each has an extension of its own. */
    private static boolean same(Varnode x, Varnode y) {
        PcodeOp d = x.getDef(), e = y.getDef();
        if (x.equals(y)) return true;
        return d != null && e != null && d.getOpcode() == e.getOpcode() && x.getSize() == y.getSize()
            && (d.getOpcode() == PcodeOp.INT_SEXT || d.getOpcode() == PcodeOp.INT_ZEXT) && d.getInput(0).equals(e.getInput(0));
    }

    /** Each it starts as, and what a loop adds. */
    private static Span merged(Varnode v, int depth, int[] left) {
        Merge m = Merge.all(v);
        if (m == null) return unknown(v.getSize());
        Span all = null;
        for (Merge.Start s : m.from()) {
            Span x = of(s.v(), depth + 1, left).plus(one(s.off()));
            all = all == null ? x : all.or(x);
        }
        if (m.step() != 0) all = all.plus(turns(m));
        return all.within(v.getSize());
    }

    /** A byte or two may be below 0: its extension says which it is. */
    private static Span unknown(int size) {
        return size < 4 ? any(size, 0, 1) : ANY;
    }

    private static Span any(int size, long from, long step) {
        return new Span(from, step, LEAST, MOST).in(1L << 8 * size - 1);
    }

    /** From `-top` to below `top`, a power of two, where it wraps. */
    private Span in(long top) {
        long by = low(), n = Math.floorMod(from + top, 2 * top) - top;
        return step == 0 || by >= 2 * top ? one(n) : new Span(n, by, -top, top - 1);
    }

    private Span or(Span s) {
        return new Span(from, Place.gcd(Place.gcd(step, s.step), from - s.from), Math.min(lo, s.lo), Math.max(hi, s.hi));
    }

    Span plus(Span s) {
        return new Span(from + s.from, Place.gcd(step, s.step), plus(lo, s.lo, LEAST), plus(hi, s.hi, MOST));
    }

    /** `end`, the end that isn't known, where either is. */
    private static long plus(long a, long b, long end) {
        if (a == end || b == end) return end;
        long sum = a + b;
        return ((a ^ sum) & (b ^ sum)) < 0 ? end : sum;
    }

    Span times(long n) {
        if (n == 0) return one(0);
        long low = times(lo, n, n > 0 ? LEAST : MOST), high = times(hi, n, n > 0 ? MOST : LEAST);
        long by = step * Math.abs(n);
        if (by < 0 || Math.multiplyHigh(step, Math.abs(n)) != 0) by = Long.lowestOneBit(by); // wraps: `x << 0x3e`
        return new Span(from * n, by, n > 0 ? low : high, n > 0 ? high : low);
    }

    private static long times(long a, long n, long end) {
        return a == LEAST || a == MOST || Math.multiplyHigh(a, n) != a * n >> 63 ? end : a * n;
    }

    private Span times(Span s) {
        long by = Place.gcd(Place.gcd(step * s.from, from * s.step), step * s.step);
        if (lo == LEAST || hi == MOST || s.lo == LEAST || s.hi == MOST || Math.max(Math.abs(lo), hi) > FAR || Math.max(Math.abs(s.lo), s.hi) > FAR) {
            return new Span(from * s.from, by, lo >= 0 && s.lo >= 0 ? 0 : LEAST, MOST);
        }
        long[] ends = {lo * s.lo, lo * s.hi, hi * s.lo, hi * s.hi};
        Arrays.sort(ends);
        return new Span(from * s.from, by, ends[0], ends[3]);
    }

    /** As `size` bytes hold it: of one or two a sum or a product may wrap. */
    private Span within(int size) {
        if (size >= 8) return this;
        long top = 1L << 8 * size - 1;
        boolean fits = (lo == LEAST ? size >= 4 : lo >= -top) && (hi == MOST ? size >= 4 : hi < top);
        return fits ? this : size < 4 ? any(size, from, step) : new Span(Registers.signed(from, size), low(), LEAST, MOST);
    }

    /** The low `size` bytes. */
    private Span cut(int size) {
        if (step == 0) return one(Registers.signed(from, size));
        if (size < 4) return within(size);
        if (size >= 8) return this;
        long a = lo == LEAST ? LEAST : Registers.signed(lo, size), b = hi == MOST ? MOST : Registers.signed(hi, size);
        boolean one = a <= b && (lo == LEAST || hi == MOST || hi - lo < 1L << 32);
        return new Span(Registers.signed(from, size), step, one ? a : LEAST, one ? b : MOST);
    }

    /** `size` bytes with no sign. What is below 0 is then the last of 4
     *  bytes or more, which no table is so long to have. */
    private Span unsigned(int size) {
        if (lo >= 0) return this;
        if (step == 0) return size >= 8 ? this : one(from & (1L << 8 * size) - 1);
        if (size < 4) return new Span(from >= 0 ? from : Math.floorMod(from, low()), low(), 0, (1L << 8 * size) - 1);
        return new Span(from >= 0 ? from : Math.floorMod(from, step), step, 0, hi < 0 ? MOST : hi);
    }

    /** `unsigned`, with what is below 0: any large number. */
    private Span whole(int size) {
        if (lo >= 0 || size < 4) return unsigned(size);
        return step == 0 && size < 8 ? unsigned(size) : new Span(Math.floorMod(from, low()), low(), 0, MOST);
    }

    /** What stays of the step where values wrap. */
    private long low() {
        return Math.max(1, Long.lowestOneBit(step));
    }

    /** `this | s`, or `^`: a sum where they have no bit in common. */
    private Span bits(Span s, boolean flip) {
        if (s.lo >= 0 && s.hi < fixed() && from % fixed() == 0 || lo >= 0 && hi < s.fixed() && s.from % s.fixed() == 0) return plus(s);
        long start = flip ? from ^ s.from : from | s.from, by = Math.min(fixed(), s.fixed()), top = plus(Math.max(0, hi), Math.max(0, s.hi), MOST);
        if (step == 0 && s.step == 0) return one(start);
        return new Span(start, by, flip && Math.min(lo, s.lo) < 0 ? LEAST : flip ? 0 : Math.min(lo, s.lo), flip && Math.min(lo, s.lo) < 0 ? MOST : top);
    }

    /** All its values have the same bits below this one. */
    private long fixed() {
        return step == 0 ? 1L << 62 : Long.lowestOneBit(step);
    }

    private Span masked(long mask, int size) {
        long bit = Long.lowestOneBit(mask);
        // `(x & ~3) * 4`: the mask without the bits that go
        if (mask > 0 && size >= 4 && Long.bitCount(mask + bit) == 1 && Long.numberOfLeadingZeros(mask) <= 72 - 8 * size) mask = -bit;
        if (step == 0 || mask == 0) return one(from & mask);
        if (mask > 0) {
            long by = low() > bit && from % low() == 0 ? low() : bit, end = lo >= 0 ? Math.min(hi, mask) : mask;
            return new Span(from & mask, by, 0, end > FAR ? MOST : end);
        }
        if (mask != -bit) return new Span(from & mask, bit, lo < 0 ? LEAST : 0, hi); // bits missing in the middle
        boolean had = step % bit == 0 && from % bit == 0;
        return new Span(from & mask, had ? step : bit, lo == LEAST ? LEAST : lo & mask, hi == MOST ? MOST : hi & mask);
    }

    private Span right(int n, int size) {
        long top = size >= 8 ? -1L >>> n : (1L << 8 * size) - 1 >>> n, end = hi == MOST ? top : hi >> n;
        return new Span(from >> n, shifted(n), Math.max(0, lo) >> n, end > FAR ? MOST : end);
    }

    private Span sright(int n, int size) {
        long top = 1L << 8 * size - 1 - n;
        boolean open = lo == LEAST || hi == MOST;
        if (open && top <= 0x10000) return new Span(from >> n, shifted(n), LEAST, MOST).in(top); // `(x << 0x38) >> 0x38`
        return new Span(from >> n, shifted(n), lo == LEAST ? LEAST : lo >> n, hi == MOST ? MOST : hi >> n);
    }

    private long shifted(int n) {
        long unit = 1L << n;
        return step % unit == 0 && from % unit == 0 ? step >> n : 1;
    }

    private Span over(long n) {
        return new Span(from / n, step == 0 ? 0 : 1, lo == LEAST ? LEAST : lo / n, hi == MOST ? MOST : hi / n);
    }

    private Span rest(long n) {
        if (lo > -n && hi < n) return this;
        return new Span(from % n, 1, lo >= 0 ? 0 : 1 - n, n - 1);
    }

    /** The last of its values that `size` bytes at reach `at`; null: none
     *  does. */
    Long last(long at, int size) {
        long n = from;
        if (step != 0) {
            long top = hi == MOST ? at : Math.min(at, hi);
            n = top - Math.floorMod(top - from, step);
        }
        return n >= lo && n <= hi && at >= n && at - n < size ? n : null;
    }
}
