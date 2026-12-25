package bridge.code;

import java.util.Arrays;

/** A set of unsigned 32-bit numbers, as ranges: the values a parameter may
 *  have at a place in its function. */
public final class Ranges {
    /** Past the last number. */
    private static final long TOP = 1L << 32;
    public static final Ranges ALL = new Ranges(0, TOP), NONE = new Ranges();

    /** Each range's first number and the one past its last, ascending and
     *  apart. */
    private final long[] at;

    private Ranges(long... at) {
        this.at = at;
    }

    /** From `lo` to before `hi`, as far as those are 32-bit numbers. */
    public static Ranges of(long lo, long hi) {
        lo = Math.max(lo, 0);
        hi = Math.min(hi, TOP);
        return lo < hi ? new Ranges(lo, hi) : NONE;
    }

    /** `n` numbers from `lo` on, counted modulo 2^`bits`. */
    static Ranges wrapping(long lo, long n, int bits) {
        if (bits > 32) return of(lo, lo + n);
        long mod = 1L << bits;
        if (n >= mod) return ALL;
        lo &= mod - 1;
        return lo + n <= mod ? of(lo, lo + n) : of(lo, mod).or(of(0, lo + n - mod));
    }

    public boolean isEmpty() {
        return at.length == 0;
    }

    public long size() {
        long n = 0;
        for (int i = 0; i < at.length; i += 2) n += at[i + 1] - at[i];
        return n;
    }

    /** The numbers in it, of which there are not many (size). */
    public long[] values() {
        long[] out = new long[Math.toIntExact(size())];
        int n = 0;
        for (int i = 0; i < at.length; i += 2) for (long v = at[i]; v < at[i + 1]; v++) out[n++] = v;
        return out;
    }

    Ranges not() {
        long[] out = new long[at.length + 2];
        int n = 0;
        long from = 0;
        for (int i = 0; i < at.length; i += 2) {
            if (at[i] > from) {
                out[n++] = from;
                out[n++] = at[i];
            }
            from = at[i + 1];
        }
        if (from < TOP) {
            out[n++] = from;
            out[n++] = TOP;
        }
        return new Ranges(Arrays.copyOf(out, n));
    }

    public Ranges and(Ranges o) {
        long[] out = new long[at.length + o.at.length];
        int n = 0;
        for (int i = 0, j = 0; i < at.length && j < o.at.length; ) {
            long lo = Math.max(at[i], o.at[j]), hi = Math.min(at[i + 1], o.at[j + 1]);
            if (lo < hi) {
                out[n++] = lo;
                out[n++] = hi;
            }
            if (at[i + 1] < o.at[j + 1]) i += 2;
            else j += 2;
        }
        return new Ranges(Arrays.copyOf(out, n));
    }

    public Ranges or(Ranges o) {
        return not().and(o.not()).not();
    }

    @Override
    public boolean equals(Object o) {
        return o instanceof Ranges r && Arrays.equals(at, r.at);
    }

    @Override
    public int hashCode() {
        return Arrays.hashCode(at);
    }

    /** `0–15`, `1, 3–5`; `…` after the first 12. */
    public static String text(long[] sorted) {
        StringBuilder sb = new StringBuilder();
        int runs = 0;
        for (int i = 0; i < sorted.length; ) {
            int j = i;
            while (j + 1 < sorted.length && sorted[j + 1] == sorted[j] + 1) j++;
            if (runs++ == 12) return sb.append(", … (").append(sorted.length).append(" in all)").toString();
            if (!sb.isEmpty()) sb.append(", ");
            sb.append(sorted[i]);
            if (j > i) sb.append('–').append(sorted[j]);
            i = j + 1;
        }
        return sb.toString();
    }
}
