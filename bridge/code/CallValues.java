package bridge.code;

import java.util.*;

import ghidra.app.decompiler.DecompInterface;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.pcode.HighFunction;
import ghidra.program.model.pcode.PcodeBlock;
import ghidra.program.model.pcode.PcodeBlockBasic;
import ghidra.program.model.pcode.PcodeOp;
import ghidra.program.model.pcode.Varnode;

/** What a function hands a call, by one of its own parameters: the table a
 *  dispatcher passes for each selector. Read from the decompiler's p-code,
 *  where each value has one definition and each choice, a branch's or a
 *  `csel`'s, is a MULTIEQUAL with an input per way in. The selectors that
 *  reach a block are the union of those that come in by its edges, each cut
 *  down by the comparison its branch makes: no path is followed by itself,
 *  so many branches cost no more than their number. */
public final class CallValues {
    /** `k + m * selector`. */
    public record Linear(long k, long m) {}

    /** What the arguments asked for are (null: not known) for the selectors
     *  `when`, on one way to the call. Not `sure`: the function also
     *  branches on the selector in a way not read here (a `switch`, a bit
     *  test), so only some of them may come this way. */
    public record Way(Ranges when, List<Linear> args, boolean sure) {}

    /** Ways told apart, at most. */
    private static final int MANY = 1024;
    private static final int DEEP = 64;

    private final Program p;
    /** The parameter; null: none of the function's own. */
    private final Varnode selector;
    private final List<PcodeBlockBasic> blocks;
    private final boolean sure;
    /** The selectors that reach each block. */
    private final Map<PcodeBlock, Ranges> reach = new IdentityHashMap<>();

    private CallValues(Program p, HighFunction hf, Varnode selector) {
        this.p = p;
        this.selector = selector;
        blocks = hf.getBasicBlocks();
        for (PcodeBlock b : blocks) reach.put(b, b.getInSize() == 0 ? Ranges.ALL : Ranges.NONE);
        if (!blocks.isEmpty()) reach.put(blocks.get(0), Ranges.ALL);
        boolean more = true;
        while (more) {
            more = false;
            for (PcodeBlock b : blocks) {
                Ranges in = reach.get(b);
                for (int i = 0; i < b.getInSize(); i++) in = in.or(along(b, i));
                more |= !in.equals(reach.put(b, in));
            }
        }
        sure = blocks.stream().noneMatch(this::unread);
    }

    /** Make `d` give the p-code this reads: simplified, but not yet arranged
     *  as C. The last steps to C turn conditions around in a way its p-code
     *  doesn't say, and give the values types that split sums up. */
    public static void configure(DecompInterface d) {
        d.toggleCCode(false);
        d.setSimplificationStyle("normalize");
    }

    /** The values of `call`'s arguments `args` (0: its first), on each way
     *  to it, by the parameter that its argument `selector` is or is a
     *  constant away from. */
    public static List<Way> of(Program p, HighFunction hf, PcodeOp call, int selector, int... args) {
        List<Varnode> of = inputs(argument(call, selector));
        CallValues v = new CallValues(p, hf, of.isEmpty() ? null : of.get(0));
        List<Way> out = new ArrayList<>();
        for (Partial x : v.all(new Env(v.reach.get(call.getParent()), Map.of()), call, args)) {
            out.add(new Way(x.env.when, x.args, v.sure));
        }
        return out;
    }

    /** Whether `call`'s argument `j` is, or may be, the parameter of the
     *  function that its argument `i` is. */
    public static boolean same(PcodeOp call, int i, int j) {
        List<Varnode> a = inputs(argument(call, i)), b = inputs(argument(call, j));
        return !a.isEmpty() && b.stream().anyMatch(x -> x.getAddress().equals(a.get(0).getAddress()));
    }

    private static Varnode argument(PcodeOp call, int i) {
        return i + 1 < call.getNumInputs() ? call.getInput(i + 1) : null;
    }

    /** The parameters `v` may be, give or take a constant: several, or one
     *  and constants, where it is a choice (in a branch taken for one value,
     *  the decompiler puts that value). */
    private static List<Varnode> inputs(Varnode v) {
        List<Varnode> out = new ArrayList<>();
        inputs(v, new HashSet<>(), out);
        return out;
    }

    private static void inputs(Varnode v, Set<PcodeOp> seen, List<Varnode> out) {
        while (v != null) {
            PcodeOp d = v.getDef();
            if (d == null) {
                if (v.isInput() && v.isRegister()) out.add(v);
                return;
            }
            if (!seen.add(d)) return;
            switch (d.getOpcode()) {
                case PcodeOp.COPY, PcodeOp.CAST, PcodeOp.INT_ZEXT, PcodeOp.SUBPIECE -> {}
                case PcodeOp.INT_ADD, PcodeOp.INT_AND -> {
                    if (!d.getInput(1).isConstant()) return;
                }
                case PcodeOp.MULTIEQUAL -> {
                    for (Varnode x : d.getInputs()) inputs(x, seen, out);
                    return;
                }
                default -> {
                    return;
                }
            }
            v = d.getInput(0);
        }
    }

    private boolean isSelector(Varnode v) {
        return selector != null && v.isInput() && v.getAddress().equals(selector.getAddress());
    }

    // ── the selectors that reach a block ───────────────────────────────────

    /** The selectors that come into `b` by its `i`-th edge. */
    private Ranges along(PcodeBlock b, int i) {
        PcodeBlock from = b.getIn(i);
        Ranges in = reach.get(from);
        if (in == null || in.isEmpty()) return Ranges.NONE;
        PcodeOp last = from instanceof PcodeBlockBasic x ? x.getLastOp() : null;
        if (from.getOutSize() != 2 || last == null || last.getOpcode() != PcodeOp.CBRANCH) return in;
        Test t = test(last.getInput(1), 0);
        return in.and(b.getInRevIndex(i) == 1 ? t.yes : t.no);
    }

    /** `b` ends in a branch on the selector whose sides `along` can't tell
     *  apart. */
    private boolean unread(PcodeBlockBasic b) {
        PcodeOp last = b.getLastOp();
        if (last == null || b.getOutSize() < 2) return false;
        return last.getOpcode() == PcodeOp.CBRANCH ? unread(last.getInput(1), new HashSet<>())
            : depends(last.getInput(0), new HashSet<>());
    }

    /** A part of the condition `v` compares the selector as `test` can't read. */
    private boolean unread(Varnode v, Set<PcodeOp> seen) {
        PcodeOp d = v.getDef();
        if (d == null || !seen.add(d)) return false;
        switch (d.getOpcode()) {
            case PcodeOp.COPY, PcodeOp.CAST, PcodeOp.BOOL_NEGATE, PcodeOp.BOOL_AND, PcodeOp.BOOL_OR, PcodeOp.MULTIEQUAL -> {
                for (Varnode x : d.getInputs()) if (unread(x, seen)) return true;
                return false;
            }
            default -> {
                Test t = test(v, 0);
                return t.yes.equals(Ranges.ALL) && t.no.equals(Ranges.ALL) && depends(v, new HashSet<>());
            }
        }
    }

    /** `v` is worked out from the selector; not what a call makes of it, a
     *  check of whether the caller may. */
    private boolean depends(Varnode v, Set<PcodeOp> seen) {
        if (isSelector(v)) return true;
        PcodeOp d = v.getDef();
        if (d == null || !seen.add(d)) return false;
        switch (d.getOpcode()) {
            case PcodeOp.CALL, PcodeOp.CALLIND, PcodeOp.CALLOTHER, PcodeOp.INDIRECT -> {
                return false;
            }
            default -> {
                for (Varnode x : d.getInputs()) if (depends(x, seen)) return true;
                return false;
            }
        }
    }

    /** The selectors a condition may hold for, and those it may not. */
    private record Test(Ranges yes, Ranges no) {
        static final Test ANY = new Test(Ranges.ALL, Ranges.ALL);

        static Test of(Ranges yes) {
            return new Test(yes, yes.not());
        }

        Test not() {
            return new Test(no, yes);
        }
    }

    private Test test(Varnode v, int depth) {
        if (v.isConstant()) return v.getOffset() == 0 ? new Test(Ranges.NONE, Ranges.ALL) : new Test(Ranges.ALL, Ranges.NONE);
        PcodeOp d = v.getDef();
        if (d == null || depth > DEEP) return Test.ANY;
        Varnode a = d.getInput(0), b = d.getNumInputs() > 1 ? d.getInput(1) : null;
        switch (d.getOpcode()) {
            case PcodeOp.COPY, PcodeOp.CAST -> {
                return test(a, depth + 1);
            }
            case PcodeOp.BOOL_NEGATE -> {
                return test(a, depth + 1).not();
            }
            case PcodeOp.BOOL_AND, PcodeOp.BOOL_OR -> {
                Test x = test(a, depth + 1), y = test(b, depth + 1);
                return d.getOpcode() == PcodeOp.BOOL_AND ? new Test(x.yes.and(y.yes), x.no.or(y.no))
                    : new Test(x.yes.or(y.yes), x.no.and(y.no));
            }
            case PcodeOp.MULTIEQUAL -> { // a `ccmp`: compared again on one way only
                Ranges yes = Ranges.NONE, no = Ranges.NONE;
                for (int i = 0; i < d.getNumInputs(); i++) {
                    Ranges in = along(d.getParent(), i);
                    Test x = test(d.getInput(i), depth + 1);
                    yes = yes.or(in.and(x.yes));
                    no = no.or(in.and(x.no));
                }
                return new Test(yes, no);
            }
            case PcodeOp.INT_EQUAL -> {
                return equal(a, b);
            }
            case PcodeOp.INT_NOTEQUAL -> {
                return equal(a, b).not();
            }
            case PcodeOp.INT_LESS -> { // `c < x` is not `x < c + 1`
                return a.isConstant() ? less(b, a, 1, 0).not() : less(a, b, 0, 0);
            }
            case PcodeOp.INT_LESSEQUAL -> {
                return a.isConstant() ? less(b, a, 0, 0).not() : less(a, b, 1, 0);
            }
            case PcodeOp.INT_SLESS -> {
                return a.isConstant() ? less(b, a, 1, 1).not() : less(a, b, 0, 1);
            }
            case PcodeOp.INT_SLESSEQUAL -> {
                return a.isConstant() ? less(b, a, 0, 1).not() : less(a, b, 1, 1);
            }
            default -> {
                return Test.ANY;
            }
        }
    }

    /** `(selector + k) mod 2^bits`. */
    private record Offset(long k, int bits) {}

    private Offset offset(Varnode v, int depth) {
        if (isSelector(v)) return new Offset(0, 8 * Math.min(4, v.getSize()));
        PcodeOp d = v.getDef();
        if (d == null || depth > DEEP) return null;
        switch (d.getOpcode()) {
            case PcodeOp.COPY, PcodeOp.CAST, PcodeOp.INT_ZEXT -> {
                return offset(d.getInput(0), depth + 1);
            }
            case PcodeOp.SUBPIECE -> { // the low half of a register: all of a selector
                return v.getSize() == 4 && d.getInput(1).getOffset() == 0 ? offset(d.getInput(0), depth + 1) : null;
            }
            case PcodeOp.INT_AND -> { // as INT_ZEXT, of a register's low half
                return low(d) ? offset(d.getInput(0), depth + 1) : null;
            }
            case PcodeOp.INT_ADD -> {
                Offset x = d.getInput(1).isConstant() ? offset(d.getInput(0), depth + 1) : null;
                int bits = 8 * v.getSize();
                if (x == null || x.k != 0 && x.bits != bits) return null;
                return new Offset(x.k + Place.signed(d.getInput(1)), bits);
            }
            default -> {
                return null;
            }
        }
    }

    /** `x & 0xffffffff`. */
    private static boolean low(PcodeOp and) {
        return and.getInput(1).isConstant() && and.getInput(1).getOffset() == 0xffff_ffffL;
    }

    private Test equal(Varnode a, Varnode b) {
        Offset x = b.isConstant() ? offset(a, 0) : null;
        return x == null ? Test.ANY : Test.of(Ranges.wrapping(Place.signed(b) - x.k, 1, x.bits));
    }

    /** `x < c + more`, both as signed numbers when `signs` is 1. */
    private Test less(Varnode x, Varnode c, int more, int signs) {
        Offset o = c.isConstant() ? offset(x, 0) : null;
        if (o == null || signs == 1 && o.bits > 32) return Test.ANY;
        long below = (o.bits < 64 ? c.getOffset() & (1L << o.bits) - 1 : c.getOffset()) + more;
        if (signs == 0) return below < 0 ? Test.ANY : Test.of(Ranges.wrapping(-o.k, below, o.bits));
        long least = -1L << (o.bits - 1); // the signed number the count starts at
        return Test.of(Ranges.wrapping(least - o.k, Place.signed(c) + more - least, o.bits));
    }

    // ── the values ─────────────────────────────────────────────────────────

    /** A way to the call: the selectors that take it, and for each block with
     *  a choice that was looked at, the edge it comes in by. */
    private record Env(Ranges when, Map<PcodeBlock, Integer> by) {
        Env with(PcodeBlock b, int i, Ranges w) {
            Map<PcodeBlock, Integer> m = new HashMap<>(by);
            m.put(b, i);
            return new Env(w, m);
        }
    }

    private record Val(Env env, Linear v) {}

    private record Partial(Env env, List<Linear> args) {}

    private List<Partial> all(Env start, PcodeOp call, int[] args) {
        List<Partial> ways = List.of(new Partial(start, List.of()));
        for (int i : args) {
            List<Partial> next = new ArrayList<>();
            Varnode a = argument(call, i);
            for (Partial w : ways) {
                for (Val v : a == null ? List.of(new Val(w.env, null)) : value(a, w.env, 0)) {
                    List<Linear> to = new ArrayList<>(w.args);
                    to.add(v.v);
                    if (next.size() < MANY) next.add(new Partial(v.env, to));
                }
            }
            ways = next;
        }
        return ways;
    }

    /** What `v` may be on the way `e`, each with the way that makes it so. */
    private List<Val> value(Varnode v, Env e, int depth) {
        if (v.isConstant()) return List.of(new Val(e, new Linear(v.getOffset(), 0)));
        if (isSelector(v)) return List.of(new Val(e, new Linear(0, 1)));
        List<Val> unknown = List.of(new Val(e, null));
        PcodeOp d = v.getDef();
        if (depth > DEEP) return unknown;
        if (d == null) return v.isAddress() ? List.of(new Val(e, word(v.getAddress(), v.getSize()))) : unknown;
        Varnode a = d.getInput(0), b = d.getNumInputs() > 1 ? d.getInput(1) : null;
        switch (d.getOpcode()) {
            case PcodeOp.COPY, PcodeOp.CAST, PcodeOp.INT_SEXT -> {
                return value(a, e, depth + 1);
            }
            case PcodeOp.INT_ZEXT -> {
                return widened(value(a, e, depth + 1), a.getSize());
            }
            case PcodeOp.INT_AND -> {
                return low(d) ? widened(value(a, e, depth + 1), 4) : unknown;
            }
            case PcodeOp.SUBPIECE -> {
                return b.getOffset() == 0 && v.getSize() >= 4 ? value(a, e, depth + 1) : unknown;
            }
            case PcodeOp.INT_ADD, PcodeOp.PTRSUB -> {
                return both(a, b, e, depth, (x, y) -> sum(x.k + y.k, x.m + y.m, v.getSize()));
            }
            case PcodeOp.INT_SUB -> {
                return both(a, b, e, depth, (x, y) -> sum(x.k - y.k, x.m - y.m, v.getSize()));
            }
            case PcodeOp.INT_MULT -> {
                return both(a, b, e, depth, CallValues::times);
            }
            case PcodeOp.INT_LEFT -> {
                return both(a, b, e, depth, (x, y) -> y.m != 0 || y.k < 0 || y.k > 32 ? null : new Linear(x.k << y.k, x.m << y.k));
            }
            case PcodeOp.PTRADD -> {
                long each = d.getInput(2).getOffset();
                return both(a, b, e, depth, (x, y) -> new Linear(x.k + y.k * each, x.m + y.m * each));
            }
            case PcodeOp.LOAD -> {
                List<Val> out = new ArrayList<>();
                for (Val x : value(b, e, depth + 1)) {
                    out.add(new Val(x.env, x.v == null || x.v.m != 0 ? null : word(address(x.v.k), v.getSize())));
                }
                return out;
            }
            case PcodeOp.MULTIEQUAL -> {
                PcodeBlock at = d.getParent();
                Integer known = e.by.get(at);
                if (known != null) return value(d.getInput(known), e, depth + 1);
                List<Val> out = new ArrayList<>();
                for (int i = 0; i < d.getNumInputs() && out.size() < MANY; i++) {
                    Ranges w = e.when.and(along(at, i));
                    if (!w.isEmpty()) out.addAll(value(d.getInput(i), e.with(at, i, w), depth + 1));
                }
                return out;
            }
            default -> {
                return unknown;
            }
        }
    }

    /** A selector less a constant is, in 32 bits, one plus a big number. */
    private static Linear sum(long k, long m, int size) {
        return new Linear(size == 4 && m != 0 ? (int) k : k, m);
    }

    private static Linear times(Linear x, Linear y) {
        if (x.m != 0 && y.m != 0) return null;
        return x.m != 0 ? new Linear(x.k * y.k, x.m * y.k) : new Linear(x.k * y.k, y.m * x.k);
    }

    private List<Val> both(Varnode a, Varnode b, Env e, int depth, java.util.function.BinaryOperator<Linear> f) {
        List<Val> out = new ArrayList<>();
        for (Val x : value(a, e, depth + 1)) {
            if (x.v == null) {
                out.add(x);
                continue;
            }
            for (Val y : value(b, x.env, depth + 1)) {
                if (out.size() < MANY) out.add(new Val(y.env, y.v == null ? null : f.apply(x.v, y.v)));
            }
        }
        return out;
    }

    /** `of` with its upper bytes clear: a selector less a constant is what
     *  the sum says only where it isn't below zero. */
    private static List<Val> widened(List<Val> of, int size) {
        List<Val> out = new ArrayList<>();
        for (Val x : of) {
            if (x.v == null || x.v.m == 0 && x.v.k >= 0) {
                out.add(x);
            } else if (x.v.m == 0) {
                out.add(new Val(x.env, new Linear(size >= 8 ? x.v.k : x.v.k & (1L << 8 * size) - 1, 0)));
            } else {
                long k = size == 4 ? (int) x.v.k : x.v.k;
                Ranges from = x.v.m > 0 ? Ranges.of(Math.ceilDiv(-k, x.v.m), Long.MAX_VALUE) : Ranges.NONE;
                Ranges w = x.env.when.and(from);
                if (!w.isEmpty()) out.add(new Val(new Env(w, x.env.by), new Linear(k, x.v.m)));
            }
        }
        return out;
    }

    /** The word a pointer the program doesn't write holds (the GOT's). */
    private Linear word(Address at, int size) {
        MemoryBlock b = at == null ? null : p.getMemory().getBlock(at);
        if (b == null || !b.isInitialized() || size != 8 || b.isWrite() && !b.getName().endsWith("got")) return null;
        try {
            return new Linear(p.getMemory().getLong(at), 0);
        } catch (Exception e) {
            return null;
        }
    }

    private Address address(long v) {
        try {
            return p.getAddressFactory().getDefaultAddressSpace().getAddress(v);
        } catch (Exception e) {
            return null;
        }
    }
}
