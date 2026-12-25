package bridge.code;

import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Deque;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

import ghidra.program.model.pcode.PcodeOp;
import ghidra.program.model.pcode.Varnode;

/** What a variable set in several places is: each value it starts as, and
 *  `step`, what a loop moves it by (0: none does; 1: by any amount), UP,
 *  DOWN or both. */
record Merge(List<Merge.Start> from, long step, int goes) {
    /** A value a variable starts as, plus `off`. */
    record Start(Varnode v, long off) {}

    private static final int MOST = 4, LOOKED = 64, STEPS = 48;

    /** Null when `v` is no such variable, or starts as too many. One a
     *  loop moves starts as what comes into that loop, which an earlier
     *  one may have moved. */
    static Merge of(Varnode v) {
        Merge m = all(v);
        return m == null || m.from.size() > MOST ? null : m;
    }

    /** Also one that starts as many. */
    static Merge all(Varnode v) {
        if (v.getDef() == null || v.getDef().getOpcode() != PcodeOp.MULTIEQUAL) return null;
        Map<Varnode, Set<Varnode>> into = new HashMap<>();
        Merge all = through(v, null, into);
        Set<Varnode> loop = new HashSet<>(); // the merges `v` comes back to itself through
        Deque<Varnode> todo = new ArrayDeque<>(into.get(v));
        while (!todo.isEmpty()) {
            Varnode m = todo.pop();
            if (loop.add(m)) todo.addAll(into.get(m));
        }
        return loop.isEmpty() || loop.size() == into.size() ? all : through(v, loop, new HashMap<>());
    }

    /** Through the merges of `loop` alone (null: all); `into`: for each
     *  one, those it goes into. */
    private static Merge through(Varnode v, Set<Varnode> loop, Map<Varnode, Set<Varnode>> into) {
        into.put(v, new HashSet<>());
        Map<Varnode, Long> seen = new HashMap<>(); // each merge on the way, and how far on it is
        List<Start> from = new ArrayList<>();
        long step = 0;
        int goes = 0;
        record Way(Start at, Varnode to) {}
        Deque<Way> todo = new ArrayDeque<>(List.of(new Way(new Start(v, 0), null)));
        for (int n = 0; !todo.isEmpty(); n++) {
            if (n > LOOKED) return null;
            Way way = todo.pop();
            Start s = way.at, loose = null; // loose: past something added that varies,
            int added = 0; // which goes there
            PcodeOp d = s.v.getDef();
            for (int i = 0; i < STEPS && d != null; i++) {
                Varnode a = d.getInput(0), b = d.getNumInputs() > 1 ? d.getInput(1) : null;
                long by = 0;
                int op = d.getOpcode();
                Varnode varies = null;
                if (op == PcodeOp.CAST || op == PcodeOp.COPY) {
                    // the same value
                } else if (op == PcodeOp.PTRSUB && b.isConstant() && !Place.isFrame(a) || op == PcodeOp.INT_ADD && b.isConstant()) {
                    by = Place.signed(b);
                } else if (op == PcodeOp.INT_SUB && b.isConstant()) {
                    by = -Place.signed(b);
                } else if (op == PcodeOp.PTRADD && d.getInput(2).isConstant()) {
                    Long number = Place.fixed(b, 0);
                    if (number != null) by = number * d.getInput(2).getOffset();
                    else varies = b;
                } else if (op == PcodeOp.INT_ADD) {
                    boolean second = Place.points(b) > Place.points(a);
                    Long number = Place.fixed(second ? a : b, 0);
                    if (number != null) by = number;
                    else varies = second ? a : b;
                    if (second) a = b;
                } else {
                    break;
                }
                if (varies != null) {
                    if (loose == null) loose = s;
                    added |= Span.ways(varies);
                }
                s = new Start(a, s.off + by);
                d = a.getDef();
            }
            boolean merges = d != null && d.getOpcode() == PcodeOp.MULTIEQUAL && (loop == null || loop.contains(s.v));
            if (merges && (loose == null || seen.containsKey(s.v))) {
                if (way.to != null) into.computeIfAbsent(s.v, x -> new HashSet<>()).add(way.to);
                Long was = seen.putIfAbsent(s.v, s.off);
                if (was != null) {
                    step = loose != null ? 1 : Place.gcd(step, s.off - was);
                    goes |= added | Place.sign(s.off - was);
                } else for (Varnode in : d.getInputs()) todo.add(new Way(new Start(in, s.off), s.v));
                continue;
            }
            Start start = loose != null ? loose : s;
            if (!from.contains(start)) from.add(start);
        }
        return from.isEmpty() ? null : new Merge(from, step, goes);
    }

    /** Of a pointer: a null one isn't followed. */
    Merge pointers() {
        List<Start> some = from.stream().filter(s -> !s.v.isConstant() || s.v.getOffset() + s.off != 0).toList();
        return some.isEmpty() ? this : new Merge(some, step, goes);
    }
}
