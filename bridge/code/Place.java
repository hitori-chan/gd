package bridge.code;

import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

import bridge.program.Bytes;
import bridge.program.Names;
import bridge.program.Registers;

import ghidra.program.model.address.Address;
import ghidra.program.model.data.Array;
import ghidra.program.model.data.Composite;
import ghidra.program.model.data.DataType;
import ghidra.program.model.data.DataTypeComponent;
import ghidra.program.model.data.TypeDef;
import ghidra.program.model.lang.Register;
import ghidra.program.model.listing.Data;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.pcode.HighGlobal;
import ghidra.program.model.pcode.HighParam;
import ghidra.program.model.pcode.HighSymbol;
import ghidra.program.model.pcode.HighVariable;
import ghidra.program.model.pcode.PcodeOp;
import ghidra.program.model.pcode.Varnode;
import ghidra.program.model.symbol.Symbol;
import ghidra.program.model.symbol.SymbolType;

/** What a value of the decompiled function is, as an address: the `root`
 *  it starts at (`this`, a global's name, `*(this+0x15f8)` for a pointer
 *  loaded from there, `ret:F`), a byte offset, and one variable index.
 *  Followed through the assignments in between, each to the value it had:
 *  two variables holding one pointer have one root.
 *
 *  A pointer a loop moves on is where it started, plus `$k` steps, or less.
 *
 *  `var`: the first variable the C names on the way; `known`: it rests on
 *  parameters, constants and globals alone, so a caller can say what it
 *  is; `target`: the program's address it is, when it is one; `stack`: it
 *  is in the function's own frame. `span`: with an index, how far from
 *  `off` it may lead. */
public record Place(String root, String var, long off, String index, long scale, Span span, boolean known, Address target,
        boolean stack) {
    static final int UP = 1, DOWN = 2;
    /** How far beside a table its code may refer: `table[c - 'a']` with 16
     *  bytes to an element, 0x610 before it. */
    static final long BESIDE = 0x800;
    /** Pointers through pointers told apart: `*(*(*(a+1)+2)+3)`. */
    private static final int DEEPEST = 5;
    private static final int STEPS = 48;

    /** `root+0x10+i*8`. */
    String expr() {
        return expr(root, off, index, scale);
    }

    static String expr(String root, long off, String index, long scale) {
        return root + offset(off) + (index == null ? "" : more(index, scale));
    }

    /** `+0x10`, `-0x8`, nothing for 0. */
    static String offset(long off) {
        return off == 0 ? "" : off < 0 ? "-" + Bytes.hex(-off) : "+" + Bytes.hex(off);
    }

    static Place of(Program p, Varnode v) {
        return new Trace(p, null).of(v, 0);
    }

    /** `of`, and into `others` what else it may be: of a variable set to one
     *  of several pointers, each of them. */
    static Place of(Program p, Varnode v, List<Place> others) {
        return new Trace(p, others).of(v, 0);
    }

    /** One way from a value back to its root, and what it adds on it. */
    private static final class Trace {
        private static final String[] STEPS_OF = {"$k", "$j", "$i"};

        final Program p;
        final List<Place> others;
        long off, scale;
        String index, var;
        Span span;
        boolean known = true;
        int loops;

        Trace(Program p, List<Place> others) {
            this.p = p;
            this.others = others;
        }

        Trace(Trace t, long more) {
            this(t.p, null);
            off = t.off + more;
            scale = t.scale;
            span = t.span;
            index = t.index;
            var = t.var;
            loops = t.loops;
        }

        Place at(String root, boolean known, Address target) {
            return new Place(root, var, off, index, scale, span, known, target, false);
        }

        /** Plus `i * by`, which leads `s` far. */
        void plus(String i, long by, Span s) {
            span = span == null ? s : span.plus(s);
            index = index == null ? i : "(" + (scale < 0 ? more(index, scale) : times(index, scale)) + more(i, by) + ")";
            scale = index == i ? by : 1;
        }

        /** Plus the steps of a loop that moves a pointer. */
        void plus(Merge m) {
            plus(STEPS_OF[loops++], m.goes() == DOWN ? -m.step() : m.step(), Span.turns(m));
        }

        /** Plus the index `t` times `each`, to `of`. One that is one of a few
         *  numbers (`if (big) i = 0x1b34; else i = 0xb34;`) is each, also
         *  without a jump: `-(uint)(big) & 3`. */
        void plus(Term t, long each, Varnode of) {
            Merge m = Merge.of(t.of);
            long[] few = m == null ? either(t.of) : m.step() == 0 && m.from().stream().allMatch(s -> s.v().isConstant())
                ? m.from().stream().mapToLong(s -> signed(s.v()) + s.off()).toArray() : null;
            if (few != null && others != null) {
                for (long n : few) {
                    Trace x = new Trace(this, n * t.times * each);
                    x.known = false;
                    others.add(x.of(of, DEEPEST));
                }
            }
            Span s = few != null ? Span.choice(few).times(t.times) : Span.of(t.all).plus(Span.one(-t.plus));
            plus(text(p, t.of), t.times * each, s.times(each));
        }

        Place of(Varnode v, int depth) {
            Place named = null; // as far as the first variable
            for (int i = 0; i < STEPS && v != null; i++) {
                if (v.isConstant()) {
                    Address at = address(p, v.getOffset() + off);
                    Address by = at == null ? null : p.getMemory().contains(at) ? at : index == null ? null : beside(p, at);
                    String root = by != null ? Names.locOf(p, by) : number(v.getOffset() + off, v.getSize());
                    off = by != null ? at.subtract(by) : 0;
                    return at(root, known, by);
                }
                if (isGlobal(p, v)) { // the pointer a global holds
                    return at("*(" + Names.locOf(p, v.getAddress()) + ")", known, null);
                }
                String n = name(v);
                PcodeOp d = v.getDef();
                if (d == null) {
                    if (n != null && n.equals(var)) var = null;
                    return at(n != null ? n : "?", known && v.getHigh() instanceof HighParam, null);
                }
                if (n != null && named == null) {
                    var = null;
                    named = at(n, false, null);
                    var = n;
                }
                int op = d.getOpcode();
                Varnode a = d.getInput(0), b = d.getNumInputs() > 1 ? d.getInput(1) : null;
                if (op == PcodeOp.CAST || op == PcodeOp.COPY) {
                    v = a;
                } else if (op == PcodeOp.PTRSUB && b.isConstant()) {
                    if (isFrame(a)) return local(a.getHigh(), signed(b));
                    off += signed(b);
                    v = a;
                } else if (op == PcodeOp.INT_ADD && b.isConstant() && points(a) == 0 && (inMemory(p, b) || beside(p, address(p, b.getOffset())) != null)) {
                    Term t = Term.of(a); // `i*8 + 0x20001000`: a table at an address
                    if (t.of != null) plus(t, 1, b);
                    off += t.plus;
                    known = false;
                    v = b;
                } else if (op == PcodeOp.INT_ADD && b.isConstant()) {
                    off += signed(b);
                    v = a;
                } else if (op == PcodeOp.INT_ADD && a.isConstant()) {
                    off += signed(a);
                    v = b;
                } else if (op == PcodeOp.INT_SUB && b.isConstant()) {
                    off -= signed(b);
                    v = a;
                } else if (op == PcodeOp.INT_SUB && under(a, b)) { // `p - (p & 3)`, MIPS's unaligned halves: at p
                    v = a;
                } else if (op == PcodeOp.PTRADD && d.getInput(2).isConstant() || op == PcodeOp.INT_ADD) {
                    // an array's element: the pointer, and `i*0x168 + 8`
                    long each = op == PcodeOp.PTRADD ? d.getInput(2).getOffset() : 1;
                    boolean second = op == PcodeOp.INT_ADD && points(b) > points(a);
                    Term t = Term.of(second ? a : b);
                    off += t.plus * each;
                    if (t.of != null) {
                        plus(t, each, second ? b : a);
                        known &= t.of.getDef() == null && t.of.getHigh() instanceof HighParam;
                    }
                    v = second ? b : a;
                } else if (op == PcodeOp.LOAD && depth < DEEPEST) {
                    Place in = new Trace(p, null).of(d.getInput(1), depth + 1);
                    return at("*(" + in.expr() + ")", known && in.known, null);
                } else if (op == PcodeOp.CALL || op == PcodeOp.CALLIND) {
                    return at("ret:" + callee(p, d), false, null);
                } else {
                    Merge m = op == PcodeOp.MULTIEQUAL ? Merge.of(v) : null;
                    if (m != null) m = m.pointers();
                    if (m != null && m.from().size() == 1 && loops < STEPS_OF.length) { // a loop's pointer
                        if (m.step() != 0) plus(m);
                        known = false;
                        v = enter(m.from().get(0));
                        continue;
                    }
                    // a choice, arithmetic: the variable the C names, else its text
                    if (named == null) {
                        String as = text(p, v);
                        var = null;
                        named = at(as, false, null);
                    }
                    if (m != null && others != null) {
                        for (Merge.Start s : m.from()) {
                            Trace t = new Trace(this, 0);
                            t.known = false;
                            if (m.step() != 0 && t.loops < STEPS_OF.length) t.plus(m);
                            others.add(t.of(t.enter(s), DEEPEST));
                        }
                    }
                    return named;
                }
            }
            return named != null ? named : at("?", false, null);
        }

        /** Go on at what a merge starts as: `i*0x38 + 0x1260c0` is a table
         *  there. */
        private Varnode enter(Merge.Start s) {
            if (s.v().isConstant() || points(s.v()) != 0 || !inMemory(p, s.off())) {
                off += s.off();
                return s.v();
            }
            Varnode table = new Varnode(p.getAddressFactory().getConstantSpace().getAddress(s.off()), p.getDefaultPointerSize());
            Term t = Term.of(s.v());
            if (t.of != null) plus(t, 1, table);
            off += t.plus;
            return table;
        }

        /** The place at `at` from the entry's stack pointer: `local_38+0x8`. */
        private Place local(HighVariable sp, long at) {
            String root = "stack";
            off += at;
            if (sp != null) {
                for (var it = sp.getHighFunction().getLocalSymbolMap().getSymbols(); it.hasNext(); ) {
                    HighSymbol s = it.next();
                    if (s.getStorage() == null || !s.getStorage().isStackStorage()) continue;
                    long in = off - s.getStorage().getStackOffset();
                    if (in < 0 || in >= Math.max(1, s.getSize())) continue;
                    root = s.getName();
                    off = in;
                    break;
                }
            }
            return new Place(root, var, off, index, scale, span, false, null, true);
        }
    }

    /** `rest` is what of `v` is past a multiple of 2, 4, 8 or 16. */
    private static boolean under(Varnode v, Varnode rest) {
        PcodeOp d = plain(rest).getDef();
        if (d == null || d.getOpcode() != PcodeOp.INT_AND || !d.getInput(1).isConstant()) return false;
        long mask = d.getInput(1).getOffset();
        return (mask == 1 || mask == 3 || mask == 7 || mask == 15) && plain(d.getInput(0)).equals(plain(v));
    }

    private static Varnode plain(Varnode v) {
        for (PcodeOp d = v.getDef(); d != null && (d.getOpcode() == PcodeOp.COPY || d.getOpcode() == PcodeOp.CAST); d = v.getDef()) v = d.getInput(0);
        return v;
    }

    /** The stack pointer as the function was entered. */
    static boolean isFrame(Varnode v) {
        return v.isRegister() && v.isInput() && !(v.getHigh() instanceof HighParam);
    }

    static long gcd(long a, long b) {
        for (a = Math.abs(a), b = Math.abs(b); b != 0; ) {
            long t = a % b;
            a = b;
            b = t;
        }
        return a;
    }

    /** The two numbers a value is that a condition makes, and nothing else:
     *  `(ulong)(x == 0) * 8 + 4`. Null for any other. */
    private static long[] either(Varnode v) {
        Varnode[] by = {null};
        Long no = with(v, by, 0, 0), yes = no == null || by[0] == null ? null : with(v, by, 1, 0);
        return yes == null || yes.equals(no) ? null : new long[] {Registers.signed(no, v.getSize()), Registers.signed(yes, v.getSize())};
    }

    /** `v` where the one condition it goes by, `by`, is `bit`. */
    private static Long with(Varnode v, Varnode[] by, long bit, int depth) {
        if (v.isConstant()) return v.getOffset();
        PcodeOp d = v.getDef();
        if (d == null || depth > 8) return null;
        if (isCondition(d)) {
            if (by[0] == null) by[0] = v;
            return by[0] == v ? bit : null;
        }
        boolean same = d.getOpcode() == PcodeOp.CAST;
        if (!same && (d.getNumInputs() > 2 || !SUMS.contains(d.getOpcode()))) return null;
        Long a = with(d.getInput(0), by, bit, depth + 1), b = d.getNumInputs() < 2 ? Long.valueOf(0) : with(d.getInput(1), by, bit, depth + 1);
        return a == null || b == null ? null : same ? a : Registers.compute(d, a, b);
    }

    static boolean isCondition(PcodeOp d) {
        return CONDITIONS.containsKey(d.getOpcode());
    }

    private static final Set<Integer> SUMS = Set.of(PcodeOp.COPY, PcodeOp.INT_ZEXT, PcodeOp.INT_SEXT, PcodeOp.SUBPIECE, PcodeOp.INT_ADD,
        PcodeOp.INT_SUB, PcodeOp.INT_MULT, PcodeOp.INT_AND, PcodeOp.INT_OR, PcodeOp.INT_XOR, PcodeOp.INT_LEFT, PcodeOp.INT_RIGHT,
        PcodeOp.INT_2COMP, PcodeOp.INT_NEGATE);
    /** What is true or not, as C has it. */
    private static final Map<Integer, String> CONDITIONS = Map.ofEntries(Map.entry(PcodeOp.INT_EQUAL, "=="), Map.entry(PcodeOp.INT_NOTEQUAL, "!="),
        Map.entry(PcodeOp.INT_LESS, "<"), Map.entry(PcodeOp.INT_SLESS, "<"), Map.entry(PcodeOp.INT_LESSEQUAL, "<="),
        Map.entry(PcodeOp.INT_SLESSEQUAL, "<="), Map.entry(PcodeOp.FLOAT_EQUAL, "=="), Map.entry(PcodeOp.FLOAT_NOTEQUAL, "!="),
        Map.entry(PcodeOp.FLOAT_LESS, "<"), Map.entry(PcodeOp.FLOAT_LESSEQUAL, "<="), Map.entry(PcodeOp.BOOL_AND, "&&"),
        Map.entry(PcodeOp.BOOL_OR, "||"));

    /** A number the C may not show as one: x86's string instructions step by
     *  `DF * -2 + 1`, and DF is clear wherever a function begins or returns. */
    static Long fixed(Varnode v, int depth) {
        if (v.isConstant()) return signed(v);
        if (isDirection(v)) return 0L;
        PcodeOp d = v.getDef();
        if (d == null || depth > 6) return null;
        Long a = switch (d.getOpcode()) {
            case PcodeOp.INT_ZEXT, PcodeOp.INT_SEXT, PcodeOp.CAST, PcodeOp.COPY, PcodeOp.INT_MULT, PcodeOp.INT_ADD -> fixed(d.getInput(0), depth + 1);
            default -> null;
        };
        if (a == null || d.getNumInputs() < 2) return a;
        Long b = fixed(d.getInput(1), depth + 1);
        return b == null ? null : d.getOpcode() == PcodeOp.INT_ADD ? a + b : a * b;
    }

    private static boolean isDirection(Varnode v) {
        HighVariable h = v.getSize() != 1 ? null : v.getHigh();
        if (h == null) return false;
        Register df = h.getHighFunction().getLanguage().getRegister("DF"); // x86 alone has one
        return df != null && (df.getAddress().equals(v.getAddress()) || df.getAddress().equals(h.getRepresentative().getAddress()));
    }

    static int sign(long n) {
        return n > 0 ? UP : n < 0 ? DOWN : 0;
    }

    /** A constant's value: in a 32-bit program `p - 4` adds 0xfffffffc. */
    static long signed(Varnode c) {
        return Registers.signed(c.getOffset(), c.getSize());
    }

    /** How much `v` looks like the pointer of a sum: by its type, then as
     *  what an index isn't (a product, a shift, something widened). */
    static int points(Varnode v) {
        HighVariable h = v.getHigh();
        if (h != null && base(h.getDataType()) instanceof ghidra.program.model.data.Pointer) return 3;
        if (isAddressLike(v)) return 2;
        PcodeOp d = v.getDef();
        int op = d == null ? -1 : d.getOpcode();
        return switch (op) {
            case PcodeOp.INT_MULT, PcodeOp.INT_LEFT, PcodeOp.INT_RIGHT, PcodeOp.INT_SRIGHT, PcodeOp.INT_ZEXT, PcodeOp.INT_SEXT -> 0;
            default -> 1;
        };
    }

    /** Made by pointer arithmetic, whatever its type says. */
    private static boolean isAddressLike(Varnode v) {
        PcodeOp d = v.getDef();
        return d != null && (d.getOpcode() == PcodeOp.PTRSUB || d.getOpcode() == PcodeOp.PTRADD);
    }

    /** `+i*8`, `-i*8`. */
    private static String more(String i, long by) {
        return by < 0 ? "-" + times(i, -by) : "+" + times(i, by);
    }

    private static String times(String i, long by) {
        return by == 1 ? i : i + "*" + (by < 10 ? String.valueOf(by) : Bytes.hex(by));
    }

    /** An index, `all`: `of * times + plus` (`of` null: a constant). */
    private record Term(Varnode all, Varnode of, long times, long plus) {
        static Term of(Varnode all) {
            Varnode v = all;
            long times = 1, plus = 0;
            for (int i = 0; i < 16; i++) {
                if (v.isConstant()) return new Term(all, null, 0, plus + signed(v) * times);
                PcodeOp d = v.getDef();
                if (d == null || (name(v) != null && !passes(d))) break;
                Varnode a = d.getInput(0), b = d.getNumInputs() > 1 ? d.getInput(1) : null;
                switch (d.getOpcode()) {
                    case PcodeOp.CAST, PcodeOp.COPY -> {}
                    case PcodeOp.INT_ZEXT, PcodeOp.INT_SEXT -> { // of a byte or two, a sum or a product may wrap
                        if (a.getSize() < 4 && isSum(plain(a).getDef())) return new Term(all, plain(a), times, plus);
                    }
                    case PcodeOp.INT_ADD, PcodeOp.INT_SUB -> {
                        if (!b.isConstant()) return new Term(all, v, times, plus);
                        plus += (d.getOpcode() == PcodeOp.INT_ADD ? signed(b) : -signed(b)) * times;
                    }
                    case PcodeOp.INT_MULT -> {
                        if (!b.isConstant()) return new Term(all, v, times, plus);
                        times *= signed(b);
                    }
                    case PcodeOp.INT_LEFT -> {
                        if (!b.isConstant() || b.getOffset() > 40) return new Term(all, v, times, plus);
                        times <<= b.getOffset();
                    }
                    case PcodeOp.INT_SRIGHT -> { // `(i << 0x20) >> 0x1b` is `(int)i * 0x20`
                        PcodeOp up = a.getDef();
                        if (!b.isConstant() || up == null || up.getOpcode() != PcodeOp.INT_LEFT || !up.getInput(1).isConstant()
                            || up.getInput(1).getOffset() != 32 || b.getOffset() > 32) return new Term(all, v, times, plus);
                        times <<= 32 - b.getOffset();
                        a = up.getInput(0);
                    }
                    default -> {
                        return new Term(all, v, times, plus);
                    }
                }
                v = a;
            }
            return new Term(all, v, times, plus);
        }

        private static boolean isSum(PcodeOp d) {
            int op = d == null ? -1 : d.getOpcode();
            return op == PcodeOp.INT_ADD || op == PcodeOp.INT_SUB || op == PcodeOp.INT_MULT || op == PcodeOp.INT_LEFT;
        }

        /** A named value that is another one by itself: go on to that. */
        private static boolean passes(PcodeOp d) {
            return d.getOpcode() == PcodeOp.CAST && name(d.getInput(0)) != null;
        }
    }

    /** Where in a global a value goes: also one that is the global's by its
     *  variable alone, as a write is the decompiler has put off; or null. */
    static Address written(Program p, Varnode v) {
        if (v == null || isGlobal(p, v)) return v == null ? null : v.getAddress();
        if (!v.isUnique() || !(v.getHigh() instanceof HighGlobal g) || g.getSymbol() == null) return null;
        Address a = g.getSymbol().getStorage().getMinAddress();
        return a == null || !a.isMemoryAddress() ? null : a.add(Math.max(0, g.getOffset())); // -1: all of it
    }

    static boolean isGlobal(Program p, Varnode v) {
        return v != null && v.isAddress() && v.getAddress().isMemoryAddress() && p.getMemory().contains(v.getAddress());
    }

    private static boolean inMemory(Program p, Varnode c) {
        return inMemory(p, c.getOffset());
    }

    private static boolean inMemory(Program p, long at) {
        Address a = at < 0x1000 && at >= 0 ? null : address(p, at);
        return a != null && p.getMemory().contains(a);
    }

    /** An index's code may name a place where no memory is, if its table is
     *  the first behind it (`table[c - 'a']`) or ends before it (a loop from
     *  the end): that table, or null. */
    private static Address beside(Program p, Address at) {
        if (at == null || at.getOffset() < BESIDE && at.getOffset() >= 0) return null;
        MemoryBlock after = null, before = null;
        for (MemoryBlock b : p.getMemory().getBlocks()) {
            if (!b.isLoaded() || !b.getStart().getAddressSpace().equals(at.getAddressSpace())) continue;
            long d = b.getStart().subtract(at), e = at.subtract(b.getEnd());
            if (d > 0 && d <= BESIDE) after = b;
            if (e > 0 && e <= BESIDE) before = b;
        }
        if (before == null || after != null && after.getStart().subtract(at) < at.subtract(before.getEnd())) {
            return after == null ? null : variable(p, after);
        }
        Symbol s = Names.nearestSymbol(p, before.getEnd());
        return s != null && before.contains(s.getAddress()) ? s.getAddress() : before.getStart();
    }

    /** The first of a block, but no function another file has. */
    private static Address variable(Program p, MemoryBlock b) {
        for (Symbol s : p.getSymbolTable().getPrimarySymbolIterator(b.getStart(), true)) {
            if (!b.contains(s.getAddress()) || s.getAddress().subtract(b.getStart()) > BESIDE) break;
            if (s.getSymbolType() != SymbolType.FUNCTION) return s.getAddress();
        }
        return b.getStart();
    }

    private static Address address(Program p, long at) {
        try {
            return p.getAddressFactory().getDefaultAddressSpace().getAddress(at);
        } catch (Exception e) {
            return null; // past the end of the space: a number
        }
    }

    /** The decompiler's name for a value (`this`, `param_1`, `puVar2`), or
     *  null when it has none. */
    static String name(Varnode v) {
        HighVariable h = v == null ? null : v.getHigh();
        if (h == null) return null;
        HighSymbol s = h.getSymbol();
        String n = s != null ? s.getName() : h.getName();
        if (n == null || n.equals("UNNAMED")) return null;
        // one in an array on the stack is a value of its own: `alStack_90[2]`
        return s != null && s.getDataType() instanceof Array t && h.getOffset() >= 0 && h.getOffset() % t.getElementLength() == 0
                && v.getSize() == t.getElementLength() ? n + "[" + h.getOffset() / t.getElementLength() + "]" : n;
    }

    private static String callee(Program p, PcodeOp call) {
        Varnode t = call.getInput(0);
        if (call.getOpcode() == PcodeOp.CALLIND || !t.isAddress()) return "indirect";
        String loc = Names.locOf(p, t.getAddress());
        return loc != null ? loc : t.getAddress().toString();
    }

    /** A constant as the C prints it: a digit, `0x2b`, `-1`. */
    static String number(long v, int size) {
        long s = size >= 8 ? v : (v << (64 - 8 * size)) >> (64 - 8 * size);
        if (s < 0 && s > -0x1000) return "-" + (s > -10 ? String.valueOf(-s) : Bytes.hex(-s));
        long u = size >= 8 ? v : v & ((1L << (8 * size)) - 1);
        return u >= 0 && u < 10 ? String.valueOf(u) : Bytes.hex(u);
    }

    /** A value as C, short: its name, a number, or its operation. */
    static String text(Program p, Varnode v) {
        return text(p, v, 0);
    }

    private static String text(Program p, Varnode v, int depth) {
        if (v == null) return "?";
        if (v.isConstant()) return number(v.getOffset(), v.getSize());
        if (name(v) != null && !isGlobal(p, v)) return name(v);
        if (isGlobal(p, v)) return Names.locOf(p, v.getAddress());
        PcodeOp d = v.getDef();
        if (d == null || depth > 3) return "?";
        String op = switch (d.getOpcode()) {
            case PcodeOp.INT_ADD, PcodeOp.PTRSUB -> "+";
            case PcodeOp.INT_SUB -> "-";
            case PcodeOp.INT_MULT -> "*";
            case PcodeOp.INT_DIV, PcodeOp.INT_SDIV -> "/";
            case PcodeOp.INT_REM, PcodeOp.INT_SREM -> "%";
            case PcodeOp.INT_AND -> "&";
            case PcodeOp.INT_OR -> "|";
            case PcodeOp.INT_XOR -> "^";
            case PcodeOp.INT_LEFT -> "<<";
            case PcodeOp.INT_RIGHT, PcodeOp.INT_SRIGHT -> ">>";
            default -> CONDITIONS.get(d.getOpcode());
        };
        if (op != null) return "(" + text(p, d.getInput(0), depth + 1) + op + text(p, d.getInput(1), depth + 1) + ")";
        return switch (d.getOpcode()) {
            case PcodeOp.CAST, PcodeOp.COPY, PcodeOp.INT_ZEXT, PcodeOp.INT_SEXT, PcodeOp.SUBPIECE -> text(p, d.getInput(0), depth + 1);
            case PcodeOp.LOAD -> "*(" + new Trace(p, null).of(d.getInput(1), DEEPEST - 1).expr() + ")";
            case PcodeOp.CALL, PcodeOp.CALLIND -> "ret:" + callee(p, d);
            case PcodeOp.INT_2COMP -> "-" + text(p, d.getInput(0), depth + 1);
            case PcodeOp.INT_NEGATE -> "~" + text(p, d.getInput(0), depth + 1);
            case PcodeOp.BOOL_NEGATE -> "!" + text(p, d.getInput(0), depth + 1);
            default -> "?";
        };
    }

    /** The constants `v` may be, when it is one or a choice between some
     *  (a variable set to 0x904 on one path and 0x905 on another); null
     *  when it may be anything else. */
    static List<String> constants(Varnode v) {
        Set<String> out = new LinkedHashSet<>();
        return constants(v, out, new LinkedHashSet<>()) && out.size() <= 8 ? new ArrayList<>(out) : null;
    }

    private static boolean constants(Varnode v, Set<String> out, Set<Varnode> seen) {
        if (!seen.add(v)) return true;
        if (v.isConstant()) return out.add(number(v.getOffset(), v.getSize())) || true;
        PcodeOp d = v.getDef();
        if (d == null || seen.size() > 32) return false;
        switch (d.getOpcode()) {
            case PcodeOp.COPY, PcodeOp.CAST -> {
                return constants(d.getInput(0), out, seen);
            }
            case PcodeOp.MULTIEQUAL -> {
                for (Varnode in : d.getInputs()) if (!constants(in, out, seen)) return false;
                return true;
            }
            default -> {
                return false;
            }
        }
    }

    // ── members ────────────────────────────────────────────────────────────

    /** The structure member the address `v` is, `Struct.member`, through
     *  nested ones (`Box.w.half.hi`); null when no type says one. */
    static String field(Varnode v) {
        List<String> parts = new ArrayList<>();
        for (int i = 0; i < 16 && v != null; i++) {
            PcodeOp d = v.getDef();
            if (d == null) return null;
            int op = d.getOpcode();
            if (op == PcodeOp.CAST || op == PcodeOp.COPY || op == PcodeOp.PTRADD) {
                if (!parts.isEmpty() || op == PcodeOp.COPY && name(v) != null) return null;
                v = d.getInput(0);
                continue;
            }
            if (op != PcodeOp.PTRSUB || !d.getInput(1).isConstant()) return null;
            Varnode in = d.getInput(0);
            HighVariable h = in.getHigh();
            DataType t = h == null ? null : pointee(h.getDataType());
            if (!(t instanceof Composite c)) return null;
            String m = member(c, d.getInput(1).getOffset());
            if (m == null) return null;
            parts.add(0, m);
            PcodeOp up = in.getDef();
            if (name(in) != null || up == null || up.getOpcode() != PcodeOp.PTRSUB || pointeeOf(up) == null) {
                return c.getName() + "." + String.join(".", parts);
            }
            v = in;
        }
        return null;
    }

    /** Which element from the pointer the member the address `v` is of is in,
     *  where that isn't the pointer's own: -1 for `p[-1].next`. It is in an
     *  array, or in a structure around the one pointed to, as the kernel's
     *  `container_of` goes, and then no such member. Else 0; also in an
     *  array the program's types have. */
    static long element(Varnode v) {
        boolean member = false;
        for (int i = 0; i < 16 && v != null && v.getDef() != null && !(member && name(v) != null); i++) {
            PcodeOp d = v.getDef();
            switch (d.getOpcode()) {
                case PcodeOp.CAST, PcodeOp.COPY -> { }
                case PcodeOp.PTRSUB -> member = true;
                case PcodeOp.PTRADD -> {
                    Varnode n = d.getInput(1);
                    if (member && n.isConstant() && n.getOffset() != 0 && !inArray(d.getInput(0))) return Registers.signed(n.getOffset(), n.getSize());
                }
                default -> {
                    return 0;
                }
            }
            v = d.getInput(0);
        }
        return 0;
    }

    /** `v` points to an element of a member or a variable that is an array. */
    private static boolean inArray(Varnode v) {
        for (int i = 0; i < 4 && v != null; i++) {
            PcodeOp d = v.getDef();
            HighVariable h = v.getHigh();
            if (h != null && pointee(h.getDataType()) instanceof Array) return true;
            if (d == null || d.getOpcode() != PcodeOp.CAST && d.getOpcode() != PcodeOp.PTRSUB) return false;
            if (d.getOpcode() == PcodeOp.PTRSUB) {
                Composite c = pointeeOf(d);
                DataTypeComponent m = c instanceof ghidra.program.model.data.Structure s ? s.getComponentContaining((int) d.getInput(1).getOffset()) : null;
                if (m != null) return base(m.getDataType()) instanceof Array;
            }
            v = d.getInput(0);
        }
        return false;
    }

    private static Composite pointeeOf(PcodeOp sub) {
        HighVariable h = sub.getInput(0).getHigh();
        return h != null && pointee(h.getDataType()) instanceof Composite c ? c : null;
    }

    private static DataType pointee(DataType t) {
        return base(t) instanceof ghidra.program.model.data.Pointer ptr ? base(ptr.getDataType()) : null;
    }

    /** `dt` without its typedefs. */
    static DataType base(DataType dt) {
        while (dt instanceof TypeDef t) dt = t.getBaseDataType();
        return dt;
    }

    private static String member(Composite c, long off) {
        if (off < 0 || off >= c.getLength()) return null;
        if (c instanceof ghidra.program.model.data.Structure s) {
            DataTypeComponent m = s.getComponentContaining((int) off);
            return m == null || m.getFieldName() == null ? null : m.getFieldName();
        }
        return c.getNumDefinedComponents() > 0 ? c.getDefinedComponents()[0].getFieldName() : null;
    }

    /** The member of a global structure at `at`, `Conn.state`, or null. */
    static String fieldAt(Program p, Address at) {
        Data d = p.getListing().getDefinedDataContaining(at);
        if (d == null) return null;
        DataType t = base(d.getDataType());
        long off = at.subtract(d.getMinAddress());
        String of = null;
        while (true) {
            if (t instanceof Array a) {
                if (a.getElementLength() <= 0) return null;
                off %= a.getElementLength();
                t = base(a.getDataType());
            } else if (t instanceof ghidra.program.model.data.Structure s) {
                DataTypeComponent m = s.getComponentContaining((int) off);
                if (m == null || m.getFieldName() == null) return null;
                of = (of == null ? s.getName() : of) + "." + m.getFieldName();
                off -= m.getOffset();
                t = base(m.getDataType());
            } else {
                return of;
            }
        }
    }
}
