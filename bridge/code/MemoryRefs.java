package bridge.code;

import java.util.*;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import com.google.gson.JsonArray;
import com.google.gson.JsonObject;

import bridge.Err;
import bridge.Json;
import bridge.Req;
import bridge.cmd.CCmds;
import bridge.cxx.Vtables;
import bridge.objc.Methods;
import bridge.program.Constants;
import bridge.program.Names;
import bridge.program.Prog;
import bridge.program.Resolve;
import bridge.program.Suggest;

import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressOverflowException;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.data.Array;
import ghidra.program.model.data.Composite;
import ghidra.program.model.data.DataType;
import ghidra.program.model.data.Undefined;
import ghidra.program.model.listing.Data;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Program;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.SourceType;
import ghidra.program.model.symbol.Symbol;

/** `xref to '*(g_pb + 0x7a8)'`: the reads and writes of memory reached
 *  through a global, as `dec` prints them, casts or not, offsets in bytes:
 *  `*(*(g + 0x10) + 4)` through a pointer in it, `g[3]`, and `g[$k]` or
 *  `*(&g + 0x168*$k + 0x280)`, that field of every element. `*($p + 0x280)`
 *  is that offset from any pointer. Answered from the functions' C
 *  (CIndex): those referring to the global, every one for `$p`. */
public final class MemoryRefs {
    /** What an expression is: an address, as Place's root and offset, plus
     *  `$k` times `scale`. `global`: the one it starts from; `direct`: the
     *  root is its address, nothing loaded yet. */
    private record At(String root, long off, long scale, Address global, boolean direct) {
        /** How `a` reaches this, by its own pointer or one it may be; null
         *  when it doesn't. */
        Reach reachedBy(CCode.Access a) {
            Reach best = reachedBy(a, a.way());
            for (int i = 0; i < a.either().size() && (best == null || best.far); i++) {
                Reach x = reachedBy(a, a.either().get(i));
                if (x != null && (best == null || !x.far)) best = x;
            }
            return best;
        }

        private Reach reachedBy(CCode.Access a, CCode.Way w) {
            boolean absolute = w.target() != CCode.NONE;
            if (absolute != direct) return null; // `$p` too: a global's own memory has its name to ask by
            if (root.equals(ANY) ? w.stack() || absolute : !direct && !w.base().equals(root)) return null;
            int size = Math.max(1, a.size());
            long d = direct ? global.getOffset() + off - w.target() - w.off() : off - w.off(); // how far into the access
            Span s = w.span();
            if (scale != 0) {
                if (s != null) { // steps of both meet, if they do, at their divisor's
                    return Math.floorMod(d - s.from(), Math.max(1, Place.gcd(scale, s.step()))) < size ? Reach.first(w) : null;
                }
                long each = Math.abs(scale), in = Math.floorMod(d, each), k = (in - d) / each * Long.signum(scale);
                return in < size && k >= 0 ? new Reach(w, each == 1 ? null : k, false, false) : null;
            }
            if (s == null) return d >= 0 && d < size ? Reach.first(w) : null;
            if (d >= s.from() && d < s.from() + size || d >= 0 && d < size && s.last(0, 1) != null) return Reach.first(w);
            Long n = s.last(d, size);
            if (n == null) return null;
            long k = s.step() <= 1 ? 0 : (n - s.from()) / s.step();
            boolean open = n > s.from() ? s.hi() == Span.MOST : s.lo() == Span.LEAST;
            return new Reach(w, k == 0 ? null : s.hi() == s.from() ? -k : k, !direct || open, true);
        }

        /** The pointer held there. */
        At held(Program p) {
            String at = direct ? Names.locOf(p, global.add(off)) : root + Place.offset(off);
            return new At("*(" + at + ")", 0, 0, global, false);
        }
    }

    /** By what pointer an access reaches it, and which element that is;
     *  `far`: not the first its index has, so only if that goes so far:
     *  `tab[i & 0x1f]` is all of 32, but `p[i & 0x1f]` hardly what is asked.
     *  `later`: by another value of the index than its first. */
    private record Reach(CCode.Way way, Long k, boolean far, boolean later) {
        static Reach first(CCode.Way w) {
            return new Reach(w, null, false, false);
        }

        /** What its index may lead to by its bits alone: `at`, which is in
         *  another object than it starts from, and not right beside that
         *  (`tab[c - 'a']` starts in the one before `tab`). */
        boolean leaves(Program p, At at) {
            if (!later || !at.direct) return false;
            Address to = moved(at.global, at.off), from = at.global.getNewAddress(way.target());
            AddressSet own = object(p, from), other = object(p, to);
            return own != null && !own.contains(to) && (other == null || !beside(other).contains(moved(from, way.off())));
        }
    }

    private static final Pattern TOKEN = Pattern.compile(
        "\\s*(0[xX][0-9a-fA-F]+|\\d+|\\$[pk]|[A-Za-z_~][\\w$~@.]*(?:::[\\w$~@.<>]+)*|[-+*&()\\[\\]])");
    private static final Pattern CAST = Pattern.compile("\\(\\s*(?:const\\s+)?[A-Za-z_][\\w:<>, ]*?\\s*(?:\\*\\s*)*\\)");
    private static final String ANY = "$p";
    /** An object without a name after it is taken to end this far on. */
    private static final long MOST = 0x10000;
    /** Of so many functions an address's references wait for the C. */
    private static final int FEW = 40;

    private final Program p;
    private final String source;
    private final List<String> tokens = new ArrayList<>();
    private int i;

    private MemoryRefs(Program p, String source) {
        this.p = p;
        this.source = source;
    }

    /** `t` is written as an access: `*(…)` or `g[…]`. */
    public static boolean wanted(String t) {
        String s = t == null ? "" : t.trim();
        return s.startsWith("*") || s.endsWith("]") && s.indexOf('[') > 0 && Methods.parse(s) == null;
    }

    public static JsonArray refs(Req r, String target) throws Exception {
        Program p = r.p;
        MemoryRefs m = new MemoryRefs(p, target.trim());
        At at = m.parse();
        return refs(r, at, at.global == null ? CIndex.functions(r) : users(r, at.direct ? around(p, at.global, at.off) : holding(p, at.global)));
    }

    private static JsonArray refs(Req r, At at, Collection<Function> in) throws Exception {
        Program p = r.p;
        JsonArray rows = new JsonArray();
        int[] indexed = {0};
        boolean all = r.bool("all", false);
        r.programs.c(p).each(r, in, CCmds.secs(r), false, (f, c) -> {
            for (CCode.Access a : c.accesses) {
                Reach by = at.reachedBy(a);
                if (by == null) continue;
                if (!all && (by.far || by.leaves(p, at))) {
                    indexed[0]++;
                    continue;
                }
                Address from = c.code(p, a.at());
                JsonObject row = Json.obj("from", from, "function", Names.qn(f), "loc", Names.locOf(p, from), "kind",
                    a.kind().equals("load") ? "read" : "write", "size", a.size(), "line", a.line() == 0 ? null : a.line(), "expr", by.way.expr(), "k", by.k,
                    "call", a.calledBy(), "unused", a.unused(), "field", a.field(), "element", a.element() == 0 ? null : a.element(), "value", a.value(), "use", a.use(), "cond", a.cond());
                rows.add(row);
                r.programs.c(p).used(r, f);
            }
            return true;
        });
        if (indexed[0] > 0) {
            r.notes.add(indexed[0] + " more " + (indexed[0] == 1 ? "access" : "accesses") + " may reach it through an index: --all lists "
                + (indexed[0] == 1 ? "it" : "them"));
        }
        return rows;
    }

    /** What reads or writes the part of a table or a structure at `a` by an
     *  index or from another part, in functions with no reference to `a`:
     *  `had` has those that do. Of many, only how to ask. */
    public static JsonArray unreferred(Req r, Address a, Set<Function> had) throws Exception {
        Program p = r.p;
        JsonArray none = new JsonArray();
        if (!p.getMemory().contains(a) || p.getListing().getCodeUnitContaining(a) instanceof Instruction) return none;
        AddressSet object = object(p, a);
        if (object == null || object.getNumAddresses() <= p.getDefaultPointerSize() || Vtables.of(p).around(a) != null) return none;
        List<Function> in = users(r, beside(object)).stream().filter(f -> !had.contains(f)).toList();
        String loc = Names.locOf(p, a);
        if (in.size() <= FEW) return refs(r, new At(loc, 0, 0, a, true), in);
        r.notes.add(in.size() + " functions use other parts of it: `gd xref to '*(&" + loc.replace("+", " + ") + ")'` reads their C for what an index leads here");
        return none;
    }

    /** The global `a`, or what it is part of. */
    private static AddressSet holding(Program p, Address a) {
        Data d = p.getListing().getDefinedDataContaining(a);
        return d == null ? new AddressSet(a) : new AddressSet(d.getMinAddress(), d.getMaxAddress());
    }

    /** What code that reaches `off` past the global `a` may refer to: any
     *  part of the object there; its end, where a loop down starts, and an
     *  element beside it (`last[i + 1]`, a field of the one past the end). */
    private static AddressSet around(Program p, Address a, long off) {
        Address at = moved(a, off);
        AddressSet object = object(p, at);
        return object == null ? holding(p, at) : beside(object);
    }

    private static AddressSet beside(AddressSet object) {
        long by = Math.min(Place.BESIDE, object.getNumAddresses());
        return new AddressSet(moved(object.getMinAddress(), -by), moved(object.getMaxAddress(), by + 1));
    }

    /** The array or the structure `at` is in; of one without a type its
     *  neighbours' names tell the size. Null for any other data. */
    private static AddressSet object(Program p, Address at) {
        Data d = p.getListing().getDefinedDataContaining(at);
        if (d != null && !Undefined.isUndefined(d.getDataType())) {
            DataType t = Place.base(d.getDataType());
            return t instanceof Array || t instanceof Composite ? new AddressSet(d.getMinAddress(), d.getMaxAddress()) : null;
        }
        Address lo = moved(at, -MOST), hi = moved(at, MOST), before = named(p, lo, at, false), after = named(p, moved(at, 1), hi, true);
        return new AddressSet(before != null ? before : lo, after != null ? moved(after, -1) : hi);
    }

    /** `a` moved `by`, as far as its space goes. */
    private static Address moved(Address a, long by) {
        try {
            return a.addNoWrap(by);
        } catch (AddressOverflowException e) {
            return by < 0 ? a.getAddressSpace().getMinAddress() : a.getAddressSpace().getMaxAddress();
        }
    }

    /** The first address in [lo, hi], or the last, with a name that is more
     *  than Ghidra's own label. */
    private static Address named(Program p, Address lo, Address hi, boolean first) {
        for (Symbol s : p.getSymbolTable().getPrimarySymbolIterator(new AddressSet(lo, hi), first)) {
            if (s.getSource() != SourceType.DEFAULT) return s.getAddress();
        }
        return null;
    }

    /** The functions that refer to `of`; to a part of it where no memory
     *  is, Ghidra has no reference. */
    private static Collection<Function> users(Req r, AddressSet of) throws Exception {
        Program p = r.p;
        TreeMap<Address, Function> out = new TreeMap<>();
        for (var it = p.getReferenceManager().getReferenceDestinationIterator(of, true); it.hasNext(); ) {
            r.checkCancelled();
            for (Reference ref : p.getReferenceManager().getReferencesTo(it.next())) {
                Function f = Prog.containing(p, ref.getFromAddress());
                if (f != null && CIndex.hasC(f)) out.put(f.getEntryPoint(), f);
            }
        }
        if (!p.getMemory().contains(of)) {
            Constants.Want any = new Constants.Want(of.getMinAddress().getOffset(), p.getDefaultPointerSize(), of.getNumAddresses() - 1);
            Constants.find(p, any, Set.of("built", "address", "operand", "displacement"), r.m, hit -> {
                Function f = Prog.containing(p, hit.in().getMinAddress());
                if (f != null && CIndex.hasC(f)) out.put(f.getEntryPoint(), f);
                return true;
            });
        }
        return out.values();
    }

    // ── C as dec prints it ─────────────────────────────────────────────────

    private At parse() {
        String s = source;
        // Casts change no address: `*(uint *)(g + 8)`. One is a type's name
        // and stars in parentheses with an operand after them.
        for (Matcher m = CAST.matcher(s); m.find(); ) {
            String in = m.group();
            boolean type = in.contains("*") || in.matches("\\(\\s*(?:u?long|u?int|u?short|u?char|undefined\\d*|byte|code|s?size_t|u?int\\d+_t)\\s*\\)");
            if (!type || !s.substring(m.end()).matches("(?s)\\s*[\\w$(*&].*") || in.matches("(?s)\\(\\s*\\w+\\s*\\*\\s*\\w.*")) continue;
            s = s.substring(0, m.start()) + s.substring(m.end());
            m = CAST.matcher(s);
        }
        Matcher t = TOKEN.matcher(s);
        int end = 0;
        while (end < s.length() && t.find(end) && t.start() == end) {
            tokens.add(t.group(1));
            end = t.end();
        }
        if (!s.substring(end).isBlank()) throw bad();
        At at;
        if (eat("*")) at = unary();
        else at = element(tokens.isEmpty() ? null : tokens.get(i++));
        if (i != tokens.size()) throw bad();
        if (at.root.equals(ANY) && at.scale != 0) throw bad();
        return at;
    }

    private Err bad() {
        return Err.badArgs("'" + source + "' is no memory access gd reads").hint("write one as dec prints it: '*(g + 0x7a8)', '*(*(g + 0x10) + 4)', "
            + "'g[3]', 'g[$k]', '*(&g + 0x168*$k + 0x280)', '*($p + 0x280)'");
    }

    private boolean eat(String t) {
        if (i >= tokens.size() || !tokens.get(i).equals(t)) return false;
        i++;
        return true;
    }

    private void need(String t) {
        if (!eat(t)) throw bad();
    }

    /** A value: a sum of one pointer, numbers, and `$k` times one. */
    private At sum() {
        At base = null;
        long off = 0, scale = 0;
        for (int sign = eat("-") ? -1 : 1; ; ) {
            if (i >= tokens.size()) throw bad();
            String t = tokens.get(i);
            Long n = number(t);
            if (n != null || t.equals("$k")) {
                i++;
                long by = n == null ? 1 : n;
                boolean k = n == null;
                while (eat("*")) {
                    String x = i < tokens.size() ? tokens.get(i++) : "";
                    if (x.equals("$k") && !k) k = true;
                    else if (number(x) != null) by *= number(x);
                    else throw bad();
                }
                if (k) scale += sign * by;
                else off += sign * by;
            } else {
                if (base != null || sign < 0) throw bad();
                base = unary();
            }
            if (eat("+")) sign = 1;
            else if (eat("-")) sign = -1;
            else break;
        }
        if (base == null) {
            Address a = p.getAddressFactory().getDefaultAddressSpace().getAddress(off);
            if (!p.getMemory().contains(a)) throw bad();
            base = address(a);
            off = 0;
        }
        if (scale != 0 && base.scale != 0) throw bad();
        return new At(base.root, base.off + off, scale != 0 ? scale : base.scale, base.global, base.direct);
    }

    /** The pointer held at `at`: one place's, not any element's, nor one
     *  at an offset from any pointer. */
    private At held(At at) {
        if (at.scale != 0 || at.root.equals(ANY)) throw bad();
        return at.held(p);
    }

    private At unary() {
        if (eat("(")) {
            At v = sum();
            need(")");
            return v;
        }
        if (eat("*")) return held(unary());
        if (eat("&")) {
            if (i + 1 < tokens.size() && tokens.get(i + 1).equals("[")) return element(tokens.get(i++));
            return address(global(i < tokens.size() ? tokens.get(i++) : null));
        }
        String name = i < tokens.size() ? tokens.get(i++) : null;
        if (ANY.equals(name)) return new At(ANY, 0, 0, null, false);
        if (i < tokens.size() && tokens.get(i).equals("[")) return held(element(name));
        Address a = global(name);
        return isAddress(a) ? address(a) : address(a).held(p);
    }

    /** `NAME[N]`'s address: N elements into the array NAME is, or from the
     *  pointer it holds. */
    private At element(String name) {
        if (name == null || !eat("[")) throw bad();
        Address a = global(name);
        long n = 0, k = 0;
        while (true) {
            String t = i < tokens.size() ? tokens.get(i++) : "";
            long by = 1;
            boolean index = t.equals("$k");
            if (!index) by = number(t) == null ? fail() : number(t);
            while (eat("*")) {
                String x = i < tokens.size() ? tokens.get(i++) : "";
                if (x.equals("$k")) index = true;
                else if (number(x) != null) by *= number(x);
                else throw bad();
            }
            if (index) k += by;
            else n += by;
            if (!eat("+")) break;
        }
        need("]");
        Data d = p.getListing().getDefinedDataAt(a);
        DataType t = d == null ? null : Place.base(d.getDataType());
        long each = 1;
        At from = address(a);
        if (t instanceof Array x) {
            each = x.getElementLength();
        } else if (t instanceof ghidra.program.model.data.Pointer x) {
            from = from.held(p);
            each = x.getDataType() == null ? 1 : Math.max(1, x.getDataType().getLength());
        } else if (t != null) {
            each = Math.max(1, t.getLength());
        }
        return new At(from.root, from.off + n * each, k * each, from.global, from.direct);
    }

    private long fail() {
        throw bad();
    }

    /** What a global names is an address by itself (an array, a structure,
     *  a function), not a pointer it holds. */
    private boolean isAddress(Address a) {
        if (p.getFunctionManager().getFunctionAt(a) != null) return true;
        Data d = p.getListing().getDefinedDataAt(a);
        DataType t = d == null ? null : Place.base(d.getDataType());
        return t instanceof Array || t instanceof Composite;
    }

    private Address global(String name) {
        if (name == null || number(name) != null && !name.startsWith("0x")) throw bad();
        Address a = Resolve.target(p, name);
        if (a == null) throw Err.notFound("nothing named '" + name + "'").hint(Suggest.symbols(p, name));
        if (!p.getMemory().contains(a)) throw Resolve.notInMemory(p, a);
        return a;
    }

    private At address(Address a) {
        return new At(Names.locOf(p, a), 0, 0, a, true);
    }

    private static Long number(String t) {
        try {
            return t.startsWith("0x") || t.startsWith("0X") ? Long.valueOf(Long.parseUnsignedLong(t.substring(2), 16)) : Long.valueOf(t);
        } catch (NumberFormatException e) {
            return null;
        }
    }
}
