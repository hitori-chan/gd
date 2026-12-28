package bridge.code;

import java.util.*;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;

import bridge.Err;
import bridge.Json;
import bridge.Req;
import bridge.cmd.CCmds;
import bridge.cxx.Calls;
import bridge.cxx.VirtualCalls;
import bridge.program.Names;
import bridge.program.Prog;

import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Program;
import ghidra.program.model.symbol.Reference;

/** `fn mem FUNC… [--depth N] [--via ACCESSOR]`: the memory a function
 *  reads and writes, and what it calls does, N calls deep, in the order
 *  the C states it, each callee's rows where it is called.
 *
 *  A callee's rows have the caller's argument put in for a parameter when
 *  it rests on the caller's own parameters, constants and globals: the
 *  `*(param_1+0x8114) = param_2` of `write(this->regs, 1)` reads
 *  `*(this+0x10)+0x8114 = 1`. Another argument's value isn't known: the
 *  parameter keeps the callee's name. A callee's `cond` starts with its
 *  call's. A call of an ACCESSOR is a row (`kind` call) and isn't
 *  followed; nor is one that doesn't return, or that goes back up. */
public final class RefTree {
    /** Rows in all: a deep tree repeats a helper's at every call. */
    private static final int MOST = 200_000;

    /** What a parameter is: an address's root and offset, or a value. */
    private record Put(String root, long off) {
        String text() {
            return root + Place.offset(off);
        }
    }

    private final Req r;
    private final Program p;
    private final CIndex index;
    private final int depth;
    private final Map<Long, String> via;
    private final JsonArray rows = new JsonArray();
    private final boolean named; // rows say whose they are
    private final Map<Address, CCode> read = new HashMap<>();
    /** Callees whose writes are missing here, and why. */
    private final Set<String> none = new LinkedHashSet<>();
    /** The calls through a pointer that no one function is known for. */
    private final Map<Function, Integer> blind = new LinkedHashMap<>();
    /** The calls taken to the only method here that a virtual one may reach. */
    private final Map<Address, Function> alone = new HashMap<>();
    private Calls.Reached reached;

    private RefTree(Req r, int depth, Map<Long, String> via, boolean named) {
        this.r = r;
        this.p = r.p;
        this.index = r.programs.c(r.p);
        this.depth = depth;
        this.via = via;
        this.named = named;
    }

    public static JsonObject refs(Req r) throws Exception {
        String[] targets = r.strs("targets"), accessors = r.strs("via");
        if (targets == null || targets.length == 0) throw Err.badArgs("targets required");
        List<Function> roots = new ArrayList<>();
        List<String> failed = new ArrayList<>(); // of several, the others are read
        for (String t : targets) {
            Function f = r.functionOf(t);
            String none = Prog.noCode(f);
            if (none == null) roots.add(f);
            else if (targets.length == 1) throw Err.badArgs(none);
            else failed.add(none);
        }
        Map<Long, String> via = new HashMap<>();
        for (String t : accessors == null ? new String[0] : accessors) {
            for (JsonElement e : Calls.of(r, t)) {
                via.put(r.p.getAddressFactory().getAddress(e.getAsJsonObject().get("from").getAsString()).getOffset(), t);
            }
        }
        int depth = r.integer("depth", 0);
        RefTree t = new RefTree(r, depth, via, targets.length > 1 || depth > 0 || !via.isEmpty());
        t.make(roots);
        for (Function f : roots) {
            CCode c = t.code(f);
            if (c == null) {
                failed.add(Names.qn(f) + " has no C: " + t.index.why(f));
                continue;
            }
            Map<String, Put> own = new HashMap<>();
            for (String x : c.params) own.put(x, new Put(x, 0));
            t.walk(f, c, 0, own, null, new HashSet<>());
        }
        if (failed.size() == targets.length) throw Err.internal(String.join("; ", failed.subList(0, Math.min(3, failed.size()))));
        failed.addAll(t.none);
        if (!failed.isEmpty()) r.notes.add(String.join("; ", failed.subList(0, Math.min(3, failed.size())))
            + (failed.size() > 3 ? "; and " + (failed.size() - 3) + " more" : ""));
        if (!t.alone.isEmpty()) r.notes.add(t.only());
        if (!t.blind.isEmpty()) r.notes.add(t.unfollowed());
        JsonObject d = Json.rows(t.rows);
        if (t.rows.size() >= MOST) {
            r.notes.add("stopped at " + MOST + " rows: a smaller --depth, or --via for a helper called everywhere");
        }
        return d;
    }

    /** The C of the whole tree, a level at a time (side by side). */
    private void make(List<Function> roots) throws Exception {
        Set<Function> seen = new HashSet<>(), level = new LinkedHashSet<>(roots);
        for (int d = 0; !level.isEmpty(); d++) {
            index.make(r, level, CCmds.secs(r));
            seen.addAll(level);
            if (d >= depth) return;
            Set<Function> next = new LinkedHashSet<>();
            for (Function f : level) {
                CCode c = code(f);
                for (CCode.Call x : c == null ? List.<CCode.Call>of() : c.calls) {
                    if (via.containsKey(x.at())) continue;
                    if (x.target() == CCode.NONE && to(f, c, x) == null && !imported(c, x)) blind.merge(f, 1, Integer::sum);
                    Function g = followed(f, c, x);
                    if (g != null && !seen.contains(g)) next.add(g);
                }
            }
            level = next;
        }
    }

    private CCode code(Function f) {
        return read.computeIfAbsent(f.getEntryPoint(), a -> index.get(f));
    }

    /** The function a call goes on into, when it has C here and returns. */
    private Function followed(Function in, CCode from, CCode.Call x) throws Exception {
        Function f = to(in, from, x);
        if (f == null) return null;
        f = Prog.thunkBase(f);
        return f.isExternal() || f.hasNoReturn() || !CIndex.hasC(f) ? null : f;
    }

    /** The function called: by a virtual call, the one it may reach here.
     *  Not what Ghidra's references say of another call through a pointer:
     *  past a choice they have one side's. */
    private Function to(Function in, CCode from, CCode.Call x) throws Exception {
        if (x.target() != CCode.NONE) return p.getFunctionManager().getFunctionAt(from.address(p, x.target()));
        if (reached == null) reached = new Calls.Reached(r);
        Address at = from.address(p, x.at());
        VirtualCalls.Site s = reached.in(in).stream().filter(c -> c.at().equals(at)).findFirst().orElse(null);
        Set<Function> all = s == null ? Set.of() : reached.by(s);
        if (all.size() != 1) return null;
        Function f = all.iterator().next();
        if (s.vtable() == null) alone.put(at, f);
        return f;
    }

    /** A call by the linker's pointer to an import. */
    private boolean imported(CCode from, CCode.Call x) {
        for (Reference ref : p.getReferenceManager().getReferencesFrom(from.address(p, x.at()))) {
            Function f = ref.isExternalReference() ? null : p.getFunctionManager().getFunctionAt(ref.getToAddress());
            if (ref.isExternalReference() || f != null && Prog.thunkBase(f).isExternal()) return true;
        }
        return false;
    }

    /** The methods taken for what virtual calls reach, that may have others elsewhere. */
    private String only() {
        List<String> to = alone.values().stream().distinct().sorted(Comparator.comparing(Function::getEntryPoint)).map(Names::qn).toList();
        int n = alone.size();
        return n + (n == 1 ? " virtual call went on into the only method here that it may reach ("
            : " virtual calls went on into the only method here that each may reach (")
            + String.join(", ", to.subList(0, Math.min(5, to.size()))) + (to.size() > 5 ? " and " + (to.size() - 5) + " more" : "")
            + "): a class in another image may have its own";
    }

    /** What isn't among the rows, for the calls that weren't followed. */
    private String unfollowed() {
        int n = blind.values().stream().mapToInt(Integer::intValue).sum();
        List<Function> most = new ArrayList<>(blind.keySet());
        most.sort(Comparator.comparing((Function f) -> -blind.get(f)).thenComparing(Function::getEntryPoint));
        List<String> in = most.stream().limit(5).map(f -> Names.qn(f) + " (" + blind.get(f) + ")").toList();
        return n + (n == 1 ? " call through a pointer was not followed, so what it reaches isn't here: "
            : " calls through a pointer were not followed, so what they reach isn't here: ")
            + String.join(", ", in) + (most.size() > 5 ? " and " + (most.size() - 5) + " more functions" : "");
    }

    private void walk(Function f, CCode c, int d, Map<String, Put> have, String under, Set<Address> up) throws Exception {
        r.checkCancelled();
        if (c == null || !up.add(f.getEntryPoint())) return;
        String name = Names.qn(f);
        Subst in = new Subst(c.params, have);
        // a function by itself in address order, a tree as the C reads
        record Item(int line, long at, CCode.Access access, CCode.Call call) {}
        List<Item> items = new ArrayList<>();
        int line = 0;
        for (CCode.Access a : c.accesses) { // one the C leaves out: beside what comes before it
            if (a.line() != 0) line = a.line();
            items.add(new Item(a.line() != 0 ? a.line() : line, a.at(), a, null));
        }
        if (depth > 0 || !via.isEmpty()) {
            for (CCode.Call x : c.calls) items.add(new Item(x.line(), x.at(), null, x));
            items.sort(Comparator.comparingInt(Item::line).thenComparing(Item::at, Long::compareUnsigned));
        }
        for (Item i : items) {
            if (rows.size() >= MOST) break;
            String cond = join(under, in.text(i.access != null ? i.access.cond() : i.call.cond()));
            if (i.access != null) {
                index.used(r, f);
                row(name, d, access(i.access, in, cond).row(p, c));
                continue;
            }
            String accessor = via.get(i.at);
            if (accessor != null) {
                index.used(r, f);
                List<String> args = new ArrayList<>();
                for (CCode.Arg a : i.call.args() == null ? List.<CCode.Arg>of() : i.call.args()) args.add(in.arg(a));
                row(name, d, Json.obj("address", c.code(p, i.at), "line", i.line, "kind", "call", "expr",
                    accessor + "(" + String.join(", ", args) + ")", "cond", cond));
                continue;
            }
            Function g = d < depth ? followed(f, c, i.call) : null;
            if (g == null || up.contains(g.getEntryPoint())) continue;
            CCode to = code(g);
            if (to == null) {
                none.add(Names.qn(g) + " has no C: " + index.why(g));
                continue;
            }
            Map<String, Put> pass = new HashMap<>();
            for (int k = 0; i.call.args() != null && k < Math.min(to.params.size(), i.call.args().size()); k++) {
                Put v = in.known(i.call.args().get(k));
                if (v != null) pass.put(to.params.get(k), v);
            }
            walk(g, to, d + 1, pass, cond, up);
        }
        up.remove(f.getEntryPoint());
    }

    private void row(String name, int d, JsonObject row) {
        if (!named) {
            rows.add(row);
            return;
        }
        rows.add(Json.merge(Json.obj("function", name, "depth", depth == 0 ? null : d), row));
    }

    /** A callee's access with the caller's arguments put in. */
    private CCode.Access access(CCode.Access a, Subst in, String cond) {
        return new CCode.Access(a.at(), a.line(), a.kind(), a.size(), a.var(), way(a.way(), in), a.field(), a.element(),
            in.text(a.value()), in.text(a.use()), a.to(), cond, a.call(), a.either().stream().map(w -> way(w, in)).toList());
    }

    /** One that is a number, as an index, adds to the offset. */
    private static CCode.Way way(CCode.Way w, Subst in) {
        Put root = in.have.get(w.base());
        long off = w.off() + (root != null ? root.off() : 0), scale = w.scale();
        String base = root != null ? root.root() : in.address(w.base()), index = in.text(w.index());
        Long n = index == null ? null : number(index);
        if (n != null) {
            off += n * scale;
            index = null;
            scale = 0;
        }
        return new CCode.Way(base, off, index, scale, index == null ? null : w.span(), w.target(), false);
    }

    private static Long number(String s) {
        try {
            return s.startsWith("0x") ? Long.valueOf(Long.parseUnsignedLong(s.substring(2), 16))
                : s.startsWith("-0x") ? Long.valueOf(-Long.parseLong(s.substring(3), 16)) : Long.valueOf(s);
        } catch (NumberFormatException e) {
            return null;
        }
    }

    private static String join(String a, String b) {
        return a == null ? b : b == null ? a : a + "; " + b;
    }

    /** A callee's text with what its parameters are put in. */
    private static final class Subst {
        private static final Pattern OFFSETS = Pattern.compile("((?:[+-]0x[0-9a-f]+){2,})(?!\\w)");
        private static final Pattern OFFSET = Pattern.compile("([+-])0x([0-9a-f]+)");

        final Map<String, Put> have;
        final Set<String> params;
        private final Pattern names;

        Subst(List<String> params, Map<String, Put> have) {
            this.have = have;
            this.params = Set.copyOf(params);
            List<String> changed = new ArrayList<>();
            have.forEach((n, v) -> {
                if (!n.isEmpty() && !v.text().equals(n)) changed.add(Pattern.quote(n));
            });
            names = changed.isEmpty() ? null : Pattern.compile("(?<![\\w.:>\"])(" + String.join("|", changed) + ")(?!\\w)");
        }

        String text(String s) {
            if (s == null || names == null) return s;
            Put whole = have.get(s); // all of it: `5 or 0x12`, no parentheses
            return whole != null ? whole.text() : names.matcher(s).replaceAll(m -> Matcher.quoteReplacement(atom(have.get(m.group(1)).text())));
        }

        /** An address: offsets added up (`this+0x10+0x8` is `this+0x18`). */
        String address(String s) {
            if (s == null || names == null) return s;
            String t = names.matcher(s).replaceAll(m -> Matcher.quoteReplacement(have.get(m.group(1)).text()));
            return OFFSETS.matcher(t).replaceAll(m -> {
                long sum = 0;
                for (Matcher o = OFFSET.matcher(m.group(1)); o.find(); ) {
                    long v = Long.parseUnsignedLong(o.group(2), 16);
                    sum += o.group(1).equals("+") ? v : -v;
                }
                return Matcher.quoteReplacement(Place.offset(sum));
            });
        }

        /** What an argument is, or null when it rests on a variable, or on
         *  a parameter that isn't known. */
        Put known(CCode.Arg a) {
            if (a.root() == null) return null;
            for (String x : params) {
                if (!x.isEmpty() && !have.containsKey(x) && Pattern.compile("(?<!\\w)" + Pattern.quote(x) + "(?!\\w)").matcher(a.root()).find()) return null;
            }
            Put root = have.get(a.root());
            return root != null ? new Put(root.root(), root.off() + a.off()) : new Put(address(a.root()), a.off());
        }

        String arg(CCode.Arg a) {
            Put v = known(a);
            return v != null ? v.text() : text(a.shown());
        }

        private static String atom(String s) {
            return s.matches("[\\w:.]+|\\*\\([^()]*\\)|\".*\"|-?\\w+") ? s : "(" + s + ")";
        }
    }
}
