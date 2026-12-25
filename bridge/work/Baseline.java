package bridge.work;

import java.util.*;
import java.util.function.LongPredicate;

import bridge.Err;
import bridge.program.Names;

import ghidra.framework.options.Options;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.listing.CommentHistory;
import ghidra.program.model.listing.CommentType;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Listing;
import ghidra.program.model.listing.Parameter;
import ghidra.program.model.listing.Program;
import ghidra.program.model.listing.Variable;
import ghidra.program.model.symbol.SourceType;
import ghidra.program.model.symbol.Symbol;
import ghidra.program.model.util.AddressSetPropertyMap;
import ghidra.program.model.util.PropertyMapManager;
import ghidra.program.model.util.StringPropertyMap;
import ghidra.util.exception.DuplicateNameException;

/** What analysis made of the program, kept in it, so that `gd export` can
 *  write the rest, what people and scripts set: when each analysis ran, the
 *  functions they left, and what they made in a user's name. (Ghidra keeps
 *  who set a name, a prototype or a variable, but has a user set a
 *  library function's arguments, and a recovered switch's labels.) */
public final class Baseline {
    private Baseline() {}

    private static final String LIST = "gd", RUNS = "Analysis runs", RECOVERED = "Recovered", FUNCTIONS = "gd functions", APPLIED = "gd applied",
        PROTOTYPES = "gd prototypes", NAMES = "gd names", REPLACED = "gd replaced names", ENDS = "gd function ends", COMMENTS = "gd variable comments",
        NEVER = "gd never return", SAID = "gd said never return", TYPED = "gd prototypes never return";
    /** Between the comments of one function's variables. */
    private static final String NEXT = "\u0001";

    /** The program before an analysis; an import's first has nothing, and
     *  all of the past. */
    public record Before(long at, AddressSet functions, Map<Address, String> names, Map<Address, String> prototypes,
                         Map<Address, Set<String>> comments, AddressSet never) {}

    public static final Before NOTHING = new Before(0, new AddressSet(), Map.of(), Map.of(), Map.of(), new AddressSet());

    public static Before now(Program p) {
        return new Before(System.currentTimeMillis(), entries(p), names(p), prototypes(p), comments(p), never(p));
    }

    /** Record what the analysis since `b` changed, and what its recovery
     *  passes found, by count (in a transaction). */
    public static void record(Program p, Before b, Map<String, Integer> found) {
        keep(p, FUNCTIONS, b == NOTHING, b.functions, entries(p));
        keep(p, NEVER, b == NOTHING, b.never, never(p));
        keep(p, NAMES, b.names, names(p));
        keep(p, PROTOTYPES, b.prototypes, prototypes(p));
        keepComments(p, b.comments);
        Options o = p.getOptions(LIST);
        ran(o, b == NOTHING ? "" : o.getString(RUNS, ""), b.at);
        Map<String, Integer> all = b == NOTHING ? new TreeMap<>() : recovered(p);
        found.forEach((what, n) -> all.merge(what, n, Integer::sum));
        List<String> counts = new ArrayList<>();
        all.forEach((what, n) -> counts.add(what + "=" + n));
        o.setString(RECOVERED, String.join(",", counts));
    }

    /** An analysis ran from `at` till now, after `runs`. */
    private static void ran(Options o, String runs, long at) {
        long now = System.currentTimeMillis();
        o.setString(RUNS, (runs.isEmpty() ? "" : runs + ",") + at + "-" + now);
        while (System.currentTimeMillis() == now) Thread.onSpinWait(); // what is set next is somebody's
    }

    /** `set` gives comments again that an analysis made: they stay its (in a
     *  transaction). */
    static void again(Program p, Runnable set) {
        long at = System.currentTimeMillis();
        set.run();
        Options o = p.getOptions(LIST);
        if (recorded(p)) ran(o, o.getString(RUNS, ""), at);
    }

    /** `record` for a part of the recovery that ran again by itself, in a
     *  program whose analysis there is a record of. */
    public static void add(Program p, Before b, Map<String, Integer> found) {
        if (recorded(p)) record(p, b, found);
    }

    /** There is a record of the program's analyses. */
    static boolean recorded(Program p) {
        return !p.getOptions(LIST).getString(RUNS, "").isEmpty();
    }

    /** What the program's analyses recovered, by count. */
    public static Map<String, Integer> recovered(Program p) {
        Map<String, Integer> out = new TreeMap<>();
        for (String c : p.getOptions(LIST).getString(RECOVERED, "").split(",")) {
            int eq = c.indexOf('=');
            if (eq > 0) out.put(c.substring(0, eq), Integer.parseInt(c.substring(eq + 1)));
        }
        return out;
    }

    /** The same for a set of addresses; the first has no past. */
    private static void keep(Program p, String name, boolean first, AddressSet b, AddressSet now) {
        AddressSetPropertyMap map = map(p, name, true);
        if (first) map.clear();
        map.remove(b.subtract(now));
        map.add(now.subtract(b));
    }

    /** Add to the map `name` what an analysis changed from `b` to `now`. */
    private static void keep(Program p, String name, Map<Address, String> b, Map<Address, String> now) {
        StringPropertyMap map = strings(p, name);
        for (Map.Entry<Address, String> e : now.entrySet()) {
            if (!e.getValue().equals(b.get(e.getKey()))) map.add(e.getKey(), e.getValue());
        }
    }

    /** The map `name`, made if there is none. */
    private static StringPropertyMap strings(Program p, String name) {
        PropertyMapManager maps = p.getUsrPropertyManager();
        StringPropertyMap map = maps.getStringPropertyMap(name);
        try {
            return map == null ? maps.createStringPropertyMap(name) : map;
        } catch (DuplicateNameException e) {
            throw Err.internal(name + ": " + e.getMessage());
        }
    }

    /** What variables' comments say, by function. */
    private static Map<Address, Set<String>> comments(Program p) {
        Map<Address, Set<String>> out = new HashMap<>();
        for (Function f : functions(p)) {
            for (Variable v : f.getAllVariables()) {
                if (v.getComment() != null) out.computeIfAbsent(f.getEntryPoint(), k -> new TreeSet<>()).add(v.getComment());
            }
        }
        return out;
    }

    /** Ghidra's DWARF import has a variable's comment say what it makes no
     *  use of: the name of a second `i`, a place it can't read. */
    private static void keepComments(Program p, Map<Address, Set<String>> b) {
        StringPropertyMap map = strings(p, COMMENTS);
        comments(p).forEach((f, now) -> {
            now.removeAll(b.getOrDefault(f, Set.of()));
            if (now.isEmpty()) return;
            String had = map.getString(f);
            if (had != null) now.addAll(List.of(had.split(NEXT)));
            map.add(f, String.join(NEXT, now));
        });
    }

    /** An analysis gave `v` its comment. */
    public static boolean ownComment(Variable v) {
        StringPropertyMap m = v.getProgram().getUsrPropertyManager().getStringPropertyMap(COMMENTS);
        String all = m == null ? null : m.getString(v.getFunction().getEntryPoint());
        return all != null && List.of(all.split(NEXT)).contains(v.getComment());
    }

    /** The names in memory a user is said to have given. */
    private static Map<Address, String> names(Program p) {
        Map<Address, String> out = new HashMap<>();
        for (Symbol s : p.getSymbolTable().getAllSymbols(false)) {
            if (s.getSource() == SourceType.USER_DEFINED && s.isPrimary() && s.getAddress().isMemoryAddress()) {
                out.put(s.getAddress(), s.getName());
            }
        }
        return out;
    }

    /** The prototypes with arguments a user is said to have given. */
    private static Map<Address, String> prototypes(Program p) {
        Map<Address, String> out = new HashMap<>();
        for (Function f : functions(p)) {
            for (Parameter a : f.getParameters()) {
                if (a.getSource() != SourceType.USER_DEFINED) continue;
                out.put(f.getEntryPoint(), text(f));
                break;
            }
        }
        return out;
    }

    private static String text(Function f) {
        return TypeC.prototype(f);
    }

    private static boolean kept(Program p, String map, Address at, String value) {
        StringPropertyMap m = p.getUsrPropertyManager().getStringPropertyMap(map);
        return m != null && value.equals(m.getString(at));
    }

    /** An analysis gave `s` its name. */
    public static boolean own(Symbol s) {
        return kept(s.getProgram(), NAMES, s.getAddress(), s.getName());
    }

    /** An analysis gave `f` its prototype. */
    public static boolean own(Function f) {
        return kept(f.getProgram(), PROTOTYPES, f.getEntryPoint(), text(f));
    }

    /** A rename is about to take the place of `s`, a symbol of the file's
     *  that nothing else keeps (in the write's transaction). */
    public static void replacing(Symbol s) {
        Program p = s.getProgram();
        Address at = s.getAddress();
        if (!s.isPrimary() || s.getSource() != SourceType.IMPORTED || !at.isMemoryAddress()
                || Names.mangledAlias(p, at) != null || replaced(p, at) != null) return;
        strings(p, REPLACED).add(at, Names.looksMangled(s.getName()) ? s.getName() : Names.qn(s));
    }

    /** The file's symbol at `at` a rename took the place of, or null. */
    public static String replaced(Program p, Address at) {
        StringPropertyMap m = p.getUsrPropertyManager().getStringPropertyMap(REPLACED);
        return m == null ? null : m.getString(at);
    }

    /** Someone said where the function at `at` ends, or, null, that it ends
     *  where its code does (in the write's transaction). */
    public static void ends(Program p, Address at, Address end) {
        if (end != null) {
            strings(p, ENDS).add(at, end.toString());
            return;
        }
        StringPropertyMap map = p.getUsrPropertyManager().getStringPropertyMap(ENDS);
        if (map != null) map.remove(at);
    }

    /** The end given to the function at `at`, or null. */
    static String end(Program p, Address at) {
        StringPropertyMap m = p.getUsrPropertyManager().getStringPropertyMap(ENDS);
        return m == null ? null : m.getString(at);
    }

    /** The program's functions but its thunks, then those it imports. */
    static List<Function> functions(Program p) {
        List<Function> out = new ArrayList<>();
        for (Function f : p.getFunctionManager().getFunctions(true)) if (!f.isThunk()) out.add(f);
        p.getFunctionManager().getExternalFunctions().forEachRemaining(out::add);
        return out;
    }

    /** A type was applied at `at` (in the write's transaction). */
    public static void applied(Program p, Address at) {
        map(p, APPLIED, true).add(at, at);
    }

    public static AddressSet applied(Program p) {
        AddressSetPropertyMap m = map(p, APPLIED, false);
        return m == null ? new AddressSet() : m.getAddressSet();
    }

    /** The functions that never return; an import by its own address. */
    static AddressSet never(Program p) {
        AddressSet out = new AddressSet();
        for (Function f : functions(p)) if (f.hasNoReturn()) out.add(f.getEntryPoint());
        return out;
    }

    /** Those the analysis found, and what it was told since makes so. */
    static AddressSet foundNever(Program p) {
        AddressSetPropertyMap m = map(p, NEVER, false);
        return m == null ? new AddressSet() : m.getAddressSet();
    }

    /** Those someone said never return; none known where there is no record
     *  of what the analysis found. */
    public static AddressSet saidNever(Program p) {
        if (!recorded(p)) return new AddressSet();
        AddressSetPropertyMap said = map(p, SAID, false);
        AddressSet never = never(p), out = never.subtract(foundNever(p));
        return said == null ? out : out.union(never.intersect(said.getAddressSet()));
    }

    /** Those someone said return, which else would be said not to. */
    public static AddressSet saidReturn(Program p) {
        return foundNever(p).subtract(never(p));
    }

    /** Someone says that `f` never returns, which may be so already, or that
     *  it does (in the write's transaction, before it is done). Said of one
     *  they had said returns, it is as it was found. */
    public static void say(Program p, Function f, boolean never) {
        if (!recorded(p)) return;
        AddressSet at = new AddressSet(f.getEntryPoint());
        AddressSetPropertyMap map = map(p, SAID, true);
        if (never && !saidReturn(p).contains(f.getEntryPoint())) map.add(at);
        else map.remove(at);
    }

    /** Those that only a prototype says never return: one without it takes
     *  that back. */
    public static AddressSet typedNever(Program p) {
        AddressSetPropertyMap m = map(p, TYPED, false);
        return m == null ? new AddressSet() : m.getAddressSet().intersect(saidNever(p));
    }

    /** A prototype is about to say that `f` never returns, which nobody said
     *  yet; or not only a prototype does, or none any more (in the write's
     *  transaction). */
    public static void typed(Program p, Function f, boolean never) {
        AddressSet at = new AddressSet(f.getEntryPoint());
        if (!recorded(p) || never && saidNever(p).contains(f.getEntryPoint())) return;
        AddressSetPropertyMap map = map(p, TYPED, true);
        if (never) map.add(at);
        else map.remove(at);
    }

    /** Nobody says any more that `f` never returns; whether the analysis
     *  found so, or it follows of another (in the write's transaction). */
    public static boolean unsay(Program p, Function f) {
        map(p, SAID, true).remove(new AddressSet(f.getEntryPoint()));
        return foundNever(p).contains(f.getEntryPoint());
    }

    /** Functions that analysis left and someone removed. */
    public static AddressSet removed(Program p) {
        return recorded(p) ? analyzed(p).subtract(entries(p)) : new AddressSet();
    }

    /** Functions went, or came, since `before` by what someone said of
     *  another: no work of theirs (in the write's transaction). Nor did they
     *  say that one that went returns, where analysis found it doesn't. */
    public static void follow(Program p, AddressSet before) {
        if (!recorded(p)) return;
        AddressSet now = entries(p);
        keep(p, FUNCTIONS, false, before, now);
        AddressSet came = now.subtract(before), never = never(p).intersect(came);
        AddressSetPropertyMap map = map(p, NEVER, true);
        map.remove(came.subtract(never).union(before.subtract(now)));
        map.add(never);
    }

    /** `functions` never return, or do, by what someone said of another, or
     *  would (in the write's transaction). */
    public static void follow(Program p, Collection<Function> functions, boolean never) {
        if (functions.isEmpty() || !recorded(p)) return;
        AddressSet at = new AddressSet();
        for (Function f : functions) at.add(f.getEntryPoint());
        AddressSetPropertyMap map = map(p, NEVER, true);
        if (never) map.add(at);
        else map.remove(at);
    }

    /** The functions analysis left. */
    static AddressSet analyzed(Program p) {
        AddressSetPropertyMap m = map(p, FUNCTIONS, false);
        if (m != null) return m.getAddressSet();
        // Ghidra keeps no empty map: an import that found no function
        if (recorded(p)) return new AddressSet();
        throw Err.badState("gd has no record of what the analysis of " + p.getDomainFile().getName()
            + " made, to tell it from what was set by hand").hint("`gd export` writes programs this gd imported");
    }

    /** Tells a change made at a time by hand from the analysis's. */
    static LongPredicate byHand(Program p) {
        List<long[]> runs = new ArrayList<>();
        for (String r : p.getOptions(LIST).getString(RUNS, "").split(",")) {
            int dash = r.indexOf('-');
            if (dash > 0) runs.add(new long[] {Long.parseLong(r.substring(0, dash)), Long.parseLong(r.substring(dash + 1))});
        }
        return at -> runs.stream().noneMatch(r -> r[0] <= at && at <= r[1]);
    }

    /** Somebody set the comment `t` at `a`, or the last there was: that it is
     *  gone is a change too, to none. A loader's has no date. */
    static boolean byHand(Listing l, Address a, CommentType t, LongPredicate byHand) {
        long last = 0;
        for (CommentHistory h : l.getCommentHistory(a, t)) {
            if (!h.getComments().isEmpty()) last = Math.max(last, h.getModificationDate().getTime());
        }
        return last != 0 && byHand.test(last);
    }

    public static AddressSet entries(Program p) {
        AddressSet s = new AddressSet();
        for (Function f : p.getFunctionManager().getFunctions(true)) s.add(f.getEntryPoint());
        return s;
    }

    private static AddressSetPropertyMap map(Program p, String name, boolean make) {
        AddressSetPropertyMap m = p.getAddressSetPropertyMap(name);
        if (m != null || !make) return m;
        try {
            return p.createAddressSetPropertyMap(name);
        } catch (DuplicateNameException e) {
            throw Err.internal(name + ": " + e.getMessage());
        }
    }
}
