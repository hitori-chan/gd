package bridge.cmd;

import java.util.*;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.regex.PatternSyntaxException;

import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;

import bridge.Err;
import bridge.Json;
import bridge.Page;
import bridge.Registry;
import bridge.Req;
import bridge.code.CCode;
import bridge.code.CIndex;
import bridge.code.RefTree;
import bridge.cxx.Vtables;
import bridge.objc.ClassRows;
import bridge.objc.Methods;
import bridge.objc.SendRows;
import bridge.program.Bytes;
import bridge.program.Names;
import bridge.program.Prog;
import bridge.program.Suggest;

import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Program;
import ghidra.program.model.symbol.Symbol;

/** What the C of many functions says (CIndex): text in it, a class's
 *  members, the arguments calls pass. */
public final class CCmds {
    private CCmds() {}

    public static void register(Registry r) {
        r.prog("find_c", "Lines of the functions' decompiled C that match", CCmds::find);
        r.prog("class_fields", "What a class's methods read and write at this + offset", CCmds::fields);
        r.prog("memory_refs", "The memory functions read and write, and what they call does", RefTree::refs);
    }

    /** Seconds each function of many may take: `timeout_secs`, at most
     *  CIndex.EACH unless it was asked for. */
    public static int secs(Req r) {
        return r.integer("timeout_secs", CIndex.EACH);
    }

    /** What makes a PATTERN look like a regular expression. */
    private static final Pattern REGEXISH = Pattern.compile("\\\\[\\\\.+*()\\[\\]|dswbS]|\\.\\*|\\|");

    /** A number or an offset alone: `0xC060`, `param_1 + 0x678) = `. */
    private static final Pattern NUMBER = Pattern.compile("(?:[A-Za-z_$][\\w$]*)?\\W*(0x[0-9A-Fa-f]+)L*\\W*");
    private static final Pattern NAME = Pattern.compile("\\W*([A-Za-z_][\\w$]*)\\W*");

    /** Lines containing `pattern` (any case), or matching it (`regex`), of
     *  the functions whose name contains `filter`. `within_ms`: of those it
     *  gets to by then; `unsearched` says how many it didn't, `of` how many. */
    private static JsonObject find(Req r) throws Exception {
        String pattern = r.str("pattern");
        boolean regex = r.bool("regex", false);
        Pattern rx;
        try {
            // `^` and `$` are a line's, in the text of a whole function too
            rx = Pattern.compile(regex ? pattern : Pattern.quote(pattern), Pattern.CASE_INSENSITIVE | Pattern.UNICODE_CASE | Pattern.MULTILINE);
        } catch (PatternSyntaxException e) {
            throw Err.badArgs("--regex " + pattern + ": " + e.getDescription());
        }
        Page pg = r.page(1000);
        List<Function> in = new ArrayList<>();
        for (Function f : CIndex.functions(r)) if (pg.matches(Names.qn(f))) in.add(f);
        boolean few = pg.limit < CIndex.SLICE;
        CIndex index = r.programs.c(r.p);
        CIndex.Use use = (f, c) -> {
            if (!rx.matcher(c.text).find()) return true;
            int n = 0;
            for (String line : (Iterable<String>) c.text.lines()::iterator) {
                int at = n++;
                if (!rx.matcher(line).find()) continue;
                if (!pg.add(() -> {
                    index.used(r, f);
                    return Json.obj("function", Names.qn(f), "line", at + 1, "address",
                        c.lines[at] == CCode.NONE ? null : c.code(r.p, c.lines[at]), "text", line.trim());
                })) return false;
            }
            return true;
        };
        int ms = r.integer("within_ms", 0), left = 0;
        if (ms > 0) left = index.within(r, in, secs(r), few, ms, pattern, regex, use);
        else index.each(r, in, secs(r), few, use);
        if (pg.matched == 0 && !regex && REGEXISH.matcher(pattern).find()) {
            r.notes.add("no line contains '" + pattern + "': PATTERN is text; a regular expression is --regex");
        }
        Matcher number = NUMBER.matcher(pattern);
        if ((pg.matched == 0 || left > 0) && number.matches()) {
            String n = number.group(1);
            r.notes.add("`gd find const " + n + "` finds the number from the instructions, without the C; `gd xref to '*($p + " + n
                + ")'` each access at that offset, which the C may print scaled or as a field's name");
        }
        Matcher name = NAME.matcher(pattern);
        if (left > 0 && name.matches() && data(r.p, name.group(1))) {
            r.notes.add("from the instructions, without the C: `gd xref to " + name.group(1) + "` lists what uses it");
        }
        JsonObject d = pg.done();
        if (left > 0) {
            d.addProperty("unsearched", left);
            d.addProperty("of", in.size());
        }
        return d;
    }

    /** `name` is a datum's: a function's calls are more than what refers to it. */
    private static boolean data(Program p, String name) {
        for (Symbol s : p.getSymbolTable().getGlobalSymbols(name)) {
            if (s.getAddress().isMemoryAddress() && p.getFunctionManager().getFunctionContaining(s.getAddress()) == null) return true;
        }
        return false;
    }

    /** One row per offset of the class's object its methods (the functions
     *  named CLASS::…, or an Objective-C class's) read, write or pass the
     *  address of; and per member the class's metadata declares. Of several
     *  classes of the name, two files' own, each has its rows, by the vtable
     *  that holds the method. */
    private static JsonObject fields(Req r) throws Exception {
        Program p = r.p;
        String cls = r.str("class");
        Set<String> classes = new TreeSet<>();
        List<Function> methods = methods(r, cls, classes);
        NavigableMap<Long, ClassRows.Member> declared = ClassRows.members(p, cls);
        if (methods.isEmpty() && declared.isEmpty()) {
            throw Err.notFound("no function is named " + cls + "::…").hint(Suggest.hint(Suggest.close(List.copyOf(classes), cls)));
        }
        final class Field {
            final TreeMap<Integer, Integer> sizes = new TreeMap<>();
            final Set<String> in = new LinkedHashSet<>();
            int reads, writes, passed;
            String member;
        }
        List<Vtables.Cls> named = Vtables.of(p, r.m).classes.stream()
            .filter(c -> c.name().equals(cls) && !c.vtables().isEmpty()).toList();
        boolean several = named.size() > 1;
        Map<Address, Address> tables = several ? tables(named) : Map.of();
        record At(Address vtable, long off) {}
        TreeMap<At, Field> at = new TreeMap<>(Comparator.comparing(At::vtable, Comparator.nullsLast(Comparator.naturalOrder()))
            .thenComparing(At::off));
        for (Long off : declared.keySet()) at.put(new At(null, off), new Field());
        Set<String> unsaid = new TreeSet<>();
        CIndex index = r.programs.c(p);
        index.each(r, methods, secs(r), false, (f, c) -> {
            String self = self(p, f, c), in = shortName(f, cls);
            Address vtable = tables.get(f.getEntryPoint());
            if (vtable == null && several) unsaid.add(in);
            for (CCode.Access a : c.accesses) {
                // by its type, too: an init method goes on with what super's gave back
                ClassRows.Member own = declared.get(a.off());
                boolean typed = own != null && (cls + "." + own.name()).equals(a.field());
                if (!typed && !a.base().equals(self) || a.off() < 0) continue;
                Field x = at.computeIfAbsent(new At(vtable, a.off()), k -> new Field());
                index.used(r, f);
                x.sizes.merge(a.size(), 1, Integer::sum);
                x.in.add(in);
                if (a.kind().equals("load")) x.reads++;
                else x.writes++;
                if (a.field() != null && a.element() == 0 && x.member == null) x.member = a.field();
            }
            for (CCode.Call call : c.calls) { // an object inside it, given to a function
                for (CCode.Arg a : call.args() == null ? List.<CCode.Arg>of() : call.args()) {
                    if (a.root() == null || !a.root().equals(self) || a.off() <= 0) continue;
                    Field x = at.computeIfAbsent(new At(vtable, a.off()), k -> new Field());
                    index.used(r, f);
                    x.in.add(in);
                    x.passed++;
                }
            }
            return true;
        });
        if (several) {
            r.notes.add(named.size() + " classes have the name " + cls + ": a row's `vtable` says whose it is" + (unsaid.isEmpty() ? ""
                : "; " + unsaid.size() + " methods are in none, or in several (" + Req.few(List.copyOf(unsaid)) + "): their rows have none"));
        }
        JsonArray rows = new JsonArray();
        at.forEach((of, x) -> {
            long off = of.off();
            JsonArray sizes = new JsonArray(), in = new JsonArray();
            if (x.sizes.size() > 1) x.sizes.keySet().forEach(sizes::add);
            x.in.stream().limit(3).forEach(in::add);
            ClassRows.Member m = declared.get(off);
            Integer size = m != null ? Integer.valueOf(m.size()) : x.sizes.isEmpty() ? null : x.sizes.lastKey();
            rows.add(Json.obj("vtable", of.vtable(), "offset", Bytes.hex(off), "size", size,
                "sizes", sizes.isEmpty() ? null : sizes, "type", m == null ? null : m.type(),
                "reads", x.reads == 0 ? null : x.reads, "writes", x.writes == 0 ? null : x.writes, "passed", x.passed == 0 ? null : x.passed,
                "member", m != null ? m.name() : x.member, "methods", x.in.size(), "in", in));
        });
        return Json.rows(rows);
    }

    /** By method, the vtable of its class of these; not for one that two of
     *  them hold. */
    private static Map<Address, Address> tables(List<Vtables.Cls> named) {
        Map<Address, Address> out = new HashMap<>();
        for (Vtables.Cls c : named) {
            Address own = c.vtables().get(0).point();
            for (Vtables.Vtable vt : c.vtables()) {
                for (Vtables.Entry e : vt.entries()) {
                    if (e.target() != null) out.merge(e.target(), own, (a, b) -> a.equals(b) ? a : Address.NO_ADDRESS);
                }
            }
        }
        out.values().removeIf(a -> a == Address.NO_ADDRESS);
        return out;
    }

    /** What a method's C calls its object: `this`, or an Objective-C
     *  instance method's first parameter; null for a class's own method. */
    private static String self(Program p, Function f, CCode c) {
        Methods.Name m = Methods.of(p, f.getEntryPoint());
        return m == null ? "this" : m.meta() || c.params.isEmpty() ? null : c.params.get(0);
    }

    /** A method's name without its class's: `save:`, `start`. */
    private static String shortName(Function f, String cls) {
        String n = Names.qn(f);
        Methods.Name m = Methods.parse(n);
        return m != null ? m.selector() : n.startsWith(cls + "::") ? n.substring(cls.length() + 2) : n;
    }

    /** The functions of a class, by their names (`CLASS::…`, `-[CLASS …]`),
     *  and into `classes` every such CLASS. */
    private static List<Function> methods(Req r, String cls, Set<String> classes) throws Exception {
        List<Function> out = new ArrayList<>();
        for (Function f : CIndex.functions(r)) {
            Methods.Name m = Methods.of(r.p, f.getEntryPoint());
            if (m != null) {
                classes.add(m.cls());
                if (m.cls().equals(cls)) out.add(f);
                continue;
            }
            String n = Names.qn(f);
            int at = n.lastIndexOf("::");
            if (at <= 0) continue;
            classes.add(n.substring(0, at));
            if (at == cls.length() && n.startsWith(cls)) out.add(f);
        }
        return out;
    }

    /** How far into the class's object its methods reach, in bytes; 0 when
     *  none of them says. */
    public static long reach(Req r, String cls) throws Exception {
        long[] end = {0};
        r.programs.c(r.p).each(r, methods(r, cls, new HashSet<>()), CIndex.EACH, false, (f, c) -> {
            for (CCode.Access a : c.accesses) {
                if (a.base().equals("this") && a.off() >= 0 && a.off() < FAR) end[0] = Math.max(end[0], a.off() + a.size());
            }
            for (CCode.Call call : c.calls) {
                for (CCode.Arg a : call.args() == null ? List.<CCode.Arg>of() : call.args()) {
                    if ("this".equals(a.root()) && a.off() > 0 && a.off() < FAR) end[0] = Math.max(end[0], a.off() + 1);
                }
            }
            return true;
        });
        return end[0];
    }

    /** No object is this large: an offset past it is something else. */
    private static final long FAR = 1 << 24;

    /** `arg0`, `arg1`, … on each call site's row (`from`), from the C of
     *  the functions making them; a message's are what its selector takes. */
    public static void addArguments(Req r, JsonArray rows) throws Exception {
        Program p = r.p;
        Map<Function, List<JsonObject>> by = new LinkedHashMap<>();
        for (JsonElement e : rows) {
            JsonObject row = e.getAsJsonObject();
            Address at = p.getAddressFactory().getAddress(row.get("from").getAsString());
            Function f = at == null ? null : Prog.containing(p, at);
            if (f != null && CIndex.hasC(f)) by.computeIfAbsent(f, x -> new ArrayList<>()).add(row);
        }
        int[] lost = {0};
        CIndex index = r.programs.c(p);
        index.each(r, by.keySet(), secs(r), false, (f, c) -> {
            Map<Long, List<CCode.Call>> calls = new HashMap<>();
            for (CCode.Call x : c.calls) calls.computeIfAbsent(x.at(), k -> new ArrayList<>()).add(x);
            for (JsonObject row : by.get(f)) {
                long at = p.getAddressFactory().getAddress(row.get("from").getAsString()).getOffset();
                CCode.Call x = calls.getOrDefault(at, List.of()).stream().filter(y -> y.args() != null).findFirst().orElse(null);
                if (x == null) {
                    lost[0]++;
                    continue;
                }
                index.used(r, f);
                row.addProperty("line", x.line());
                int own = SendRows.leading(row); // a message's receiver and selector
                if (own > 0 && !x.args().isEmpty()) row.addProperty("receiver", x.args().get(0).text());
                for (int i = own; i < x.args().size(); i++) row.addProperty("arg" + (i - own), x.args().get(i).shown());
            }
            return true;
        });
        if (lost[0] > 0) r.notes.add(lost[0] + (lost[0] == 1 ? " call has" : " calls have") + " no arguments here: the C doesn't show "
            + (lost[0] == 1 ? "it" : "them") + " (unreachable code, or merged with another)");
    }
}
