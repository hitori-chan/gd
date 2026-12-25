package bridge.work;

import java.util.*;
import java.util.function.LongPredicate;

import com.google.gson.JsonArray;
import com.google.gson.JsonObject;

import bridge.Json;
import bridge.Programs;
import bridge.Registry;
import bridge.Req;
import bridge.cmd.LvarCmds;
import bridge.cmd.NoteCmds;
import bridge.cmd.PatchCmds;
import bridge.code.Declared;
import bridge.program.Bytes;
import bridge.program.Names;
import bridge.program.Prog;

import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.data.*;
import ghidra.program.model.data.Enum;
import ghidra.program.model.listing.CommentHistory;
import ghidra.program.model.listing.CommentType;
import ghidra.program.model.listing.Data;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Listing;
import ghidra.program.model.listing.Parameter;
import ghidra.program.model.listing.Program;
import ghidra.program.model.listing.Variable;
import ghidra.program.model.symbol.SourceType;
import ghidra.program.model.symbol.Symbol;
import ghidra.util.exception.CancelledException;

/** What people and scripts set in the program, as the gd commands that set
 *  it again on another import of the same binary (`gd export`), in the
 *  order they must run: patches, functions, types, names, prototypes,
 *  which calls return, data, variables, comments, tags. What analysis
 *  made is left out:
 *  Ghidra keeps who set a name, a prototype or a variable, and Baseline
 *  the rest. */
public final class Annotations {
    public static void register(Registry r) {
        r.prog("annotations", "What was set by hand, as gd commands: rows of words", q -> new Annotations(q).all());
    }

    private final Req r;
    private final Program p;
    private final DataTypeManager dtm;
    private final Listing listing;
    private final LongPredicate byHand;
    private final AddressSet base;
    private final JsonArray rows = new JsonArray();
    /** The types set by hand, each after those it holds. */
    private final Set<DataType> types = new LinkedHashSet<>();

    private Annotations(Req r) {
        this.r = r;
        p = r.p;
        dtm = p.getDataTypeManager();
        listing = p.getListing();
        byHand = Baseline.byHand(p);
        base = Baseline.analyzed(p);
    }

    private JsonObject all() throws Exception {
        patches();
        functions();
        types();
        names();
        prototypes();
        returns();
        data();
        variables();
        comments();
        tags();
        JsonObject d = Json.rows(rows);
        Json.putAll(d, "program", p.getDomainFile().getName(), "sha256", p.getExecutableSHA256(), "state", Programs.state(p));
        return d;
    }

    private void add(String... words) {
        JsonArray row = new JsonArray();
        for (String w : words) row.add(w);
        rows.add(row);
    }

    /** `words`, then those that are someone's: one that starts as an option
     *  does is none, behind `--`. */
    private void say(List<String> words, Collection<String> theirs) {
        List<String> all = new ArrayList<>(words);
        if (theirs.stream().anyMatch(t -> t.startsWith("-"))) all.add("--");
        all.addAll(theirs);
        add(all.toArray(String[]::new));
    }

    private static String at(Address a) {
        String s = a.toString();
        return s.indexOf(':') >= 0 ? s : "0x" + s;
    }

    /** A function as a command's target; an import has no address of its own. */
    private static String target(Function f) {
        return f.isExternal() ? Names.qn(f) : at(f.getEntryPoint());
    }

    private void patches() throws Exception {
        for (PatchCmds.Run run : PatchCmds.runs(p, r.m)) add("patch", "bytes", at(run.start()), Bytes.toHex(run.patched()));
    }

    private void functions() throws CancelledException {
        AddressSet now = Baseline.entries(p);
        AddressSet ended = new AddressSet();
        for (Address a : now.getAddresses(true)) if (Baseline.end(p, a) != null) ended.add(a);
        for (Address a : base.subtract(now.subtract(ended)).getAddresses(true)) {
            r.checkCancelled();
            add("fn", "rm", at(a));
        }
        for (Address a : now.subtract(base).union(ended).getAddresses(true)) {
            r.checkCancelled();
            String end = Baseline.end(p, a);
            if (end == null) add("fn", "create", at(a));
            else add("fn", "create", at(a), "--end", at(p.getAddressFactory().getAddress(end)));
        }
    }

    // ── types ──────────────────────────────────────────────────────────────

    private void types() throws CancelledException {
        List<DataType> found = new ArrayList<>();
        for (Iterator<DataType> it = dtm.getAllDataTypes(); it.hasNext(); ) {
            r.checkCancelled();
            DataType dt = it.next();
            boolean named = dt instanceof Composite || dt instanceof Enum || dt instanceof TypeDef t && !t.isAutoNamed()
                || dt instanceof FunctionDefinition;
            if (named && byHand.test(dt.getLastChangeTime()) && !dt.getCategoryPath().getPath().startsWith("/ELF")) found.add(dt);
        }
        found.sort(Comparator.comparing(DataType::getPathName));
        Set<DataType> all = new HashSet<>(found), open = new HashSet<>();
        for (DataType dt : found) place(dt, all, open);
        // A pointer to a structure needs it declared.
        for (DataType dt : types) if (dt instanceof Composite c) add("type", "create", TypeC.declaration(c));
        for (DataType dt : types) {
            r.checkCancelled();
            add("type", "create", TypeC.definition(dt));
        }
    }

    /** `dt` after the types of `all` it holds by value. */
    private void place(DataType dt, Set<DataType> all, Set<DataType> open) {
        dt = TypeC.base(dt);
        if (!all.contains(dt) || types.contains(dt) || !open.add(dt)) return;
        List<DataType> held = new ArrayList<>();
        if (dt instanceof Composite c) {
            for (DataTypeComponent m : c.getDefinedComponents()) held.add(m.getDataType());
        } else if (dt instanceof TypeDef t) {
            held.add(t.getDataType());
        } else if (dt instanceof FunctionDefinition f) {
            held.add(f.getReturnType());
            for (ParameterDefinition a : f.getArguments()) held.add(a.getDataType());
        }
        for (DataType h : held) {
            DataType b = TypeC.base(h);
            // a structure behind a pointer is only declared before; an enum,
            // a typedef or a function's type has no declaration
            boolean pointer = TypeC.pointer(h);
            if (!pointer || !(b instanceof Composite)) place(b, all, open);
        }
        types.add(dt);
    }

    // ── what is set at addresses ───────────────────────────────────────────

    private void names() throws CancelledException {
        for (Symbol s : p.getSymbolTable().getAllSymbols(false)) {
            r.checkCancelled();
            if (s.getSource() != SourceType.USER_DEFINED || !s.isPrimary() || !s.getAddress().isMemoryAddress() || Baseline.own(s)) continue;
            if (s.getObject() instanceof Function f && f.isThunk() && f.getThunkedFunction(false).getName().equals(s.getName())) continue;
            say(List.of("sym", "rename", at(s.getAddress())), List.of(s.getName()));
        }
    }

    private void prototypes() throws CancelledException {
        for (Function f : Baseline.functions(p)) {
            r.checkCancelled();
            if (f.getSignatureSource() == SourceType.USER_DEFINED && !Baseline.own(f)) {
                add("type", "apply", target(f), TypeC.prototype(f.getSignature(true), f.getName()));
            }
        }
    }

    /** Whether calls come back, where someone knows better. */
    private void returns() throws CancelledException {
        AddressSet found = Baseline.foundNever(p).subtract(Baseline.saidNever(p));
        for (Function f : Baseline.functions(p)) {
            r.checkCancelled();
            boolean was = found.contains(f.getEntryPoint());
            if (f.hasNoReturn() == was) continue;
            if (was) add("fn", "noret", target(f), "--off");
            else add("fn", "noret", target(f));
        }
    }

    private void data() throws CancelledException {
        AddressSet applied = Baseline.applied(p);
        for (Data d : listing.getDefinedData(true)) {
            r.checkCancelled();
            if (applied.contains(d.getAddress()) || types.contains(TypeC.base(d.getDataType()))) {
                add("type", "apply", at(d.getAddress()), TypeC.word(d.getDataType()));
            }
        }
    }

    private void variables() throws CancelledException {
        for (Function f : Baseline.functions(p)) {
            r.checkCancelled();
            if (f.getSignatureSource() != SourceType.USER_DEFINED && !Baseline.own(f)) {
                for (Parameter a : f.getParameters()) {
                    if (a.isAutoParameter() || a.getSource() != SourceType.USER_DEFINED) continue;
                    variable(f, a, "a" + (a.getOrdinal() + 1));
                }
            }
            for (Parameter a : f.getParameters()) {
                if (Declared.comment(a) != null) say(List.of("lvar", "cmt", target(f), "a" + (a.getOrdinal() + 1)), List.of(a.getComment()));
            }
            for (Variable v : f.getLocalVariables()) {
                if (v.getSource() == SourceType.USER_DEFINED) variable(f, v, LvarCmds.place(v));
                if (Declared.comment(v) != null) say(List.of("lvar", "cmt", target(f), LvarCmds.place(v)), List.of(v.getComment()));
            }
        }
    }

    /** The type first: a rename gives the variable its place, and the type
     *  can move what the decompiler calls the others. */
    private void variable(Function f, Variable v, String place) {
        if (!Undefined.isUndefined(v.getDataType())) add("lvar", "retype", target(f), place, TypeC.word(v.getDataType()));
        add("lvar", "rename", target(f), place, v.getName());
    }

    private void comments() throws CancelledException {
        for (Address a : listing.getCommentAddressIterator(p.getMemory(), true)) {
            r.checkCancelled();
            if (Prog.loaderNote(p, a)) continue;
            for (CommentType ct : NoteCmds.ALL_COMMENTS) {
                String c = listing.getComment(ct, a);
                if (c == null || c.isEmpty()) continue;
                long last = 0;
                for (CommentHistory h : listing.getCommentHistory(a, ct)) {
                    last = Math.max(last, h.getModificationDate().getTime());
                }
                if (last == 0 || !byHand.test(last)) continue;
                say(List.of("cmt", "set", at(a), "--kind", NoteCmds.kindOf(ct)), List.of(c));
            }
        }
    }

    private void tags() throws CancelledException {
        for (Map.Entry<Address, TreeSet<String>> e : Tags.all(p, r.m).entrySet()) {
            Function f = p.getFunctionManager().getFunctionAt(e.getKey());
            say(List.of("tag", "add", f == null ? at(e.getKey()) : target(f)), e.getValue());
        }
    }
}
