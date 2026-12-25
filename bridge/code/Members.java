package bridge.code;

import java.util.*;

import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;

import bridge.Err;
import bridge.Json;
import bridge.Programs;
import bridge.Req;
import bridge.cmd.DecompileCmds;
import bridge.cmd.XrefCmds;
import bridge.program.Names;
import bridge.program.Prog;
import bridge.program.Resolve;
import bridge.program.Suggest;

import ghidra.app.decompiler.ClangFieldToken;
import ghidra.app.decompiler.ClangLine;
import ghidra.app.decompiler.ClangOpToken;
import ghidra.app.decompiler.ClangToken;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.decompiler.component.DecompilerUtils;
import ghidra.app.decompiler.parallel.DecompilerCallback;
import ghidra.app.decompiler.parallel.ParallelDecompiler;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressIterator;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.data.Array;
import ghidra.program.model.data.Composite;
import ghidra.program.model.data.DataType;
import ghidra.program.model.data.DataTypeComponent;
import ghidra.program.model.data.Pointer;
import ghidra.program.model.data.TypeDef;
import ghidra.program.model.listing.Data;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Program;
import ghidra.program.model.listing.Variable;
import ghidra.program.model.pcode.HighVariable;
import ghidra.program.model.pcode.PcodeOp;
import ghidra.program.model.pcode.Varnode;
import ghidra.program.model.symbol.Reference;
import ghidra.util.task.TaskMonitor;

/** The reads and writes of a structure's member across the program: no
 *  reference says which member `ldr x0,[x19,#0x78]` loads, the decompiler's
 *  types do. The functions whose types can lead to the structure are
 *  decompiled, side by side, and each place the C names the member is a
 *  row; the references to the member in the program's own data (a global
 *  structure) are added. */
public final class Members {
    private Members() {}

    public record Member(Composite in, DataTypeComponent at) {
        String field() {
            return at.getFieldName() != null ? at.getFieldName() : at.getDefaultFieldName();
        }
    }

    /** `STRUCT.member` as a member, or null when STRUCT is no structure or
     *  union of the program. */
    public static Member parse(Program p, String target) {
        int dot = target.lastIndexOf('.');
        if (dot <= 0 || dot == target.length() - 1) return null;
        if (!(base(Resolve.dataType(p, target.substring(0, dot))) instanceof Composite c)) return null;
        String name = target.substring(dot + 1);
        List<String> names = new ArrayList<>();
        for (DataTypeComponent m : c.getDefinedComponents()) {
            if (name.equals(m.getFieldName()) || name.equals(m.getDefaultFieldName())) return new Member(c, m);
            if (m.getFieldName() != null) names.add(m.getFieldName());
        }
        List<String> close = Suggest.close(names, name);
        throw Err.notFound(c.getName() + " has no member " + name)
            .hint(close.isEmpty() ? "`gd type get " + c.getName() + "` lists them" : Suggest.hint(close));
    }

    /** One row per access, by address: xrefs_to's fields, the C `line` and
     *  its `text`. */
    public static JsonArray refs(Req r, Member m) throws Exception {
        Program p = r.p;
        Set<DataType> types = new HashSet<>();
        lineage(m.in, types);
        AddressSet held = new AddressSet(), members = new AddressSet();
        for (Data d : p.getListing().getDefinedData(true)) {
            r.checkCancelled();
            if (!types.contains(d.getDataType()) || base(d.getDataType()) instanceof Pointer) continue;
            held.add(d.getMinAddress(), d.getMaxAddress());
            place(r, d.getDataType(), d.getMinAddress(), m, members);
        }
        Set<Function> functions = users(r, types, held);
        List<Access> found = decompile(r, functions, m, members);
        TreeMap<Address, Map<String, JsonObject>> rows = new TreeMap<>();
        for (Access a : found) if (a.global == null) put(p, rows, a.at, a);
        // A member of a global: the references to it, each with the line of
        // the C that uses it (`return g.state;`, after the load).
        AddressIterator it = p.getReferenceManager().getReferenceDestinationIterator(members, true);
        Set<Access> shown = new HashSet<>();
        while (it.hasNext()) {
            r.checkCancelled();
            for (Reference ref : p.getReferenceManager().getReferencesTo(it.next())) {
                Address from = ref.getFromAddress();
                if (Prog.fromMetadata(p, ref) || rows.containsKey(from)) continue;
                Function f = Prog.containing(p, from);
                Access use = found.stream()
                    .filter(a -> a.global != null && a.in.equals(f) && a.global.contains(ref.getToAddress()))
                    .min(Comparator.comparingLong(a -> a.at.compareTo(from) < 0 ? Long.MAX_VALUE : a.at.subtract(from)))
                    .orElse(null);
                if (use == null) {
                    rows.computeIfAbsent(from, a -> new TreeMap<>()).put("", XrefCmds.refFrom(p, ref));
                } else {
                    put(p, rows, from, use);
                    shown.add(use);
                }
            }
        }
        for (Access a : found) if (a.global != null && !shown.contains(a) && !covered(shown, a)) put(p, rows, a.at, a);
        JsonArray out = new JsonArray();
        for (Map<String, JsonObject> at : rows.values()) at.values().forEach(out::add);
        int apart = 0;
        for (JsonElement row : out) if (row.getAsJsonObject().has("element")) apart++;
        if (apart > 0) {
            r.notes.add(apart + " of these " + (apart == 1 ? "is" : "are") + " not at the pointer but `element`s away: in an array, "
                + "or in a structure around it (container_of), where the member isn't " + m.in.getName() + "." + m.field());
        }
        if (out.isEmpty()) {
            r.notes.add("no C names " + m.in.getName() + "." + m.field() + " (" + functions.size()
                + (functions.size() == 1 ? " function" : " functions") + " looked at): a function shows a member once its variable or parameter has the type"
                + " (`gd lvar retype`, `gd type apply`)");
        }
        return out;
    }

    private static void put(Program p, TreeMap<Address, Map<String, JsonObject>> rows, Address from, Access a) {
        rows.computeIfAbsent(from, x -> new TreeMap<>()).computeIfAbsent(a.kind, k -> Json.obj("from", from,
            "function", Names.qn(a.in), "loc", Names.locOf(p, from), "kind", k, "element", a.element == 0 ? null : a.element, "line", a.line, "text", a.text));
    }

    /** One load, two places in the C: the row of the first is enough. */
    private static boolean covered(Set<Access> shown, Access a) {
        return shown.stream().anyMatch(s -> s.in.equals(a.in) && s.kind.equals(a.kind) && s.global.intersects(a.global));
    }

    /** `dt` without its typedefs and arrays. */
    private static DataType base(DataType dt) {
        while (true) {
            if (dt instanceof TypeDef t) dt = t.getBaseDataType();
            else if (dt instanceof Array a) dt = a.getDataType();
            else return dt;
        }
    }

    /** The types a variable may have that lead to `dt`: itself, pointers to
     *  it, what holds one, and so on. */
    private static void lineage(DataType dt, Set<DataType> types) {
        Deque<DataType> todo = new ArrayDeque<>(List.of(dt));
        while (!todo.isEmpty()) {
            DataType t = todo.pop();
            if (types.add(t)) todo.addAll(t.getParents());
        }
    }

    /** Where the member lies in data of type `dt` at `at`. */
    private static void place(Req r, DataType dt, Address at, Member m, AddressSet out) throws Exception {
        r.checkCancelled();
        if (dt instanceof TypeDef t) {
            place(r, t.getBaseDataType(), at, m, out);
        } else if (dt instanceof Array a) {
            if (!(base(a) instanceof Composite)) return;
            for (int i = 0; i < a.getNumElements(); i++) {
                place(r, a.getDataType(), at.add((long) i * a.getElementLength()), m, out);
            }
        } else if (dt instanceof Composite c) {
            if (c.equals(m.in)) {
                Address first = at.add(m.at.getOffset());
                out.add(first, first.add(Math.max(m.at.getLength(), 1) - 1));
            }
            for (DataTypeComponent x : c.getDefinedComponents()) {
                if (base(x.getDataType()) instanceof Composite) place(r, x.getDataType(), at.add(x.getOffset()), m, out);
            }
        }
    }

    /** The functions that may touch the types: by a variable, a reference
     *  to data of one, or a call of a function that takes or returns one. */
    private static Set<Function> users(Req r, Set<DataType> types, AddressSet held) throws Exception {
        Program p = r.p;
        Set<Function> out = new LinkedHashSet<>();
        List<Function> all = new ArrayList<>();
        p.getFunctionManager().getFunctions(true).forEach(all::add);
        p.getFunctionManager().getExternalFunctions().forEach(all::add);
        for (Function f : all) {
            r.checkCancelled();
            boolean signature = types.contains(f.getReturnType());
            for (Variable v : f.getParameters()) signature |= types.contains(v.getDataType());
            boolean uses = signature;
            if (!uses) for (Variable v : f.getLocalVariables()) uses |= types.contains(v.getDataType());
            if (uses) out.add(f);
            if (signature) out.addAll(f.getCallingFunctions(r.m));
        }
        AddressIterator it = p.getReferenceManager().getReferenceDestinationIterator(held, true);
        while (it.hasNext()) {
            r.checkCancelled();
            for (Reference ref : p.getReferenceManager().getReferencesTo(it.next())) {
                Function f = Prog.containing(p, ref.getFromAddress());
                if (f != null) out.add(f);
            }
        }
        out.removeIf(f -> f.isThunk() || Prog.noCode(f) != null);
        return out;
    }

    private static List<Access> decompile(Req r, Set<Function> functions, Member m, AddressSet members) throws Exception {
        List<Access> all = Collections.synchronizedList(new ArrayList<>());
        List<String> failed = Collections.synchronizedList(new ArrayList<>());
        DecompilerCallback<Void> each = new DecompilerCallback<>(r.p, d -> Programs.configure(d, r.p)) {
            @Override
            public Void process(DecompileResults dr, TaskMonitor monitor) {
                if (!DecompileCmds.completed(dr)) {
                    failed.add(dr == null ? "?" : Names.qn(dr.getFunction()));
                    return null;
                }
                all.addAll(accesses(dr, m, members));
                return null;
            }
        };
        try {
            ParallelDecompiler.decompileFunctions(each, functions, r.m);
        } finally {
            each.dispose();
        }
        r.checkCancelled();
        if (!failed.isEmpty()) {
            r.notes.add(failed.size() + (failed.size() == 1 ? " function" : " functions") + " could not be decompiled: "
                + String.join(", ", failed.subList(0, Math.min(5, failed.size()))) + (failed.size() > 5 ? ", …" : ""));
        }
        // in the C's order: of two lines at one address, the first is shown
        all.sort(Comparator.comparing((Access a) -> a.in.getEntryPoint()).thenComparingInt(Access::line));
        return all;
    }

    /** `at`: the instruction, `element`: Place's, `global`: where the member
     *  of a global lies. */
    private record Access(Function in, Address at, String kind, long element, int line, String text, AddressSet global) {}

    /** Where the function's C names the member: a `this->fw` is a PTRSUB
     *  whose uses load, store or pass it; a `local.fw` is read or written
     *  by the token's own op. */
    private static List<Access> accesses(DecompileResults dr, Member m, AddressSet members) {
        List<Access> out = new ArrayList<>();
        List<ClangLine> lines = DecompilerUtils.toLines(dr.getCCodeMarkup());
        Map<PcodeOp, ClangLine> lineOf = new HashMap<>();
        Map<Address, ClangLine> lineAt = new HashMap<>();
        for (ClangLine ln : lines) {
            for (ClangToken t : ln.getAllTokens()) {
                PcodeOp op = t.getPcodeOp();
                if (op == null) continue;
                lineOf.putIfAbsent(op, ln);
                lineAt.putIfAbsent(op.getSeqnum().getTarget(), ln);
            }
        }
        for (ClangLine ln : lines) {
            List<ClangToken> tokens = ln.getAllTokens();
            for (int i = 0; i < tokens.size(); i++) {
                if (!(tokens.get(i) instanceof ClangFieldToken t) || t.getPcodeOp() == null || !names(t, m)) continue;
                PcodeOp op = t.getPcodeOp();
                AddressSet global = null;
                Map<PcodeOp, String> uses = new LinkedHashMap<>();
                if (op.getOpcode() == PcodeOp.PTRSUB) uses(op.getOutput(), uses, 0);
                else {
                    boolean write = assigned(tokens, i, op);
                    uses.put(op, write ? "write" : "read");
                    global = global(op, write, members);
                }
                AddressSet lies = global;
                long element = op.getOpcode() == PcodeOp.PTRSUB ? Place.element(op.getOutput()) : 0;
                if (uses.isEmpty()) uses.put(op, "data");
                uses.forEach((use, kind) -> {
                    Address at = use.getSeqnum().getTarget();
                    ClangLine in = lineOf.getOrDefault(use, lineAt.getOrDefault(at, ln));
                    out.add(new Access(dr.getFunction(), at, kind, element, in.getLineNumber(), text(in), lies));
                });
            }
        }
        return out;
    }

    /** Where in `members` the op reads or writes, null for a local's. */
    private static AddressSet global(PcodeOp op, boolean write, AddressSet members) {
        for (Varnode v : write ? new Varnode[] {op.getOutput()} : op.getInputs()) {
            if (v == null || !v.isAddress() || !v.getAddress().isMemoryAddress()) continue;
            AddressSet at = new AddressSet(v.getAddress(), v.getAddress().add(Math.max(v.getSize(), 1) - 1));
            if (members.intersects(at)) return at;
        }
        return null;
    }

    private static boolean names(ClangFieldToken t, Member m) {
        if (!m.in.equals(base(t.getDataType()))) return false;
        String s = t.getText();
        return s.equals(m.at.getFieldName()) || s.equals(m.at.getDefaultFieldName());
    }

    /** The token at `i` is on the left of the `=` its op prints. */
    private static boolean assigned(List<ClangToken> tokens, int i, PcodeOp op) {
        for (ClangToken t : tokens.subList(i + 1, tokens.size())) {
            if (t instanceof ClangOpToken && t.getText().equals("=") && t.getPcodeOp() == op) return true;
        }
        return false;
    }

    /** What the C does with the member's address `v`: reads or writes
     *  there, or `data`, takes it (a call's argument, `&s->m`). */
    private static void uses(Varnode v, Map<PcodeOp, String> out, int depth) {
        if (v == null || depth > 16) return;
        for (Iterator<PcodeOp> it = v.getDescendants(); it.hasNext(); ) {
            PcodeOp d = it.next();
            switch (d.getOpcode()) {
                case PcodeOp.LOAD -> out.put(d, "read");
                case PcodeOp.STORE -> out.merge(d, d.getInput(1) == v ? "write" : "data", (a, b) -> "write");
                case PcodeOp.CAST, PcodeOp.COPY, PcodeOp.PTRSUB, PcodeOp.PTRADD, PcodeOp.INT_ADD -> {
                    HighVariable to = d.getOutput() == null ? null : d.getOutput().getHigh();
                    // `p = &s->m;`: taken there, whatever p does
                    boolean named = to != null && to.getName() != null && !to.getName().equals("UNNAMED");
                    if (named) out.put(d, "data");
                    else uses(d.getOutput(), out, depth + 1);
                }
                default -> out.putIfAbsent(d, "data");
            }
        }
    }

    private static String text(ClangLine ln) {
        StringBuilder sb = new StringBuilder();
        for (ClangToken t : ln.getAllTokens()) sb.append(t.getText());
        return DecompileCmds.plainDigits(sb.toString().trim());
    }
}
