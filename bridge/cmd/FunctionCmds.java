package bridge.cmd;

import java.util.*;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import com.google.gson.JsonArray;
import com.google.gson.JsonObject;

import bridge.Err;
import bridge.Json;
import bridge.Page;
import bridge.Registry;
import bridge.Req;
import bridge.code.Declared;
import bridge.program.Gaps;
import bridge.program.Names;
import bridge.program.Prog;
import bridge.program.Quoted;
import bridge.program.Resolve;
import bridge.program.Variadics;
import bridge.program.Unread;
import bridge.recover.CasesAway;
import bridge.recover.Rerouted;
import bridge.recover.Returns;
import bridge.work.Baseline;
import bridge.work.TypeC;

import ghidra.app.cmd.disassemble.DisassembleCommand;
import ghidra.app.cmd.function.ApplyFunctionSignatureCmd;
import ghidra.app.cmd.function.CreateFunctionCmd;
import ghidra.app.util.PseudoDisassembler;
import ghidra.app.util.parser.FunctionSignatureParser;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.data.FunctionDefinitionDataType;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionTag;
import ghidra.program.model.listing.Parameter;
import ghidra.program.model.listing.Program;
import ghidra.program.model.symbol.SourceType;

/** Functions: list, get, create/rename/delete, signatures, variables, calls. */
public final class FunctionCmds {
    private FunctionCmds() {}

    public static void register(Registry r) {
        r.prog("functions", "List functions", FunctionCmds::list);
        r.prog("function", "Get one function by name or address", FunctionCmds::get);
        r.prog("function_create", "Create a function at each of targets (end: one's last address)", FunctionCmds::create);
        r.prog("gaps", "Code no function holds: runs of instructions outside every function", Gaps::list);
        r.prog("function_delete", "Delete a function (exact name or address)", FunctionCmds::delete);
        r.prog("function_noret", "Say that a function never returns (off: that it does)", FunctionCmds::noret);
        r.prog("function_set_signature", "Apply a C signature to a function", FunctionCmds::setSignature);
    }

    private static JsonObject list(Req r) throws Exception {
        Page pg = r.page(1000);
        AddressSetView range = r.range();
        for (Function f : r.p.getFunctionManager().getFunctions(true)) {
            r.checkCancelled();
            if (!Prog.ok(() -> (range == null || range.contains(f.getEntryPoint())) && !Prog.inExternalBlock(f)
                    && pg.matches(Names.qn(f)))) continue;
            if (!pg.add(() -> row(f))) break;
        }
        return pg.done();
    }

    static JsonObject row(Function f) {
        JsonObject r = Json.obj("name", Names.qn(f), "address", f.getEntryPoint(),
            "size", f.isExternal() ? null : Prog.bodySize(f.getBody()),
            "mangled", Names.mangledAlias(f.getProgram(), f.getEntryPoint()));
        // A DEFAULT signature ("undefined FUN_00101000()") says nothing the
        // name does not: only analysed, imported or user ones are listed.
        if (f.getSignatureSource() != SourceType.DEFAULT) {
            try { r.addProperty("signature", f.getPrototypeString(false, false)); } catch (Exception ignored) {}
        }
        // A thunk: an import's stub, else the function it jumps to.
        Function base = Prog.thunkBase(f);
        if (base.isExternal()) r.addProperty("import", true);
        else if (base != f) r.addProperty("thunk", Names.qn(base));
        if (f.hasNoReturn()) r.addProperty("noret", true);
        JsonArray tags = new JsonArray();
        for (FunctionTag t : f.getTags()) tags.add(t.getName());
        if (!tags.isEmpty()) r.add("tags", tags);
        return r;
    }

    static JsonArray params(Function f) {
        JsonArray params = new JsonArray();
        for (Parameter par : f.getParameters()) {
            params.add(Json.obj("name", par.getName(), "type", par.getDataType().getDisplayName()));
        }
        return params;
    }

    private static JsonObject get(Req r) throws Exception {
        Function f = r.function("target");
        String cc = f.getCallingConventionName();
        JsonObject o = Json.putAll(row(f), "calling", Function.UNKNOWN_CALLING_CONVENTION_STRING.equals(cc) ? null : cc,
            "comment", f.getComment());
        if (f.isExternal()) Json.putAll(o, "stub", Prog.stub(f), "library", SymbolCmds.library(f.getSymbol()));
        JsonArray params = params(f);
        if (!params.isEmpty()) o.add("params", params);
        // What `xref to F` and `xref from F` list: references to the entry
        // (and its thunks'), and from anywhere in the body.
        o.addProperty("refs_to", Prog.refsTo(r.p, f).size());
        int from = Prog.refsOut(r.p, f, r.m).size();
        if (from > 0) o.addProperty("refs_from", from);
        if (!f.isExternal()) {
            o.addProperty("end", f.getBody().getRangeContaining(f.getEntryPoint()).getMaxAddress().toString());
            JsonArray inside = new JsonArray();
            for (Address a : Gaps.inside(f, r)) inside.add(a.toString());
            if (!inside.isEmpty()) o.add("inside", inside);
        }
        return o;
    }

    /** A function at each of `targets` (`end`: one's last address), one
     *  undo point, every target checked first. The highest address goes
     *  first: a branch to a function made already is a tail call, so a thunk
     *  to a later one stays a thunk. One Ghidra refuses is an `error` row,
     *  and an error when it refuses them all. */
    private static JsonObject create(Req r) throws Exception {
        Program p = r.p;
        String[] targets = r.strs("targets");
        if (targets == null || targets.length == 0) throw Err.badArgs("targets required");
        TreeSet<Address> at = new TreeSet<>(), thumb = new TreeSet<>();
        for (String t : targets) {
            Address given = r.addrOf(t), a = PseudoDisassembler.getNormalizedDisassemblyAddress(p, given);
            if (!a.equals(given)) thumb.add(a); // the low bit says Thumb, as in a pointer to it
            if (!p.getMemory().contains(a)) throw Resolve.notInMemory(p, a);
            if (p.getFunctionManager().getFunctionAt(a) != null) throw Err.badState("a function already starts at " + a);
            if (p.getListing().getDefinedDataContaining(a) != null) {
                throw Err.badArgs(a + " is data, not code").hint("`gd addr " + a + "` says what is there");
            }
            at.add(a);
        }
        Address first = at.first(), end = r.opt("end") == null ? null : r.addr("end");
        if (end != null && at.size() > 1) throw Err.badArgs("end is one function's");
        if (end != null && end.compareTo(first) < 0) throw Err.badArgs("end " + end + " is before " + first);
        TreeMap<Address, JsonObject> rows = new TreeMap<>();
        AddressSet read = new AddressSet(), made = new AddressSet();
        r.tx(at.size() == 1 ? "Create function at " + first : "Create " + at.size() + " functions from " + first, () -> {
            String why = null;
            for (Address a : at.descendingSet()) {
                r.checkCancelled();
                if (p.getListing().getInstructionAt(a) == null) {
                    if (thumb.contains(a) || Unread.inThumb(p, a)) PseudoDisassembler.setTargetContextForDisassembly(p, a.add(1));
                    DisassembleCommand code = new DisassembleCommand(a, null, true);
                    code.applyTo(p, r.m);
                    read.add(code.getDisassembledAddressSet());
                }
                // Body: to `end`, else by flow from the entry (null body).
                CreateFunctionCmd cmd = new CreateFunctionCmd(null, a, end == null ? null : new AddressSet(a, end), SourceType.USER_DEFINED);
                boolean done = cmd.applyTo(p, r.m);
                Function f = p.getFunctionManager().getFunctionAt(a);
                if (done && f != null) {
                    made.add(a);
                    Baseline.ends(p, a, end);
                    rows.put(a, Json.obj("created", Names.qn(f), "address", a));
                } else {
                    String said = cmd.getStatusMsg(); // most often only that it couldn't
                    why = "cannot create a function at " + a + (said == null || said.startsWith("Unable to create") ? "" : ": " + said);
                    rows.put(a, Json.obj("address", a, "error", why));
                }
            }
            if (rows.values().stream().noneMatch(o -> o.has("created"))) {
                throw Err.badArgs(at.size() == 1 ? why : "cannot create any of the " + at.size() + " functions; the first: "
                    + rows.firstEntry().getValue().get("error").getAsString()).hint("`gd dis " + first + "` shows what is there");
            }
            read.add(CasesAway.back(p, r.m));
            Rerouted.made(p, made, read, r.m);
        });
        JsonArray out = new JsonArray();
        rows.values().forEach(out::add);
        return Json.obj("rows", out);
    }

    private static JsonObject delete(Req r) throws Exception {
        Function f = r.functionItself("target");
        String name = Names.qn(f);
        Address entry = f.getEntryPoint();
        r.tx("Delete function " + name, () -> {
            CasesAway cases = CasesAway.before(r.p, r.m);
            Rerouted.remove(r.p, entry, r.m);
            cases.settle(List.of());
            Baseline.ends(r.p, entry, null);
        });
        return Json.obj("deleted", name, "address", entry);
    }

    /** Nothing in a program shows of an import that no call of it returns,
     *  and what the analysis concludes of others can be wrong. */
    private static JsonObject noret(Req r) throws Exception {
        Function f = r.functionItself("target"), of = Prog.thunkBase(f);
        boolean never = !r.bool("off", false);
        List<Function> also = new ArrayList<>();
        // one that is so already, as it calls another, is then so by itself
        boolean typed = Baseline.typedNever(r.p).contains(of.getEntryPoint());
        if (f.hasNoReturn() != never || never && (typed || !Baseline.saidNever(r.p).contains(of.getEntryPoint()))) {
            r.tx(Names.qn(f) + (never ? " never returns" : " returns"), () -> {
                Baseline.typed(r.p, of, false);
                also.addAll(returns(r, f, never));
            });
        }
        JsonArray names = new JsonArray();
        for (Function g : also) names.add(Names.qn(g));
        return Json.obj("function", Names.qn(f), "noret", never, "also", names.isEmpty() ? null : names);
    }

    private static List<Function> returns(Req r, Function f, boolean never) throws Exception {
        Baseline.say(r.p, Prog.thunkBase(f), never);
        if (f.hasNoReturn() == never) return List.of();
        AddressSet before = Baseline.entries(r.p);
        Returns.Also also = Returns.say(r.p, f, never, Baseline.saidNever(r.p), Baseline.saidReturn(r.p), r.m);
        Baseline.follow(r.p, also.functions(), never);
        Baseline.follow(r.p, also.held(), never);
        Baseline.follow(r.p, before);
        List<Address> cut = also.cut();
        if (!cut.isEmpty()) {
            r.notes.add((cut.size() == 1 ? "a call ends its function still" : cut.size() + " calls end their functions still")
                + ", as another starts behind: " + Req.few(cut.stream().map(a -> Names.locOf(r.p, a)).toList()));
        }
        if (!also.patched().isEmpty()) {
            r.notes.add(Req.few(also.patched().stream().map(Names::qn).toList()) + (also.patched().size() == 1 ? " has" : " have")
                + " a patch in the code this changes: taken back one by one, the two may leave a difference; `gd undo` leaves none");
        }
        return also.functions();
    }

    /** `f` has a prototype that doesn't say it never returns, which is
     *  easily forgotten: that takes back what only another one said. */
    private static void typed(Req r, Function f) throws Exception {
        Function of = Prog.thunkBase(f);
        boolean typed = Baseline.typedNever(r.p).contains(of.getEntryPoint());
        Baseline.typed(r.p, of, false);
        if (typed && !Baseline.unsay(r.p, of)) {
            List<String> now = new ArrayList<>(List.of(Names.qn(f)));
            for (Function g : returns(r, f, false)) now.add(Names.qn(g));
            r.notes.add(Req.few(now) + (now.size() == 1 ? " returns now" : " return now") + ": the prototype has no __noreturn");
        } else if (f.hasNoReturn()) {
            r.notes.add(Names.qn(f) + " never returns still, which a prototype without __noreturn doesn't change: `gd fn noret --off` does");
        }
    }

    /** How C, compilers and other tools write that in a prototype. */
    private static final Pattern NORETURN = Pattern.compile("(?<!\\w)(?:__attribute__\\s*\\(\\(\\s*(?:__)?noreturn(?:__)?\\s*\\)\\)"
        + "|__declspec\\s*\\(\\s*noreturn\\s*\\)|\\[\\[\\s*(?:noreturn|_Noreturn)\\s*\\]\\]|(?:_Noreturn|__noreturn|noreturn)(?!\\w))");

    private static JsonObject setSignature(Req r) throws Exception {
        Program p = r.p;
        String target = r.opt("target"), sig = r.opt("signature");
        if (target == null || sig == null) throw Err.badArgs("target and signature required");
        Function f = r.functionItself("target");
        FunctionDefinitionDataType def;
        FunctionSignatureParser parser = new FunctionSignatureParser(p.getDataTypeManager(), null);
        Quoted quoted = new Quoted();
        String text = Resolve.plainC(quoted.hide(sig));
        Matcher says = NORETURN.matcher(text);
        boolean never = says.find();
        String c = never ? says.replaceAll(" ").replaceAll("\\s+", " ").trim() : text;
        // A calling convention before the parameters (`int __stdcall
        // f(int n)`): the parser reads none. `syscall(` is a function's name.
        String conv = null;
        int open = c.indexOf('(');
        for (String cc : p.getFunctionManager().getCallingConventionNames()) {
            Matcher m = Pattern.compile("(?<!\\w)" + Pattern.quote(cc) + (cc.startsWith("__") ? "(?!\\w)" : "(?=\\s+\\w)")).matcher(c);
            if (m.find() && (open < 0 || m.start() < open)) {
                conv = cc;
                c = (c.substring(0, m.start()) + " " + c.substring(m.end())).replaceAll("\\s+", " ").trim();
                break;
            }
        }
        try {
            // A type by its path, or a name in backquotes: Ghidra's parser
            // can read neither.
            String all = quoted.shown(c);
            boolean own = !all.equals(c) || c.matches("(?s).*(?:^|[\\s(,])/.*");
            FunctionDefinitionDataType d = own ? new TypeC(p).function(all) : null;
            def = d != null ? d : parser.parse(f.getSignature(), all);
        } catch (Err e) {
            throw e;
        } catch (Exception e) {
            // A prototype without the name: `int (char *s)`.
            int paren = c.indexOf('(');
            try {
                if (paren < 0) throw e;
                def = parser.parse(f.getSignature(), c.substring(0, paren).trim() + " " + f.getName() + c.substring(paren));
            } catch (Exception again) {
                Err err = Err.badArgs("cannot parse the prototype: " + e.getMessage());
                // `__word` before the parameters: a convention this program lacks.
                if (conv == null && paren > 0 && c.substring(0, paren).matches(".*\\b__\\w+\\b.*")) {
                    throw err.hint("calling conventions here: " + String.join(", ", p.getFunctionManager().getCallingConventionNames()));
                }
                throw err.hint("`gd type ls NAME` finds a type");
            }
        }
        if (def == null) throw Err.badArgs("cannot parse the prototype: " + sig);
        // An "unknown" convention inherited from the old signature locks
        // custom storage the decompiler can't model; use the compiler default.
        String cc = def.getCallingConventionName();
        if (conv != null) {
            def.setCallingConvention(conv);
        } else if (cc == null || cc.isEmpty() || cc.equals(Function.UNKNOWN_CALLING_CONVENTION_STRING)) {
            try {
                def.setCallingConvention(p.getCompilerSpec().getDefaultCallingConvention().getName());
            } catch (Exception ignored) {}
        }
        FunctionDefinitionDataType proto = def;
        boolean chosen = conv != null;
        r.tx("Set prototype of " + Names.qn(f), () -> {
            Declared.keepingComments(f, () -> {
                if (!new ApplyFunctionSignatureCmd(f.getEntryPoint(), proto, SourceType.USER_DEFINED).applyTo(p, r.m)) {
                    throw new RuntimeException("signature application failed");
                }
            });
            if (!chosen) Variadics.set(f);
            if (never) {
                Baseline.typed(p, Prog.thunkBase(f), true);
                returns(r, f, true);
            } else {
                typed(r, f);
            }
        });
        JsonObject d = Json.obj("signature_set", true, "function", Names.qn(f));
        try { d.addProperty("signature", f.getPrototypeString(false, false)); } catch (Exception ignored) {}
        return d;
    }
}
