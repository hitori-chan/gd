package bridge.cmd;

import java.util.*;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import com.google.gson.JsonArray;
import com.google.gson.JsonObject;

import bridge.Err;
import bridge.Json;
import bridge.Registry;
import bridge.Req;
import bridge.code.Declared;
import bridge.program.Bytes;
import bridge.program.Names;
import bridge.program.Prog;
import bridge.program.Suggest;

import ghidra.app.decompiler.DecompileResults;
import ghidra.program.model.address.Address;
import ghidra.program.model.data.DataType;
import ghidra.program.model.lang.Register;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Parameter;
import ghidra.program.model.listing.Variable;
import ghidra.program.model.listing.VariableStorage;
import ghidra.program.model.pcode.HighFunction;
import ghidra.program.model.pcode.HighFunctionDBUtil;
import ghidra.program.model.pcode.HighSymbol;
import ghidra.program.model.symbol.SourceType;

/** A function's variables as the decompiler names them: list, rename,
 *  retype, comment. Renaming one the decompiler made up (`uVar1`, `local_14`) gives
 *  it a place in the database, as Ghidra's own rename does. */
public final class LvarCmds {
    private LvarCmds() {}

    public static void register(Registry r) {
        r.prog("variables", "A function's variables and arguments, as the decompiler names them", LvarCmds::list);
        r.prog("var_rename", "Rename a function's variable or argument", req -> update(req, true));
        r.prog("var_retype", "Set the type of a function's variable or argument", req -> update(req, false));
        r.prog("var_comment", "Comment a function's variable or argument", LvarCmds::comment);
    }

    private static JsonObject list(Req r) {
        Function f = r.function("target");
        HighFunction hf = high(r, f);
        Map<String, String> comments = new HashMap<>();
        for (Variable v : f.getAllVariables()) if (Declared.comment(v) != null) comments.put(v.getName(), v.getComment());
        JsonArray rows = new JsonArray();
        for (HighSymbol s : symbols(hf)) {
            String storage;
            try {
                storage = s.getStorage().toString();
            } catch (Exception e) {
                storage = null;
            }
            rows.add(Json.obj("name", s.getName(), "type", s.getDataType() == null ? null : s.getDataType().getDisplayName(),
                "kind", s.isParameter() ? "arg" : "local", "arg", s.isParameter() ? s.getCategoryIndex() + 1 : null,
                "storage", storage, "comment", comments.get(s.getName())));
        }
        return Json.rows(rows);
    }

    private static JsonObject update(Req r, boolean rename) throws Exception {
        String var = r.str("var");
        Function f = r.functionExact("target");
        String name = rename ? r.name("name") : null;
        DataType dt = rename ? null : r.type("type", "type");
        HighFunction hf = high(r, f);
        HighSymbol s = find(hf, var);
        String old = s.getName();
        r.note((rename ? "Rename " + old + " to " + name : "Retype " + old + " as " + dt.getDisplayName()) + " in " + Names.qn(f), () -> {
            Variable had = Declared.of(f, old);
            String comment = had instanceof Parameter ? null : Declared.comment(had);
            store(hf, s, name, dt);
            // Ghidra may have made the variable anew
            Variable now = comment == null ? null : Declared.of(f, rename ? name : old);
            if (now != null) now.setComment(comment);
        });
        JsonObject d = Json.obj("function", Names.qn(f), "var", old);
        if (rename) d.addProperty("name", name);
        else d.addProperty("type", dt.getDisplayName());
        return d;
    }

    /** `s` in the database; a null name or type stays as it is. */
    private static void store(HighFunction hf, HighSymbol s, String name, DataType dt) throws Exception {
        // An argument goes in with the others, as Ghidra's own rename puts
        // it, which makes them anew, without their comments.
        if (s.isParameter()) {
            Function f = hf.getFunction();
            SourceType was = f.getSignatureSource();
            Declared.keepingComments(f, () -> HighFunctionDBUtil.commitParamsToDatabase(hf, true,
                HighFunctionDBUtil.ReturnCommitOption.NO_COMMIT, was.isHigherPriorityThan(SourceType.ANALYSIS) ? was : SourceType.ANALYSIS));
        }
        HighFunctionDBUtil.updateDBVariable(s, name, dt, SourceType.USER_DEFINED);
    }

    /** One the database hasn't goes in by the name it has, which it keeps. */
    private static JsonObject comment(Req r) throws Exception {
        String var = r.str("var"), text = r.str("text");
        Function f = r.functionExact("target");
        HighFunction hf = high(r, f);
        HighSymbol s = find(hf, var);
        String name = s.getName();
        Variable had = Declared.of(f, name);
        if (had instanceof Parameter a && a.isAutoParameter()) {
            throw Err.badArgs("Ghidra keeps no comment on " + name + ", which the calling convention passes");
        }
        if (text.isEmpty() && Declared.comment(had) == null) throw Err.notFound(name + " in " + Names.qn(f) + " has no comment");
        r.note((text.isEmpty() ? "Remove the comment on " : "Comment on ") + name + " in " + Names.qn(f), () -> {
            if (had == null) store(hf, s, name, null);
            Variable v = Declared.of(f, name);
            if (v == null) throw Err.internal("Ghidra didn't keep " + name + " in " + Names.qn(f));
            v.setComment(text.isEmpty() ? null : text);
        });
        return Json.obj("function", Names.qn(f), "var", name, "comment", text.isEmpty() ? null : text);
    }

    private static HighFunction high(Req r, Function f) {
        String noCode = Prog.noCode(f);
        if (noCode != null) throw Err.badArgs(noCode);
        DecompileResults dr = DecompileCmds.decompile(r, f, r.integer("timeout_secs", 60));
        if (!DecompileCmds.completed(dr) || dr.getHighFunction() == null) {
            throw Err.internal("decompile failed for " + Names.qn(f)
                + (dr != null && dr.getErrorMessage() != null ? ": " + dr.getErrorMessage() : ""));
        }
        return dr.getHighFunction();
    }

    private static List<HighSymbol> symbols(HighFunction hf) {
        List<HighSymbol> out = new ArrayList<>();
        hf.getLocalSymbolMap().getSymbols().forEachRemaining(out::add);
        // Arguments first, in order; then locals by name.
        out.sort(Comparator.comparing((HighSymbol s) -> !s.isParameter())
            .thenComparingInt(s -> s.isParameter() ? s.getCategoryIndex() : 0)
            .thenComparing(HighSymbol::getName));
        return out;
    }

    /** Where a local is, as `find` takes it: `Stack[-0x14]:4`, or with a
     *  register the function's first use of it too, `EAX:4@+0x1c`. */
    public static String place(Variable v) {
        int first = v.getFirstUseOffset();
        return v.getVariableStorage() + (first == 0 ? "" : "@+" + Bytes.hex(first));
    }

    private static String place(HighSymbol s) {
        Address pc = s.getPCAddress();
        long first = pc == null ? 0 : pc.subtract(s.getHighFunction().getFunction().getEntryPoint());
        return s.getStorage() + (first == 0 ? "" : "@+" + Bytes.hex(first));
    }

    private static final Pattern PLACE = Pattern.compile("(?:(\\w+)|Stack\\[(-?0x[0-9a-f]+)\\]):\\d+(@\\+0x[0-9a-f]+)?");

    /** `s` has the register or the stack slot of the place `m`, first used
     *  there too. */
    private static boolean holds(HighSymbol s, Matcher m) {
        VariableStorage at = s.getStorage();
        if (!place(s).endsWith(m.group(3) == null ? "" + at : m.group(3))) return false;
        if (m.group(1) == null) {
            int offset = Integer.decode(m.group(2));
            return at.isStackStorage() && at.getStackOffset() <= offset && offset < at.getStackOffset() + at.size();
        }
        Register r = s.getProgram().getRegister(m.group(1));
        return r != null && at.isRegisterStorage() && at.getRegister().getBaseRegister().equals(r.getBaseRegister());
    }

    /** The variable `var` names: as dec prints it, aN for the Nth
     *  argument, or its place. */
    private static HighSymbol find(HighFunction hf, String var) {
        List<HighSymbol> all = symbols(hf);
        for (HighSymbol s : all) {
            if (s.getName().equals(var)) return s;
        }
        if (var.matches("a[1-9]\\d*")) {
            int n = Integer.parseInt(var.substring(1)) - 1;
            for (HighSymbol s : all) {
                if (s.isParameter() && s.getCategoryIndex() == n) return s;
            }
        }
        if (var.contains(":")) {
            for (HighSymbol s : all) {
                if (Prog.ok(() -> place(s).equals(var))) return s;
            }
            // A value without a place of its own has one worked out for it,
            // as when it goes in the database.
            for (HighSymbol s : all) {
                if (Prog.ok(() -> {
                    s.resolveStorage();
                    return place(s).equals(var);
                })) return s;
            }
            // A type made it longer or shorter: from `EAX:4` to `AL:1`.
            Matcher m = PLACE.matcher(var);
            if (m.matches()) for (HighSymbol s : all) {
                if (Prog.ok(() -> holds(s, m))) return s;
            }
        }
        List<String> names = new ArrayList<>();
        for (HighSymbol s : all) names.add(s.getName());
        throw Err.notFound("no variable " + var + " in " + Names.qn(hf.getFunction()))
            .hint(Suggest.hint(Suggest.close(names, var)))
            .hint("`gd lvar ls " + Names.qn(hf.getFunction()) + "` lists them");
    }
}
