package bridge.program;

import java.util.ArrayList;
import java.util.Collection;
import java.util.List;

import ghidra.app.util.demangler.DemangledFunction;
import ghidra.app.util.demangler.DemangledObject;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Parameter;
import ghidra.program.model.listing.Program;
import ghidra.program.model.symbol.Symbol;

/** Functions of one name, told apart by their parameters:
 *  `OSObject::release(int)`. */
final class Overloads {
    private Overloads() {}

    /** Where the parameters start in `name`; -1 when it has none. */
    static int at(String name) {
        String t = name.stripTrailing();
        if (t.endsWith(" const")) t = t.substring(0, t.length() - 6).stripTrailing();
        if (!t.endsWith(")")) return -1;
        int depth = 0;
        for (int i = t.length() - 1; i > 0; i--) {
            char c = t.charAt(i);
            if (c == ')') depth++;
            else if (c == '(' && --depth == 0) return i;
        }
        return -1;
    }

    /** Those of `named` whose parameters are as `name` has them; a `const`
     *  after them counts where it is all that tells two apart. */
    static List<Symbol> pick(Program p, String name, Collection<Symbol> named) {
        String want = plain(name.substring(at(name)));
        List<Symbol> out = new ArrayList<>(), exact = new ArrayList<>();
        for (Symbol s : named) {
            String has = plain(parameters(p, s));
            if (has.equals(want)) exact.add(s);
            if (has.replaceAll("const$", "").equals(want.replaceAll("const$", ""))) out.add(s);
        }
        return exact.isEmpty() ? out : exact;
    }

    /** `(int, char *)`, by its mangled name, else by its signature; "" for
     *  what is no function. */
    private static String parameters(Program p, Symbol s) {
        String mangled = Names.looksMangled(s.getName()) ? s.getName() : Names.mangledAlias(p, s.getAddress());
        DemangledObject d = mangled == null ? null : Names.demangle(p, mangled);
        if (d instanceof DemangledFunction f) {
            String said = f.getSignature(false);
            int at = at(said);
            if (at >= 0) return said.substring(at) + (f.isTrailingConst() && !said.endsWith("const") ? " const" : "");
        }
        Function f = p.getFunctionManager().getFunctionAt(s.getAddress());
        if (f == null) return "";
        List<String> types = new ArrayList<>();
        for (Parameter a : f.getParameters()) if (!a.isAutoParameter()) types.add(a.getDataType().getDisplayName());
        return "(" + String.join(",", types) + ")";
    }

    /** A function's name with its parameters, as a target takes it back. */
    static String said(Function f) {
        return Names.qn(f) + parameters(f.getProgram(), f.getSymbol()).replaceAll("\\s+", " ");
    }

    private static String plain(String parameters) {
        String t = parameters.replaceAll("\\s+", "");
        return t.startsWith("(void)") ? "()" + t.substring(6) : t;
    }
}
