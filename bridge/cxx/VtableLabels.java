package bridge.cxx;

import java.util.HashSet;
import java.util.Set;

import ghidra.app.util.NamespaceUtils;
import ghidra.program.model.listing.Program;
import ghidra.program.model.symbol.Namespace;
import ghidra.program.model.symbol.SourceType;
import ghidra.program.model.symbol.Symbol;
import ghidra.program.model.symbol.SymbolTable;
import ghidra.program.model.symbol.SymbolType;
import ghidra.util.exception.CancelledException;
import ghidra.util.exception.InvalidInputException;
import ghidra.util.task.TaskMonitor;

/** Labels where an object's vtable pointer points, `Foo::vftable` as
 *  Ghidra's own readers of RTTI call it, so that the C says whose table a
 *  constructor sets. In the Itanium ABI that is two words into
 *  `Foo::vtable`, and rows go on counting from there (Names.locOf). */
public final class VtableLabels {
    private static final String NAME = "vftable";

    private VtableLabels() {}

    /** Those of every class; how many had no name. */
    public static int run(Program p, TaskMonitor m) throws CancelledException {
        SymbolTable st = p.getSymbolTable();
        int n = 0;
        for (Vtables.Cls c : Vtables.of(p, m).classes) {
            Set<String> given = new HashSet<>(); // a base's while it is built inside another class is called the same
            for (Vtables.Vtable vt : c.vtables()) {
                m.checkCancelled();
                Symbol had = st.getPrimarySymbol(vt.point());
                if (had != null && !had.isDynamic() || vt.name().equals(vt.cls()) || !given.add(name(vt))) continue;
                try {
                    Namespace ns = NamespaceUtils.createNamespaceHierarchy(c.name(), null, p, SourceType.ANALYSIS);
                    if (ns.getSymbol().getSymbolType() == SymbolType.NAMESPACE) ns = NamespaceUtils.convertNamespaceToClass(ns);
                    st.createLabel(vt.point(), name(vt), ns, SourceType.ANALYSIS);
                    n++;
                } catch (InvalidInputException e) {
                    // a name Ghidra doesn't take: it stays without
                }
            }
        }
        return n;
    }

    /** Which of its class's `vt` is: the class's own, or a base's. Without
     *  the braces Ghidra has here, which its C prints as `_`. */
    static String name(Vtables.Vtable vt) {
        return vt.offset() == 0 ? NAME : NAME + (vt.base() != null ? "_for_" + vt.base() : "_at_" + -vt.offset());
    }

    /** `s` is inside a table that has a name of its own. */
    public static boolean inside(Program p, Symbol s) {
        return s.getSource() == SourceType.ANALYSIS && s.getName().startsWith(NAME) && !MsvcRtti.applies(p);
    }
}
