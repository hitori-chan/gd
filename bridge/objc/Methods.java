package bridge.objc;

import java.util.*;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Program;
import ghidra.program.model.symbol.SourceType;
import ghidra.program.model.symbol.Symbol;

/** Objective-C methods by the names the language gives them. Ghidra names a
 *  method `Store::save:`, an instance's and the class's own alike; gd
 *  prints and takes `-[Store save:]` and `+[Store open]`. */
public final class Methods {
    private Methods() {}

    /** `-[Store save:]`, `+[Store(Disk) open]`, in parts. */
    public record Name(boolean meta, String cls, String category, String selector) {
        @Override
        public String toString() {
            return (meta ? "+[" : "-[") + cls + (category == null ? "" : "(" + category + ")") + " " + selector + "]";
        }
    }

    private static final Pattern NAME = Pattern.compile("([-+])\\[([^\\s()\\]]+)(?:\\(([^)\\]]*)\\))?\\s+([^\\s\\]]+)\\s*\\]");

    /** `t` as a method's name, or null. */
    public static Name parse(String t) {
        Matcher m = t == null ? null : NAME.matcher(t.trim());
        return m != null && m.matches() ? new Name(m.group(1).equals("+"), m.group(2), m.group(3), m.group(4)) : null;
    }

    /** How many arguments a selector takes. */
    static int colons(String selector) {
        return (int) selector.chars().filter(c -> c == ':').count();
    }

    /** The method whose code starts at `a`, or null. */
    public static Name of(Program p, Address a) {
        Metadata.Method m = Metadata.of(p).at(a);
        return m == null ? null : new Name(m.meta(), m.cls().name, m.category(), m.selector());
    }

    /** What a symbol prints as when it is the name analysis gave a method:
     *  one somebody has renamed keeps the new name. Null for any other. */
    public static String name(Program p, Symbol s) {
        Metadata.Method m = Metadata.of(p).at(s.getAddress());
        if (m == null || s.getSource() == SourceType.USER_DEFINED) return null;
        // the file's own name for it has a `_` where Ghidra takes no space
        return s.getName().equals(m.selector()) || s.getName().equals(m.toString().replace(' ', '_')) ? m.toString() : null;
    }

    /** The code of the method `t` names, or null. A category's method goes
     *  by the class alone too. */
    public static Address named(Program p, String t) {
        Name n = parse(t);
        Metadata.Method m = n == null ? null : method(Metadata.of(p), n);
        return m == null ? null : m.at();
    }

    static Metadata.Method method(Metadata md, Name n) {
        Metadata.Cls c = md.classes.get(n.cls);
        if (c == null || n.category == null) return c == null ? null : c.method(n.selector, n.meta);
        for (Metadata.Method m : c.methods) {
            if (m.meta() == n.meta && m.selector().equals(n.selector) && n.category.equals(m.category())) return m;
        }
        return null;
    }
}
