package bridge.objc;

import java.util.ArrayList;
import java.util.List;

/** What a send may reach: the methods here (`methods`); `found`, the one
 *  its receiver's class has, and `name`, that one's name, or that of the
 *  method of another image; `sure`: no class deriving from the receiver's
 *  has its own. */
record Reach(List<Metadata.Method> methods, Metadata.Method found, String name, boolean sure) {
    /** The method to take it for a call of: its receiver's class's, or the
     *  only one with the selector. Null when nothing says. */
    Metadata.Method method() {
        return found != null ? found : name == null && methods.size() == 1 ? methods.get(0) : null;
    }

    static Reach of(Metadata md, Sends.Send s) {
        Flow.Obj to = s.receiver();
        if (to == null) return new Reach(md.withSelector(s.selector()), null, null, false);
        // up from the class, until one has the method or is of another image
        String at = to.cls();
        Metadata.Method found = null;
        for (int i = 0; i < Metadata.DEPTH; i++) {
            Metadata.Cls c = md.classes.get(at);
            found = c == null ? null : c.method(s.selector(), to.meta());
            if (found != null || c == null || c.base == null) break;
            at = c.base;
        }
        List<Metadata.Method> all = new ArrayList<>();
        if (found != null) all.add(found);
        if (!to.exact()) overrides(md, to.cls(), s.selector(), to.meta(), all, 0);
        // a class of another image: nothing says it has the method, when one deriving from it here does
        String name = found != null ? found.toString() : all.isEmpty() ? new Methods.Name(to.meta(), at, null, s.selector()).toString() : null;
        return new Reach(all, found, name, found != null ? all.size() == 1 : all.isEmpty());
    }

    private static void overrides(Metadata md, String cls, String selector, boolean meta, List<Metadata.Method> out, int depth) {
        for (Metadata.Cls c : md.derived(cls)) {
            Metadata.Method m = c.method(selector, meta);
            if (m != null && !out.contains(m)) out.add(m);
            if (depth < Metadata.DEPTH) overrides(md, c.name, selector, meta, out, depth + 1);
        }
    }

    /** Whether a send may be a call of the method `n` names, which no code
     *  here is: a class of another image has it, or a superclass. */
    static boolean mayBe(Metadata md, Sends.Send s, Methods.Name n) {
        Flow.Obj to = s.receiver();
        if (to == null) return true;
        if (to.meta() != n.meta()) return false;
        Metadata.Cls here = md.classes.get(n.cls());
        if (here != null && here.at != null) return derives(md, to.cls(), n.cls()) || derives(md, n.cls(), to.cls());
        return of(md, s).methods().isEmpty();
    }

    private static boolean derives(Metadata md, String cls, String from) {
        for (int i = 0; cls != null && i < Metadata.DEPTH; i++) {
            if (cls.equals(from)) return true;
            Metadata.Cls c = md.classes.get(cls);
            cls = c == null ? null : c.base;
        }
        return false;
    }
}
