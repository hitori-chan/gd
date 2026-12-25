package bridge.cxx;

import java.util.*;

import bridge.program.Names;

import ghidra.app.util.demangler.DemangledFunction;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Program;
import ghidra.program.model.symbol.ExternalLocation;
import ghidra.program.model.symbol.ExternalManager;
import ghidra.program.model.symbol.Symbol;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

/** Which vtables could be a base class's of which: a registered class's
 *  bases are its registration's (Metaclasses); another's could be any
 *  whose slots are a prefix of its own, each the same function, an
 *  override of the same method, or open in the base (pure virtual, or
 *  outside the program: inherited from another image). And what the
 *  program knows of other images' classes: their methods it imports, and
 *  the bases there its classes register. */
public final class Lineage {
    /** libkern's root classes' virtual methods, as first declared (xnu's
     *  OSMetaClass.h, OSObject.h): every IOKit class has them. */
    static final List<String> LIBKERN = List.of(
        "_ZNK15OSMetaClassBase7releaseEv",
        "_ZNK15OSMetaClassBase6retainEv",
        "_ZNK15OSMetaClassBase7releaseEi",
        "_ZNK15OSMetaClassBase14getRetainCountEv",
        "_ZNK15OSMetaClassBase12getMetaClassEv",
        "_ZNK15OSMetaClassBase9isEqualToEPKS_",
        "_ZNK15OSMetaClassBase9serializeEP11OSSerialize",
        "_ZNK15OSMetaClassBase12taggedRetainEPKv",
        "_ZNK15OSMetaClassBase13taggedReleaseEPKv",
        "_ZNK15OSMetaClassBase13taggedReleaseEPKvi",
        "_ZN8OSObject4initEv",
        "_ZN8OSObject4freeEv",
        "_ZNK11OSMetaClass5allocEv");

    final Program p;
    final Vtables vts;
    final Metaclasses regs;
    private final Map<String, List<Mangled.Method>> imports = new HashMap<>(); // by own name
    private final List<String> parents; // classes whose gMetaClass is imported: bases in another image
    private final Map<Address, Mangled.Method> methods = new HashMap<>();
    private final Map<Address, String> classes = new HashMap<>();
    private final Set<String> tabled = new HashSet<>(); // classes with a vtable here

    Lineage(Program p, Vtables vts, TaskMonitor mon) throws CancelledException {
        this.p = p;
        this.vts = vts;
        regs = Metaclasses.of(p, mon);
        Set<String> ps = new TreeSet<>();
        ExternalManager em = p.getExternalManager();
        for (Symbol s : p.getSymbolTable().getExternalSymbols()) {
            ExternalLocation el = em.getExternalLocation(s);
            String n = el != null && el.getOriginalImportedName() != null ? el.getOriginalImportedName() : s.getName();
            String c = Metaclasses.metaclass(n);
            Mangled.Method im = c == null ? Mangled.method(n) : null;
            if (c != null) ps.add(c);
            else if (im != null) imports.computeIfAbsent(im.own(), k -> new ArrayList<>()).add(im);
        }
        for (Metaclasses.Registration r : regs.byClass.values()) {
            if (r.base() != null && !regs.byClass.containsKey(r.base())) ps.add(r.base());
        }
        parents = List.copyOf(ps);
        for (Vtables.Vtable vt : vtables()) {
            String c = classOf(vt);
            if (c != null) tabled.add(c);
        }
    }

    /** Every vtable, by class. */
    List<Vtables.Vtable> vtables() {
        List<Vtables.Vtable> out = new ArrayList<>();
        for (Vtables.Cls c : vts.classes) out.addAll(c.vtables());
        return out;
    }

    /** The slot's method by its mangled name: the function's, or the
     *  import's; null if none. */
    Mangled.Method method(Vtables.Entry e) {
        if (e.symbol() != null) return pure(e) ? null : Mangled.method(e.symbol());
        Address a = e.target();
        if (a == null) return null;
        return methods.computeIfAbsent(a, k -> {
            Function g = p.getFunctionManager().getFunctionAt(k);
            return g == null ? null : Mangled.method(Ptrauth.mangledAt(p, g.getEntryPoint()));
        });
    }

    /** The class a vtable's symbol names, as nested-name components. */
    String classOf(Vtables.Vtable vt) {
        return classes.computeIfAbsent(vt.start(), k -> Mangled.vtableClass(Ptrauth.mangledAt(p, k)));
    }

    /** The slot names no method here: pure virtual, or outside the program. */
    boolean open(Vtables.Entry e) {
        return pure(e) || (e.target() != null && p.getMemory().getBlock(e.target()) == null);
    }

    static boolean pure(Vtables.Entry e) {
        return e.imported() != null && pure(e.imported());
    }

    static boolean pure(String method) {
        return method.replaceFirst("^_+", "").equals("cxa_pure_virtual");
    }

    /** -1 when `base` cannot be `derived`'s base class, else how many
     *  of its slots agree in functions of this program (the same, or
     *  overridden), not open ones. */
    int evidence(Vtables.Vtable derived, Vtables.Vtable base) {
        String known = classOf(derived);
        boolean registered = known != null && regs.byClass.containsKey(known);
        if (registered && !regs.ancestors(known).contains(classOf(base))) return -1;
        List<Vtables.Entry> d = derived.entries(), b = base.entries();
        if (b.size() > d.size() && !registered) return -1;
        int agree = 0;
        for (int i = 0; i < Math.min(b.size(), d.size()); i++) {
            Vtables.Entry be = b.get(i), de = d.get(i);
            if (open(be)) continue;
            if (!Objects.equals(be.target(), de.target()) || !Objects.equals(be.imported(), de.imported())) {
                Mangled.Method bm = method(be), dm = method(de);
                if (bm == null || dm == null || !sameMethod(p, bm, dm)) {
                    if (registered) continue;
                    return -1;
                }
            }
            agree++;
        }
        return agree;
    }

    /** `cls` and its registered bases, nearest first (Metaclasses.ancestors):
     *  only `cls` for a class without a registration. */
    List<String> ancestors(String cls) {
        return cls == null ? List.of() : regs.ancestors(cls);
    }

    /** `cls`'s registered bases in this image whose vtable the compiler
     *  left out (an abstract class's: no constructor of its own kept). */
    List<String> untabled(String cls) {
        if (cls == null || !regs.byClass.containsKey(cls)) return List.of();
        return regs.ancestors(cls).stream().filter(a -> regs.byClass.containsKey(a) && !tabled.contains(a)).toList();
    }

    /** The bases of a registered class in another image: the one its
     *  registration names, or, unnamed, any whose gMetaClass the image
     *  imports. */
    List<String> outside(String cls) {
        if (cls == null || !regs.byClass.containsKey(cls)) return List.of();
        List<String> chain = regs.ancestors(cls);
        String last = chain.get(chain.size() - 1);
        if (!regs.byClass.containsKey(last)) return List.of(last);
        return regs.byClass.get(last).external() ? parents : List.of();
    }

    /** Names `m` may have been first declared as in another image: a
     *  libkern root class's method or an import that is the same method,
     *  or `m` in a base of `cls` there. None outside an IOKit image. */
    List<String> foreign(Mangled.Method m, String cls) {
        if (regs.byClass.isEmpty() && parents.isEmpty()) return List.of();
        Set<String> out = new LinkedHashSet<>();
        for (String r : LIBKERN) {
            Mangled.Method rm = Mangled.method(r);
            if (rm != null && sameMethod(p, m, rm)) out.add(r);
        }
        for (Mangled.Method im : imports.getOrDefault(m.own(), List.of())) {
            if (sameMethod(p, m, im)) out.add(im.name());
        }
        for (String b : outside(cls)) {
            String n = m.renamed(b);
            if (n != null) out.add(n);
        }
        return List.copyOf(out);
    }

    /** `a` and `b` name the same method, each in its class: the same name
     *  and qualifiers, and the same parameters (spelled alike, or alike
     *  once demangled: a back-reference to the class spells differently). */
    static boolean sameMethod(Program p, Mangled.Method a, Mangled.Method b) {
        if (!a.head().equals(b.head())) return false;
        if (a.rest().equals(b.rest())) return true;
        if (!a.own().equals(b.own())) return false;
        String pa = parameters(p, a.name());
        return pa != null && pa.equals(parameters(p, b.name()));
    }

    private static String parameters(Program p, String mangled) {
        try {
            if (Names.demangle(p, mangled) instanceof DemangledFunction d) return d.getParameterString();
        } catch (Exception ignored) {}
        return null;
    }
}
