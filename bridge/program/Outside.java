package bridge.program;

import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;

import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;

import bridge.Err;
import bridge.Json;
import bridge.Registry;
import bridge.Req;
import bridge.cxx.ClassTypes;
import bridge.cxx.Mangled;
import bridge.cxx.VtableReader;
import bridge.cxx.Vtables;
import bridge.objc.Metadata;
import bridge.objc.Prototypes;
import bridge.work.Baseline;
import bridge.xnu.Dispatch;

import ghidra.app.plugin.core.analysis.NoReturnFunctionAnalyzer;
import ghidra.app.util.NamespaceUtils;
import ghidra.app.util.SymbolPath;
import ghidra.app.util.demangler.DemangledObject;
import ghidra.app.util.importer.MessageLog;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.Memory;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.symbol.ExternalLocation;
import ghidra.program.model.symbol.ExternalLocationIterator;
import ghidra.program.model.symbol.Namespace;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.SourceType;
import ghidra.program.model.symbol.Symbol;
import ghidra.program.model.symbol.SymbolTable;
import ghidra.program.model.symbol.SymbolUtilities;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

/** Names for the addresses a program uses in other images: one kext's of
 *  the kernel. */
public final class Outside {
    private Outside() {}

    public static void register(Registry r) {
        r.prog("symbol_outside", "List the addresses from `start` to `end` the program uses outside its memory", Outside::used);
        r.prog("symbol_names", "Name addresses as the program does", Outside::names);
        r.prog("symbol_copy", "Name addresses outside the program's memory", Outside::copy);
    }

    private static JsonObject used(Req r) throws Exception {
        JsonArray out = new JsonArray();
        for (Address a : used(r, new AddressSet(r.addr("start"), r.addr("end")))) out.add(a.toString());
        return Json.obj("addresses", out);
    }

    /** What references go to, and the pointers in data: Ghidra makes no
     *  reference of one out of memory that analysis typed nothing at. */
    private static Set<Address> used(Req r, AddressSetView range) throws Exception {
        Program p = r.p;
        Memory mem = p.getMemory();
        Set<Address> found = new TreeSet<>();
        for (Address a : p.getReferenceManager().getReferenceDestinationIterator(range, true)) {
            r.checkCancelled();
            if (!mem.contains(a)) found.add(a);
        }
        VtableReader.Words words = new VtableReader.Words(p);
        words.scan(r.m, (slot, v) -> {
            Address a = words.addr(v);
            if (a != null && range.contains(a) && !mem.contains(a)) found.add(a);
        });
        return found;
    }

    /** Whether `a` is out of memory and the program uses it. */
    public static boolean uses(Req r, Address a) throws Exception {
        return !r.p.getMemory().contains(a) && !used(r, new AddressSet(a)).isEmpty();
    }

    /** Whether most of what the program calls in other images has no name:
     *  a kext out of a kernelcache, before `sym copy`. */
    public static boolean unnamed(Program p, TaskMonitor m) throws CancelledException {
        int named = 0, all = 0;
        for (Address a : p.getReferenceManager().getReferenceDestinationIterator(Prog.outside(p), true)) {
            m.checkCancelled();
            boolean called = false;
            for (Reference x : p.getReferenceManager().getReferencesTo(a)) called |= x.getReferenceType().isFlow();
            if (!called) continue;
            Symbol s = p.getSymbolTable().getPrimarySymbol(a);
            all++;
            if (s != null && !s.isDynamic() && s.getSource() != SourceType.DEFAULT) named++;
        }
        for (String lib : p.getExternalManager().getExternalLibraryNames()) {
            for (ExternalLocationIterator it = p.getExternalManager().getExternalLocations(lib); it.hasNext(); ) {
                m.checkCancelled();
                all++;
                if (it.next().getSource() != SourceType.DEFAULT) named++;
            }
        }
        return named < all - named;
    }

    /** The user's name for `a`, which the program `uses`: a function's when
     *  it calls it or a class inherits it. */
    public static Symbol define(Program p, Address a, String name) throws Exception {
        boolean code = !Vtables.of(p).slotsOf(a).isEmpty();
        for (Reference x : p.getReferenceManager().getReferencesTo(a)) code |= x.getReferenceType().isFlow();
        if (!code) return p.getSymbolTable().createLabel(a, name, SourceType.USER_DEFINED);
        return p.getFunctionManager().createFunction(name, a, new AddressSet(a), SourceType.USER_DEFINED).getSymbol();
    }

    /** Each of `addresses` a loader, analysis or the user named: the
     *  mangled name when it has one, and whether it is code. */
    private static JsonObject names(Req r) throws Exception {
        Program p = r.p;
        JsonArray rows = new JsonArray();
        String[] all = r.strs("addresses");
        if (all == null) throw Err.badArgs("addresses required");
        for (String t : all) {
            r.checkCancelled();
            Address a = Resolve.addr(p, t);
            Symbol s = p.getSymbolTable().getPrimarySymbol(a);
            if (s == null || s.isDynamic() || s.getSource() == SourceType.DEFAULT) continue;
            String mangled = s.getSource() == SourceType.USER_DEFINED ? null : Names.mangledAlias(p, a);
            MemoryBlock b = p.getMemory().getBlock(a);
            rows.add(Json.obj("address", a, "name", mangled != null ? mangled : Names.qn(s),
                "code", p.getFunctionManager().getFunctionAt(a) != null || (b != null && b.isExecute())));
        }
        return Json.rows(rows);
    }

    /** `names`: {address, name, code} each, `from` whom. A name the user
     *  set stays (`kept`); a class's inherited `slots` take theirs. They are
     *  the loader's kind of name, no work of the user's: `gd export` leaves
     *  them out. With them a kext's calls into the kernel have names, one of
     *  which hands over its external methods: the pass that reads those,
     *  which found none at import, runs again (`dispatch_tables`,
     *  `external_methods_named`). */
    private static JsonObject copy(Req r) throws Exception {
        Program p = r.p;
        JsonElement all = r.a.get("names");
        if (all == null || !all.isJsonArray()) throw Err.badArgs("names required");
        String from = r.str("from");
        int[] n = new int[3];
        AddressSet named = new AddressSet();
        Map<String, Integer> found = new TreeMap<>();
        r.tx("Copy names from " + from, () -> {
            Baseline.Before before = Baseline.now(p);
            for (JsonElement e : all.getAsJsonArray()) {
                r.checkCancelled();
                JsonObject o = e.getAsJsonObject();
                Address a = Resolve.addr(p, o.get("address").getAsString());
                if (p.getMemory().contains(a)) continue; // the program's own
                Symbol s = p.getSymbolTable().getPrimarySymbol(a);
                if (s != null && s.getSource() == SourceType.USER_DEFINED) {
                    n[1]++;
                } else if (name(p, a, s, o.get("name").getAsString(), o.get("code").getAsBoolean())) {
                    n[0]++;
                    named.add(a);
                }
            }
            if (n[0] == 0) return;
            // those that don't return (`_abort`, `_panic`), by Ghidra's list
            new NoReturnFunctionAnalyzer().added(p, named, r.m, new MessageLog());
            n[2] = ClassTypes.slots(p, r.m);
            Dispatch.run(p, r.m, found);
            Metadata.renew(p);
            Variadics.all(p, r.m);
            Prototypes.all(p, r.m); // the messages the names tell of
            Baseline.add(p, before, found);
        });
        JsonObject d = Json.obj("named", n[0], "kept", n[1] == 0 ? null : n[1], "slots", n[2] == 0 ? null : n[2]);
        found.forEach(d::addProperty);
        return d;
    }

    /** Name `a`, whose symbol is `was`: false when it has that name. Code
     *  is a function of one byte, as the loader makes an import's stub: the
     *  decompiler names a call by its function alone. It gets no signature
     *  of a mangled name's types, which don't say whether a method takes
     *  `this`. */
    private static boolean name(Program p, Address a, Symbol was, String name, boolean code) throws Exception {
        SymbolTable st = p.getSymbolTable();
        DemangledObject d = Names.looksMangled(name) ? Names.demangle(p, Mangled.itanium(name)) : null;
        Namespace ns;
        String simple;
        if (d != null) {
            ns = DemangledObject.createNamespace(p, d.getNamespace(), null, false);
            simple = d.getName();
        } else {
            SymbolPath path = new SymbolPath(name);
            ns = NamespaceUtils.createNamespaceHierarchy(path.getParentPath(), p.getGlobalNamespace(), p, SourceType.IMPORTED);
            simple = path.getName();
        }
        simple = SymbolUtilities.replaceInvalidChars(simple, true);
        // What a stub in the program jumps to (`thunk_EXT_FUN_…`) is an
        // import with that address.
        boolean stubs = false;
        for (ExternalLocationIterator it = p.getExternalManager().getExternalLocations(a); it.hasNext(); ) {
            ExternalLocation x = it.next();
            if (x.getSource() != SourceType.DEFAULT) continue;
            Namespace lib = NamespaceUtils.getLibrary(x.getParentNameSpace());
            x.setName(NamespaceUtils.createNamespaceHierarchy(path(ns), lib, p, SourceType.IMPORTED), simple, SourceType.IMPORTED);
            stubs = true;
        }
        Function f = p.getFunctionManager().getFunctionAt(a);
        if (!stubs && was != null && was.getSource() != SourceType.DEFAULT && was.getName().equals(simple)
                && was.getParentNamespace().equals(ns) && (f != null || !code)) return false;
        if (f != null) {
            f.getSymbol().setNameAndNamespace(simple, ns, SourceType.IMPORTED);
        } else if (code) {
            p.getFunctionManager().createFunction(simple, ns, a, new AddressSet(a), SourceType.IMPORTED);
        } else {
            st.createLabel(a, simple, ns, SourceType.IMPORTED).setPrimary();
        }
        if (d != null) st.createLabel(a, name, null, SourceType.IMPORTED); // found by it, as the loader's are
        return true;
    }

    /** `ns` as a path; null for the global namespace, as it takes that. */
    private static String path(Namespace ns) {
        return ns.isGlobal() ? null : ns.getName(true);
    }
}
