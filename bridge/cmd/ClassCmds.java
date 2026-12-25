package bridge.cmd;

import java.util.*;
import java.util.stream.Collectors;

import com.google.gson.JsonArray;
import com.google.gson.JsonObject;

import bridge.Err;
import bridge.Json;
import bridge.Page;
import bridge.Registry;
import bridge.Req;
import bridge.cxx.Mangled;
import bridge.cxx.Metaclasses;
import bridge.cxx.Ptrauth;
import bridge.cxx.Vtables;
import bridge.objc.ClassRows;
import bridge.program.Bytes;
import bridge.program.Names;
import bridge.program.Outside;
import bridge.program.Suggest;
import bridge.xnu.ExternalMethods;

import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Program;

/** C++ classes from the Itanium ABI's RTTI (GCC, Clang): each class whose
 *  typeinfo is in the program, its bases, and its vtables with their
 *  slot counts — what a stripped binary keeps of its classes; the
 *  classes only a vtable symbol names (built without RTTI: a kext); and an
 *  IOKit image's OSMetaClass registrations, which name a class's base and
 *  object size (Metaclasses), also for a class whose vtable the compiler
 *  left out (abstract). A registered class's `C::MetaClass` is not a row
 *  of its own: its vtable is C's `metaclass`. Vtables reads them.
 *  Objective-C's classes are rows too (ClassRows). Read-only: nothing is
 *  labeled. */
public final class ClassCmds {
    private ClassCmds() {}

    public static void register(Registry r) {
        r.prog("classes", "Classes from RTTI, vtable symbols, OSMetaClass registrations and Objective-C's metadata",
            ClassCmds::classes);
        r.prog("external_methods", "IOKit user clients' external methods: selector, handler, checks", ClassCmds::external);
        r.prog("class_slots", "A class's vtable slots, or an Objective-C one's selectors, and what each holds", ClassCmds::slots);
    }

    /** One row per selector of each external method table: what checks its
     *  caller's arguments, and what handles it (no `target`: the client
     *  itself, past the checks). What a side leaves out must be empty. */
    private static JsonObject external(Req r) throws Exception {
        Page pg = r.page(1000);
        List<ExternalMethods.Table> all = ExternalMethods.of(r.p, r.m);
        if (all.isEmpty() && !Metaclasses.of(r.p, r.m).byClass.isEmpty() && Outside.unnamed(r.p, r.m)) {
            r.notes.add("the kernel's functions have no names here, so a call that hands one a table isn't seen: `gd sym copy KERNELCACHE` names them");
        }
        for (ExternalMethods.Table t : all) {
            if (!pg.matches(t.cls() == null ? "" : t.cls())) continue;
            // the function that hands the table over, when the class doesn't say it
            String by = Names.qn(t.by());
            if (t.cls() != null && by.equals(t.cls() + "::externalMethod")) by = null;
            String from = by;
            for (ExternalMethods.Entry e : t.entries()) {
                if (!pg.add(() -> Json.obj("address", e.handler(), "class", t.cls(), "selector", e.selector(),
                        "target", e.handler() == null ? null : Names.locOf(r.p, e.handler()),
                        "scalars_in", checked(e.scalarsIn()), "size_in", checked(e.sizeIn()),
                        "scalars_out", checked(e.scalarsOut()), "size_out", checked(e.sizeOut()),
                        "async", e.async() ? true : null, "entitlement", e.entitlement(), "table", t.at(), "by", from))) return pg.done();
            }
        }
        return pg.done();
    }

    private static Object checked(long n) {
        return n == 0 ? null : n == ExternalMethods.ANY ? "any" : n;
    }

    /** One row per slot of the class's primary vtable: its offset (the
     *  constant in `(*(code **)(*this + slot))`), its address, and what it
     *  holds: a function here, an import (a base's method in another
     *  image), or nothing. An Objective-C class's: its selectors
     *  (ClassRows). */
    private static JsonObject slots(Req r) throws Exception {
        Program p = r.p;
        String name = r.str("class");
        List<Vtables.Cls> all = withBases(p, r), named = all.stream().filter(x -> x.name().equals(name)).toList();
        if (named.isEmpty()) {
            JsonArray methods = ClassRows.slots(p, name);
            if (methods != null) return Json.rows(methods);
            List<String> names = new ArrayList<>(all.stream().map(Vtables.Cls::name).toList());
            names.addAll(ClassRows.all(p).keySet());
            throw Err.notFound("no class " + name + " with a vtable").hint(Suggest.hint(Suggest.close(names, name)));
        }
        List<Vtables.Cls> tabled = named.stream().filter(x -> !x.vtables().isEmpty()).toList();
        if (tabled.size() > 1) { // two files' own, in their anonymous namespaces
            r.notes.add(tabled.size() + " classes have the name " + name + ": their vtables are at "
                + tabled.stream().map(x -> x.vtables().get(0).point().toString()).collect(Collectors.joining(", ")));
        }
        JsonArray rows = new JsonArray();
        for (Vtables.Cls c : tabled) slots(p, c, null, c.vtables(), rows);
        if (!tabled.isEmpty()) return Json.rows(rows);
        Vtables.Cls c = named.get(0), holds = deriving(all, c, r);
        if (holds == null) throw Err.notFound(name + " has no vtable here, nor has a class deriving from it");
        // the part of it that is `c`: a second base's, else the first
        List<Vtables.Vtable> second = holds.vtables().stream().filter(v -> name.equals(v.base())).toList(),
            first = holds.vtables().stream().filter(v -> v.offset() == 0).toList();
        if (second.isEmpty() && holds.vtables().size() > 1 && !begins(all, holds, name)) {
            throw Err.notFound(name + " has no vtable here, and which of " + holds.name() + "'s, a class deriving from it, is for it isn't known")
                .hint("`gd class slots '" + holds.name() + "'` has them all");
        }
        slots(p, holds, holds.name(), second.isEmpty() ? first : second, rows);
        return Json.rows(rows);
    }

    /** An object of `of` begins with its base `name`, the first one's first
     *  one, and so on. */
    private static boolean begins(List<Vtables.Cls> all, Vtables.Cls of, String name) {
        Map<String, String> first = new HashMap<>();
        for (Vtables.Cls c : all) if (c.first() != null) first.putIfAbsent(c.name(), c.first());
        String at = of.name();
        for (int i = 0; at != null && i <= first.size(); i++, at = first.get(at)) if (at.equals(name)) return true;
        return false;
    }

    /** The rows of `tables`; `as`: the class whose they are, when that isn't
     *  the one asked for. */
    private static void slots(Program p, Vtables.Cls c, String as, List<Vtables.Vtable> tables, JsonArray rows) {
        int w = p.getDefaultPointerSize();
        for (Vtables.Vtable vt : tables) {
            boolean first = vt == tables.get(0);
            for (int i = 0; i < vt.entries().size(); i++) {
                Vtables.Entry e = vt.entries().get(i);
                String target = e.target() != null ? Names.locOf(p, e.target()) : e.imported();
                rows.add(Json.obj("address", e.cell(), "slot", Bytes.hex((long) i * w), "value", e.target(), "target", target,
                    "class", as, "base", first ? null : vt.base(), "offset", first ? null : vt.offset()));
            }
        }
    }

    /** The classes with the bases IOKit registers for them, and those it
     *  registers that have no vtable here. */
    private static List<Vtables.Cls> withBases(Program p, Req r) throws Exception {
        Map<String, List<String>> bases = new TreeMap<>();
        for (Metaclasses.Registration reg : Metaclasses.of(p, r.m).byClass.values()) {
            bases.put(Metaclasses.name(p, reg.cls()), reg.base() == null ? List.of() : List.of(Metaclasses.name(p, reg.base())));
        }
        List<Vtables.Cls> out = new ArrayList<>();
        for (Vtables.Cls c : Vtables.of(p, r.m).classes) {
            List<String> registered = bases.remove(c.name());
            out.add(registered == null || !c.bases().isEmpty() ? c : new Vtables.Cls(c.name(), c.typeinfo(), registered, registered.isEmpty() ? null : registered.get(0), c.vtables()));
        }
        bases.forEach((name, of) -> out.add(new Vtables.Cls(name, null, of, of.isEmpty() ? null : of.get(0), List.of())));
        return out;
    }

    /** The nearest class with a vtable that derives from `c`, which has none
     *  (it is abstract, or no object of it is made here). */
    private static Vtables.Cls deriving(List<Vtables.Cls> all, Vtables.Cls c, Req r) throws Exception {
        Set<String> seen = new HashSet<>(Set.of(c.name()));
        for (Set<String> level = Set.of(c.name()); !level.isEmpty(); ) {
            Set<String> next = new LinkedHashSet<>();
            for (Vtables.Cls x : all) {
                r.checkCancelled();
                if (Collections.disjoint(x.bases(), level) || !seen.add(x.name())) continue;
                if (!x.vtables().isEmpty()) return x;
                next.add(x.name());
            }
            level = next;
        }
        return null;
    }

    private static JsonObject classes(Req r) throws Exception {
        Program p = r.p;
        Page pg = r.page(1000);
        Metaclasses regs = Metaclasses.of(p, r.m);
        // a registered class's metaclass goes on its row
        Map<String, Address> metaclass = new HashMap<>();
        List<Vtables.Cls> named = new ArrayList<>();
        for (Vtables.Cls c : Vtables.of(p, r.m).classes) {
            String outer = metaclassOf(p, c, regs);
            if (outer != null) metaclass.put(outer, c.vtables().get(0).point());
            else named.add(c);
        }
        // by name: the classes Vtables reads, then the registered ones it does not
        TreeMap<String, Page.RowFn> rows = new TreeMap<>();
        Set<String> seen = new HashSet<>();
        for (Vtables.Cls c : named) {
            Metaclasses.Registration reg = null;
            String own = null;
            for (Vtables.Vtable vt : c.vtables()) {
                String cls = Mangled.vtableClass(Ptrauth.mangledAt(p, vt.start()));
                if (cls == null || !seen.add(cls)) continue;
                if (own == null) own = cls;
                if (reg == null) reg = regs.byClass.get(cls);
            }
            Metaclasses.Registration found = reg;
            Address meta = own == null ? null : metaclass.get(own);
            // another of the name behind it: two files' own classes
            String key = rows.containsKey(c.name()) && c.typeinfo() != null ? c.name() + "\0" + c.typeinfo() : c.name();
            rows.putIfAbsent(key, () -> row(p, c, found, meta));
        }
        for (Metaclasses.Registration reg : regs.byClass.values()) {
            if (seen.contains(reg.cls())) continue;
            String name = Metaclasses.name(p, reg.cls());
            Address meta = metaclass.get(reg.cls());
            rows.putIfAbsent(name, () -> Json.obj("class", name, "bases", bases(p, reg), "size", reg.size(), "metaclass", meta));
        }
        ClassRows.all(p).forEach((name, row) -> rows.putIfAbsent(name, () -> row));
        for (Map.Entry<String, Page.RowFn> e : rows.entrySet()) {
            r.checkCancelled();
            if (!pg.matches(e.getKey().replaceFirst("\0.*", ""))) continue;
            if (!pg.add(e.getValue())) break;
        }
        return pg.done();
    }

    /** The registered class (nested-name components) whose metaclass `c`
     *  is: `C::MetaClass`, which IOKit's OSDeclareDefaultStructors declares
     *  in each class. Null for any other class. */
    private static String metaclassOf(Program p, Vtables.Cls c, Metaclasses regs) {
        String suffix = "9MetaClass";
        String cls = c.vtables().isEmpty() ? null : Mangled.vtableClass(Ptrauth.mangledAt(p, c.vtables().get(0).start()));
        if (cls == null || !cls.endsWith(suffix)) return null;
        String outer = cls.substring(0, cls.length() - suffix.length());
        return regs.byClass.containsKey(outer) ? outer : null;
    }

    private static JsonObject row(Program p, Vtables.Cls c, Metaclasses.Registration reg, Address metaclass) {
        JsonObject row = Json.obj("class", c.name(), "typeinfo", c.typeinfo());
        if (!c.bases().isEmpty()) {
            JsonArray bases = new JsonArray();
            c.bases().forEach(bases::add);
            row.add("bases", bases);
        } else if (reg != null && reg.base() != null) {
            row.add("bases", bases(p, reg));
        }
        if (reg != null && reg.size() != null) row.addProperty("size", reg.size());
        JsonArray secondary = new JsonArray();
        boolean primary = false;
        for (Vtables.Vtable vt : c.vtables()) {
            if (!primary && vt.offset() == 0) {
                primary = true;
                Json.putAll(row, "vtable", vt.point(), "slots", vt.entries().size());
            } else {
                secondary.add(Json.obj("vtable", vt.point(), "offset", vt.offset(), "slots", vt.entries().size()));
            }
        }
        if (!secondary.isEmpty()) row.add("secondary", secondary);
        if (metaclass != null) Json.put(row, "metaclass", metaclass);
        return row;
    }

    private static JsonArray bases(Program p, Metaclasses.Registration reg) {
        if (reg.base() == null) return null;
        JsonArray out = new JsonArray();
        out.add(Metaclasses.name(p, reg.base()));
        return out;
    }
}
