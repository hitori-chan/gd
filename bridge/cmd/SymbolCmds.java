package bridge.cmd;

import java.util.*;

import com.google.gson.JsonObject;

import bridge.Err;
import bridge.Json;
import bridge.Page;
import bridge.Registry;
import bridge.Req;
import bridge.program.Elf;
import bridge.program.Imports;
import bridge.program.Names;
import bridge.program.Outside;
import bridge.program.Prog;
import bridge.program.Resolve;
import bridge.work.Baseline;

import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Program;
import ghidra.program.model.listing.Library;
import ghidra.program.model.symbol.Namespace;
import ghidra.program.model.symbol.SourceType;
import ghidra.program.model.symbol.Symbol;
import ghidra.program.model.symbol.SymbolTable;
import ghidra.program.model.symbol.SymbolType;
import ghidra.util.task.TaskMonitor;

/** Symbols, imports and exports. */
public final class SymbolCmds {
    private SymbolCmds() {}

    public static void register(Registry r) {
        r.prog("symbols", "List symbols", SymbolCmds::list);
        r.prog("symbol_rename", "Name an address: a function, a global or a label", SymbolCmds::rename);
        r.prog("symbol_delete", "Delete a symbol", SymbolCmds::delete);
    }

    private static JsonObject list(Req r) throws Exception {
        Program p = r.p;
        Page pg = r.page(1000);
        Imports imports = new Imports(p);
        Set<Address> exports = exported(p, r.m);
        SymbolTable st = p.getSymbolTable();
        for (Symbol s : r.bool("all", false) ? st.getAllSymbols(true) : st.getSymbolIterator()) {
            r.checkCancelled();
            if (!Prog.ok(() -> listed(s) && pg.matches(Names.qn(s)) && !imports.repeats(s))) continue;
            if (!pg.add(() -> {
                JsonObject row = row(s);
                if (s.isExternal()) {
                    row.addProperty("import", true);
                    Json.put(row, "address", imports.address(s));
                } else if (imports.data(s)) {
                    row.addProperty("import", true);
                } else if (exports.contains(s.getAddress()) && s.isPrimary()) {
                    row.addProperty("export", true);
                }
                return row;
            })) break;
        }
        return pg.done();
    }

    /** What the program exports: an ELF's dynamic symbols, else its
     *  external entry points (a Mach-O's exported symbols). */
    static Set<Address> exported(Program p, TaskMonitor m) throws Exception {
        Set<Address> out = new HashSet<>();
        List<Address> dyn = Elf.dynsymExports(p, m);
        if (dyn != null) {
            out.addAll(dyn);
            return out;
        }
        for (Address a : p.getSymbolTable().getExternalEntryPointIterator()) out.add(a);
        return out;
    }

    /** A symbol `ls` lists: the primary one at its address, and any other
     *  label there (a name given beside a loader's), but neither the mangled
     *  name a loader keeps beside the demangled one nor a call's
     *  signature. */
    private static boolean listed(Symbol s) {
        if (Names.signature(s)) return false;
        return s.isPrimary()
            || (s.getSymbolType() == SymbolType.LABEL && !s.isDynamic() && !Names.looksMangled(s.getName()));
    }

    /** What the symbol at an address is, on `addr`'s row: its kind, who
     *  gave the name, and how it is linked. */
    static void facts(JsonObject r, Symbol s, Set<Address> exports) {
        Json.putAll(r, "kind", kind(s), "source", s.isDynamic() ? null : s.getSource());
        Json.put(r, "mangled", Names.looksMangled(s.getName()) ? null : Names.mangledAlias(s.getProgram(), s.getAddress()));
        if (exports.contains(s.getAddress())) r.addProperty("export", true);
    }

    private static String kind(Symbol s) {
        return s.getSymbolType().toString().toLowerCase(java.util.Locale.ROOT);
    }

    private static JsonObject row(Symbol s) {
        // name is namespace-qualified (Foo::bar); an external one carries
        // its library when Ghidra knows it.
        JsonObject r = Json.obj("name", Names.qn(s), "address", s.getAddress(), "kind", kind(s));
        if (s.isExternal()) Json.put(r, "library", library(s));
        if (!Names.looksMangled(s.getName())) Json.put(r, "mangled", Imports.mangled(s));
        return r;
    }

    /** Name the target: its symbol renamed, or at an address without one
     *  (or with only the name Ghidra makes up) a label made. */
    private static JsonObject rename(Req r) throws Exception {
        Program p = r.p;
        String newName = r.name("new_name"), t = r.str("target");
        if (Resolve.isAddr(p, t)) {
            Address a = Resolve.addr(p, t), code = r.codeAt(a);
            if (!code.equals(a)) t = code.toString();
        }
        Symbol s = shown(Resolve.symbol(p, t));
        if (s != null && !s.isExternal()) r.oneOf(t, s.getAddress());
        if (s == null || s.isDynamic()) {
            Address to = r.codeAt(r.addr("target"));
            boolean outside = Outside.uses(r, to); // a call into another image
            Address at = outside ? to : r.codeAt(r.memAddr("target"));
            Symbol made = r.tx("Name " + at + " " + newName, () -> {
                if (outside) return Outside.define(p, at, newName);
                Symbol l = p.getSymbolTable().createLabel(at, newName, SourceType.USER_DEFINED);
                l.setPrimary();
                return l;
            });
            return Json.obj("address", at, "name", Names.qn(made));
        }
        String old = Names.qn(s);
        Req.Body write = () -> {
            Baseline.replacing(s);
            s.setName(newName, SourceType.USER_DEFINED);
        };
        String what = "Rename " + old + " to " + newName;
        if (s.getSymbolType() == SymbolType.FUNCTION && !s.isExternal() && plain(old) && plain(newName)) r.note(what, write);
        else r.tx(what, write);
        return Json.obj("address", s.getAddress(), "name", Names.qn(s), "old", old);
    }

    /** `s`, or, where that is the mangled name beside another, which people
     *  give a target by and gd works things out from, the one gd shows. */
    private static Symbol shown(Symbol s) {
        if (s == null || s.isPrimary() || s.isExternal() || !Names.looksMangled(s.getName())) return s;
        Symbol first = s.getProgram().getSymbolTable().getPrimarySymbol(s.getAddress());
        return first == null ? s : first;
    }

    /** A function's name that nothing is worked out from: neither mangled
     *  nor of Objective-C's runtime. Classes have theirs from data. */
    private static boolean plain(String name) {
        return !Names.looksMangled(name) && !name.contains("objc_");
    }

    private static JsonObject delete(Req r) throws Exception {
        Symbol s = shown(r.symbol("target"));
        String old = Names.qn(s);
        r.tx("Remove name " + old, () -> {
            // not the symbol's own delete(): a function's takes the function with it
            if (!r.p.getSymbolTable().removeSymbolSpecial(s)) throw Err.badArgs(old + " is a name Ghidra makes up: there is none to remove");
            return null;
        });
        return Json.obj("deleted", old);
    }

    /** The library an external symbol comes from, unless unknown. */
    static String library(Symbol s) {
        for (Namespace ns = s.getParentNamespace(); ns != null && !ns.isGlobal(); ns = ns.getParentNamespace()) {
            if (ns instanceof Library) {
                return ns.getName().equals(Library.UNKNOWN) ? null : ns.getName();
            }
        }
        return null;
    }
}
