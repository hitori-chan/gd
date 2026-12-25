package bridge.program;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

import com.google.gson.JsonArray;
import com.google.gson.JsonObject;

import bridge.Json;
import bridge.cxx.VtableLabels;
import bridge.cxx.Vtables;
import bridge.objc.Methods;

import ghidra.app.util.NamespaceUtils;
import ghidra.app.util.PseudoDisassembler;
import ghidra.app.util.demangler.Demangled;
import ghidra.app.util.demangler.DemangledObject;
import ghidra.app.util.demangler.DemanglerUtil;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Data;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.pcode.HighFunction;
import ghidra.program.model.reloc.Relocation;
import ghidra.program.model.symbol.Namespace;
import ghidra.program.model.symbol.SourceType;
import ghidra.program.model.symbol.Symbol;
import ghidra.program.model.symbol.SymbolIterator;
import ghidra.program.model.symbol.SymbolTable;
import ghidra.program.model.symbol.SymbolType;

/** How addresses and symbols are named in replies. */
public final class Names {
    private Names() {}

    /** Namespace-qualified name ("AGXFoo::start", "AGXFoo::vtable"), library
     *  namespaces dropped (an import thunk reads "puts", not
     *  "<EXTERNAL>::puts"); an Objective-C method as the language has it
     *  ("-[Store save:]"). Lookups accept it back (Resolve.symbolsNamed). */
    public static String qn(Symbol s) {
        String method = Methods.name(s.getProgram(), s);
        if (method != null) return method;
        try {
            return NamespaceUtils.getNamespaceQualifiedName(s.getParentNamespace(), s.getName(), true);
        } catch (Exception e) {
            return s.getName();
        }
    }

    public static String qn(Function f) {
        return qn(f.getSymbol());
    }

    /** `labels`: every name at an address, when it has more than one. */
    public static void putLabels(JsonObject o, Symbol[] here) {
        JsonArray labels = new JsonArray();
        for (Symbol x : here) if (!signature(x)) labels.add(qn(x));
        if (labels.size() > 1) o.add("labels", labels);
    }

    static String withOff(String name, long off) {
        return off == 0 ? name : off > 0 ? name + "+" + Bytes.hex(off) : name + "-" + Bytes.hex(-off);
    }

    /** `a` as "name", "name+0x10" (nearest meaningful symbol in its block),
     *  "block+0x10" when none precedes it; an external address as its symbol
     *  name; null when nothing names it. Inside a function it reads
     *  "func+0x10" (also in a chunk placed before the entry: "func-0x40");
     *  inside a string or unnamed data, that item's label ("s_usage_00102010+0x4",
     *  "PTR_getenv_00127c68"), never a far-away table; inside a vtable no
     *  symbol names, the vtable RTTI names ("geo::Rect::vtable+0x20"). */
    public static String locOf(Program p, Address a) {
        return a == null ? null : locOf(p, a, nearestSymbol(p, a));
    }

    /** locOf with the nearest symbol already looked up. */
    public static String locOf(Program p, Address a, Symbol s) {
        try {
            Function f = p.getFunctionManager().getFunctionContaining(a);
            if (f != null && (s == null || !f.getBody().contains(s.getAddress()))) {
                return withOff(qn(f), a.subtract(f.getEntryPoint()));
            }
            if (f == null) {
                Data d = p.getListing().getDefinedDataContaining(a);
                if (d != null && (s == null || (d.hasStringValue() && s.getAddress().compareTo(d.getMinAddress()) < 0))) {
                    Symbol ds = p.getSymbolTable().getPrimarySymbol(d.getMinAddress());
                    if (ds != null) return withOff(qn(ds), a.subtract(d.getMinAddress()));
                }
            }
            // A symbol sized as a whole object (an ELF symbol's st_size
            // becomes undefined1[N]) that ends before `a` does not name it.
            Data sd = s == null || f != null ? null : p.getListing().getDefinedDataAt(s.getAddress());
            if (sd != null && sd.getLength() > p.getDefaultPointerSize() && a.compareTo(sd.getMaxAddress()) > 0) s = null;
            // Inside a vtable only RTTI names: "geo::Rect::vtable+0x20".
            Vtables.Vtable vt = f == null ? Vtables.of(p).around(a) : null;
            if (vt != null && (s == null || s.getAddress().compareTo(vt.start()) < 0)) {
                return withOff(vt.name(), a.subtract(vt.start()));
            }
            if (s != null) return withOff(qn(s), a.subtract(s.getAddress()));
            MemoryBlock b = p.getMemory().getBlock(a);
            if (b != null && b.isVolatile()) return "0x" + Long.toHexString(a.getOffset()); // a device's register: as its manual has it
            if (b != null) return withOff(b.getName(), a.subtract(b.getStart()));
            Symbol ext = p.getSymbolTable().getPrimarySymbol(a);
            return ext == null ? null : qn(ext);
        } catch (Exception e) {
            return null;
        }
    }

    /** What the pointer at `slot` holding `t` points to: locOf(t), except
     *  into the EXTERNAL block, where Ghidra gives each import one slot and
     *  symbol+addend lands on a neighbour's: then the slot's relocation
     *  names it ("__cxxabiv1::__si_class_type_info::vtable+0x10"). */
    public static String pointerTarget(Program p, Address slot, Address t) {
        MemoryBlock b = p.getMemory().getBlock(t);
        // A pointer to Thumb code: its low bit says so.
        Address code = PseudoDisassembler.getNormalizedDisassemblyAddress(p, t);
        if (!code.equals(t) && p.getFunctionManager().getFunctionAt(code) != null) return locOf(p, code);
        if (b == null || !b.isExternalBlock() || slot == null) return locOf(p, t);
        for (Relocation rel : p.getRelocationTable().getRelocations(slot)) {
            String sym = rel.getSymbolName();
            if (sym == null || sym.isEmpty()) continue;
            for (Symbol s : Resolve.symbolsNamed(p, sym)) {
                Address at = s.getAddress();
                if (at.getAddressSpace() != t.getAddressSpace()) continue;
                Symbol prim = p.getSymbolTable().getPrimarySymbol(at); // demangled
                return withOff(qn(prim != null ? prim : s), t.subtract(at));
            }
        }
        return locOf(p, t);
    }

    /** Nearest meaningful symbol at or below `a` inside a's memory block:
     *  function symbols always count; other labels only when they are not
     *  generated from the address (DAT_/PTR_/LAB_… are DEFAULT/dynamic) and
     *  not analysis bookkeeping (switch tables and cases, labels inside a
     *  function). Among acceptable symbols at one address the primary wins. */
    public static Symbol nearestSymbol(Program p, Address a) {
        MemoryBlock b = p.getMemory().getBlock(a);
        if (b == null) return null;
        SymbolTable st = p.getSymbolTable();
        SymbolIterator it = st.getSymbolIterator(a, false);
        for (int n = 0; it.hasNext() && n < 100_000; n++) {
            Symbol s = it.next();
            Address sa = s.getAddress();
            if (sa.getAddressSpace() != a.getAddressSpace() || sa.compareTo(b.getStart()) < 0) return null;
            if (sa.compareTo(a) > 0 || !meaningful(p, s)) continue;
            Symbol prim = st.getPrimarySymbol(sa);
            return prim != null && meaningful(p, prim) ? prim : s;
        }
        return null;
    }

    /** No name: a call's own signature or a switch's cases, which Ghidra
     *  keeps as labels in the code (`override::prt_…`,
     *  `override::jmp_…::case_1`). */
    public static boolean signature(Symbol s) {
        for (Namespace ns = s.getParentNamespace(); ns != null; ns = ns.getParentNamespace()) {
            if (ns.getName().equals(HighFunction.OVERRIDE_NAMESPACE_NAME)) return true;
        }
        return false;
    }

    /** A label the compiler numbers for itself, which an object file still
     *  has: `.L0`, for a target whose linker rewrites code, and `ltmp0`, in
     *  Mach-O. */
    public static boolean compilers(Symbol s) {
        return s.getSource() == SourceType.IMPORTED && (s.getName().startsWith(".L") || s.getName().matches("ltmp\\d+"));
    }

    private static boolean meaningful(Program p, Symbol s) {
        if (s.getSymbolType() == SymbolType.FUNCTION) return true;
        if (s.isDynamic() || s.getSource() == SourceType.DEFAULT) return false;
        if (signature(s) || compilers(s) || VtableLabels.inside(p, s)) return false;
        if (s.getSource() != SourceType.ANALYSIS) return true;
        Namespace ns = s.getParentNamespace();
        if (ns != null && ns.getName().startsWith("switchD_")) return false;
        return p.getFunctionManager().getFunctionContaining(s.getAddress()) == null;
    }

    /** A demangled name as names print ("Dev::s2", "geo::Rect::typeinfo"):
     *  its namespace path and name, no parameters or return type. */
    public static String qualified(DemangledObject d) {
        Demangled ns = d.getNamespace();
        return ns == null ? d.getName() : ns.getNamespaceString() + "::" + d.getName();
    }

    /** The first demangling of `mangled` with the program's demanglers;
     *  null if none takes it. */
    public static DemangledObject demangle(Program p, String mangled) {
        try {
            List<DemangledObject> all = DemanglerUtil.demangle(p, mangled, null);
            return all == null || all.isEmpty() ? null : all.get(0);
        } catch (Exception e) {
            return null;
        }
    }

    public static boolean looksMangled(String n) {
        return n.startsWith("_Z") || n.startsWith("__Z") || n.startsWith("?") || n.startsWith("$s") || n.startsWith("_$s");
    }

    /** The original mangled name kept beside a demangled primary symbol
     *  (loaders keep it as a secondary label); null if none. */
    public static String mangledAlias(Program p, Address at) {
        try {
            for (Symbol s : p.getSymbolTable().getSymbols(at)) {
                if (!s.isPrimary() && looksMangled(s.getName())) return s.getName();
            }
        } catch (Exception ignored) {}
        return null;
    }

    /** A name's words, lowercase: split at other characters and at
     *  camelCase humps, digits kept with the word before them
     *  (`RSAPublicKey`: rsa public key; `SHA256Init`: sha256 init). */
    public static List<String> words(String name) {
        List<String> out = new ArrayList<>();
        StringBuilder w = new StringBuilder();
        for (int i = 0; i < name.length(); i++) {
            char c = name.charAt(i), prev = i > 0 ? name.charAt(i - 1) : ' ';
            boolean nextLower = i + 1 < name.length() && Character.isLowerCase(name.charAt(i + 1));
            boolean hump = Character.isUpperCase(c)
                && (Character.isLowerCase(prev) || Character.isDigit(prev) || (Character.isUpperCase(prev) && nextLower));
            if (!Character.isLetterOrDigit(c) || hump) {
                if (w.length() > 0) out.add(w.toString().toLowerCase(Locale.ROOT));
                w.setLength(0);
            }
            if (Character.isLetterOrDigit(c)) w.append(c);
        }
        if (w.length() > 0) out.add(w.toString().toLowerCase(Locale.ROOT));
        return out;
    }

    /** `a` as a C++ vtable slot: `vtable` (its name) and `slot`, the byte
     *  offset from the vtable's address point (past the offset-to-top and
     *  RTTI words) — the constant the decompiler shows in
     *  `(*(code **)(*this + slot))`. */
    public static void putSlot(Program p, Address a, JsonObject o) {
        Vtables.Slot s = Vtables.of(p).slotAt(a);
        if (s != null) Json.putAll(o, "vtable", s.vtable().name(), "slot", Bytes.hex(s.slot()));
    }
}
