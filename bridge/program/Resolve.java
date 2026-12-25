package bridge.program;

import java.nio.charset.StandardCharsets;
import java.util.*;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import bridge.Err;
import bridge.cxx.Vtables;
import bridge.objc.Methods;
import bridge.objc.SendRows;

import ghidra.app.util.opinion.MachoLoader;
import ghidra.app.util.NamespaceUtils;
import ghidra.app.util.demangler.DemangledObject;
import ghidra.app.util.opinion.ElfLoader;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressOutOfBoundsException;
import ghidra.program.model.address.AddressOverflowException;
import ghidra.program.model.address.AddressSpace;
import ghidra.program.model.data.ArrayDataType;
import ghidra.program.model.data.BuiltInDataTypeManager;
import ghidra.program.model.data.CategoryPath;
import ghidra.program.model.data.PointerDataType;
import ghidra.program.model.data.DataType;
import ghidra.program.model.data.DataTypeManager;
import ghidra.program.model.data.Structure;
import ghidra.program.model.listing.Data;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionManager;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.MemoryAccessException;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.symbol.Symbol;
import ghidra.program.model.symbol.SymbolType;
import ghidra.program.model.symbol.SymbolUtilities;
import ghidra.util.data.DataTypeParser;
import ghidra.util.task.TaskMonitor;

/** Targets as users write them: addresses, names, types. */
public final class Resolve {
    private Resolve() {}

    /** Ghidra auto-names that encode an address: FUN_00101159, LAB_…, DAT_… */
    private static final Pattern AUTO_NAME = Pattern.compile(
        "^(?:(?:thunk_FUN|FUN|SUB|LAB|DAT|PTR|UNK|OFF|EXT|BYTE|WORD|DWORD|QWORD)_([0-9a-fA-F]{1,16})"
        // IDA's, from its listing or its users' notes
        + "|(?:sub|loc|locret|off|unk|byte|word|dword|qword|xmmword|flt|dbl|asc|stru)_([0-9a-fA-F]{3,16}))$");
    /** space:offset, e.g. ram:00100000, EXTERNAL:00000001 (not Ns::name). */
    private static final Pattern SPACE_ADDR = Pattern.compile("^[A-Za-z_][\\w.]*:(?:0x)?[0-9a-fA-F]+$");
    /** `base+off` / `base-off` (hex `0x…` or decimal offset): the form gd
     *  prints as `loc` (`AGXFoo::vtable+0x10`), accepted back as an address. */
    private static final Pattern OFFSET_EXPR = Pattern.compile("^(.+?)\\s*([+-])\\s*(0[xX][0-9a-fA-F]+|\\d+)$");

    /** Symbols for a name as users write it: simple ("start"),
     *  namespace-qualified ("AGXFoo::start" — how gd prints C++ names),
     *  Objective-C ("-[Store save:]") or
     *  mangled ("__ZN6AGXFoo5startEv", demangled when the loader kept no
     *  alias); in a Mach-O also as C has it ("main", there "_main"); one of
     *  several by its parameters ("AGXFoo::start(int)"). */
    public static List<Symbol> symbolsNamed(Program p, String name) {
        List<Symbol> out = new ArrayList<>();
        if (name == null || name.isBlank()) return out;
        p.getSymbolTable().getSymbols(name).forEach(out::add);
        if (out.isEmpty() && MachoLoader.MACH_O_NAME.equals(p.getExecutableFormat())) p.getSymbolTable().getSymbols("_" + name).forEach(out::add);
        Address method = out.isEmpty() ? Methods.named(p, name) : null;
        if (method != null && p.getSymbolTable().getPrimarySymbol(method) != null) out.add(p.getSymbolTable().getPrimarySymbol(method));
        if (out.isEmpty() && name.contains("::")) {
            try { out.addAll(NamespaceUtils.getSymbols(name, p)); } catch (Exception ignored) {}
        }
        if (out.isEmpty() && Names.looksMangled(name)) {
            DemangledObject d = Names.demangle(p, name);
            if (d != null) {
                try { out.addAll(NamespaceUtils.getSymbols(Names.qualified(d), p)); } catch (Exception ignored) {}
            }
        }
        if (out.isEmpty() && Overloads.at(name) > 0) {
            out.addAll(Overloads.pick(p, name, symbolsNamed(p, name.substring(0, Overloads.at(name)).trim())));
        }
        return out;
    }

    /** Symbol for a target: the primary symbol at an address token, else a
     *  name lookup (primary, non-external preferred). */
    public static Symbol symbol(Program p, String target) {
        if (target == null || target.isEmpty()) return null;
        Address printed = printed(p, target);
        if (printed != null) return p.getSymbolTable().getPrimarySymbol(printed);
        if (isNumericAddr(target)) {
            try {
                Symbol s = p.getSymbolTable().getPrimarySymbol(addr(p, target));
                if (s != null) return s;
            } catch (Exception ignored) {}
        }
        Symbol first = null;
        for (Symbol s : symbolsNamed(p, target)) {
            if (Prog.ok(() -> s.isPrimary() && !s.isExternal())) return s;
            if (first == null) first = s;
        }
        return first;
    }

    /** Preference among same-named symbols: in memory (an import's thunk
     *  before the EXTERNAL symbol it stands for), then global. */
    private static int rank(Symbol s) {
        return (s.isExternal() ? 0 : 2) + (s.isGlobal() ? 1 : 0);
    }

    /** What `a`, which isn't in memory, may be written for: one short of its
     *  upper half in a 64-bit program (`7c4e0b0`, as notes often quote
     *  `fffffe0007c4e0b0`: a block's upper 32 bits joined to it), or the
     *  file's own (`1139`, as objdump has it), where Ghidra put a file
     *  linked at 0 somewhere else. */
    public static Set<Address> meant(Program p, Address a) {
        Set<Address> full = new TreeSet<>();
        long off = a.getOffset();
        Long own = a.getAddressSpace() == p.getImageBase().getAddressSpace() ? ElfLoader.getElfOriginalImageBase(p) : null;
        if (own != null && own != p.getImageBase().getOffset()) {
            try {
                Address c = p.getImageBase().addNoWrap(off - own);
                if (p.getMemory().contains(c)) full.add(c);
            } catch (AddressOverflowException ignored) {}
        }
        if (a.getAddressSpace().getSize() == 64 && Long.compareUnsigned(off, 1L << 32) < 0) {
            for (MemoryBlock b : p.getMemory().getBlocks()) {
                for (Address edge : List.of(b.getStart(), b.getEnd())) {
                    long high = edge.getOffset() & 0xffff_ffff_0000_0000L;
                    if (high == 0 || edge.getAddressSpace() != a.getAddressSpace()) continue;
                    try {
                        Address c = a.getAddressSpace().getAddress(high | off);
                        if (p.getMemory().contains(c)) full.add(c);
                    } catch (AddressOutOfBoundsException ignored) {}
                }
            }
        }
        return full;
    }

    /** `a` is not in memory: the error, with what it may be written for. */
    public static Err notInMemory(Program p, Address a) {
        Set<Address> full = meant(p, a);
        String hint = full.isEmpty() ? "`gd mem map` lists the memory blocks"
            : "did you mean " + String.join(", ", full.stream().limit(3).map(Address::toString).toList()) + "?";
        return Err.badArgs(a + " is not in memory").hint(hint);
    }

    /** `t` as an address in the program's memory, written as gd prints one
     *  (`00101172`), or with 0x: always that, whatever has it for a name.
     *  Else null. */
    public static Address printed(Program p, String t) {
        if (t == null || t.isEmpty() || !Character.isLetterOrDigit(t.charAt(0))) return null;
        String bare = t.startsWith("0x") ? t.substring(2) : t;
        Address a = p.getAddressFactory().getAddress(bare);
        return a != null && a.toString().equals(bare) && p.getMemory().contains(a) ? a : null;
    }

    public static Address addr(Program p, String s) {
        if (s == null || s.trim().isEmpty()) throw Err.badArgs("address required");
        String t = s.trim();
        if (t.length() > 2 && t.startsWith("\"") && t.endsWith("\"")) {
            Address at = string(p, t.substring(1, t.length() - 1));
            if (at == null) throw Err.notFound("no string has " + t).hint("`gd find str " + t + "` looks where none is defined");
            return at;
        }
        Address printed = printed(p, t);
        if (printed != null) return printed;
        // name+0x10: only when the whole token is not itself a symbol
        // (operator+ names), and the base resolves.
        Matcher off = OFFSET_EXPR.matcher(t);
        if (off.matches() && symbolsNamed(p, t).isEmpty()) {
            Address base = addr(p, off.group(1));
            String n = off.group(3);
            long v = n.startsWith("0x") || n.startsWith("0X") ? Long.parseUnsignedLong(n.substring(2), 16) : Long.parseLong(n);
            try {
                return off.group(2).equals("+") ? base.add(v) : base.subtract(v);
            } catch (Exception e) {
                throw Err.badArgs("address out of range: " + s);
            }
        }
        // 1) Function or symbol name (simple, qualified or mangled; any
        //    namespace; prefer one in memory, then global).
        try {
            Symbol best = null;
            for (Symbol sym : symbolsNamed(p, t)) {
                if (best == null || rank(sym) > rank(best)) best = sym;
                if (rank(best) == 3) break;
            }
            if (best != null) {
                Function f = p.getFunctionManager().getFunctionAt(best.getAddress());
                return f != null ? codeAddr(f) : best.getAddress();
            }
        } catch (Exception ignored) {}
        Address method = Methods.named(p, t); // one no symbol is at (no analysis)
        if (method != null) return method;
        // A vtable only RTTI names (rows print it as "geo::Rect::vtable").
        if (t.endsWith("::vtable") || t.contains("::vftable")) {
            Address vt = Vtables.of(p).named(t);
            if (vt != null) return vt;
        }
        // 2) space:offset (the form multi-space languages print, e.g. RISC-V
        //    "ram:00100000", externals "EXTERNAL:00000001").
        if (SPACE_ADDR.matcher(t).matches()) {
            Address a = p.getAddressFactory().getAddress(t);
            if (a != null) return a;
            throw Err.badArgs("cannot resolve address: " + s);
        }
        Address there = inSpace(p, t);
        if (there != null) return there;
        // 3) Auto-names encode their address in hex: FUN_00101159.
        Matcher auto = AUTO_NAME.matcher(t);
        if (auto.matches()) t = "0x" + (auto.group(1) != null ? auto.group(1) : auto.group(2));
        // 4) Numeric: hex, with or without 0x, as Ghidra and objdump print
        //    addresses ("401000", "00101172"). Unsigned: 64-bit addresses
        //    ≥ 2^63 are valid.
        long v;
        try {
            if (t.startsWith("0x") || t.startsWith("0X")) {
                v = Long.parseUnsignedLong(t.substring(2), 16);
            } else if (t.matches("[0-9a-fA-F]+")) {
                v = Long.parseUnsignedLong(t, 16);
            } else {
                throw nothing(p, t);
            }
        } catch (NumberFormatException e) {
            throw Err.badArgs("cannot resolve address: " + s);
        }
        try {
            return p.getAddressFactory().getDefaultAddressSpace().getAddress(v);
        } catch (AddressOutOfBoundsException e) {
            throw Err.badArgs("cannot resolve address: " + s);
        }
    }

    /** An overlay's address or that of a section that isn't loaded, each a
     *  space of its own (`ov1::00401000`, `.symtab::00000000`), or null. */
    private static Address inSpace(Program p, String t) {
        int colons = t.lastIndexOf("::");
        AddressSpace s = colons < 1 ? null : p.getAddressFactory().getAddressSpace(t.substring(0, colons));
        if (s == null || !t.substring(colons + 2).matches("(?:0x)?[0-9a-fA-F]{1,16}")) return null;
        return s.getAddress(Long.parseUnsignedLong(t.substring(colons + 2).replaceFirst("^0x", ""), 16));
    }

    /** `s` says an address and no name, in `p`'s spaces too. */
    public static boolean isAddr(Program p, String s) {
        return isNumericAddr(s) || s != null && (inSpace(p, s.trim()) != null || printed(p, s.trim()) != null);
    }

    /** Address-shaped token: 0x…, digits, an auto-name, or space:offset. */
    public static boolean isNumericAddr(String s) {
        if (s == null) return false;
        String t = s.trim();
        // Bare hex of 8 digits or more is an address, as gd prints them.
        return t.startsWith("0x") || t.startsWith("0X") || t.matches("-?\\d+") || t.matches("[0-9a-fA-F]{8,}")
            || AUTO_NAME.matcher(t).matches() || SPACE_ADDR.matcher(t).matches()
            || OFFSET_EXPR.matcher(t).matches();
    }

    /** Disassembly start: an address token is taken literally (never snapped
     *  to the containing function's entry); a name resolves to its function
     *  entry or symbol address. */
    public static Address addrOrFunctionStart(Program p, String s) {
        if (s != null && !isAddr(p, s)) {
            Function f = function(p, s);
            if (f != null) return codeAddr(f);
        }
        return addr(p, s);
    }

    /** A function's entry; an import's (abstract EXTERNAL:…) is its stub
     *  in memory, where its calls go. */
    public static Address codeAddr(Function f) {
        Address stub = f.isExternal() ? Prog.stub(f) : null;
        return stub != null ? stub : f.getEntryPoint();
    }

    /** An xref target: an address taken literally (`0x…`, `name+0x10`, a
     *  function's entry or a symbol's address for a name), else the string
     *  with the text. Never the containing function, never a name
     *  substring. */
    public static Address target(Program p, String s) {
        try {
            return addr(p, s);
        } catch (Err e) {
            if (e.code != Err.Code.NOT_FOUND || s.startsWith("\"")) throw e;
            return string(p, s);
        }
    }

    /** The function a token names exactly: an exact (qualified, mangled)
     *  name, or an address that is a function's entry. */
    public static Function functionNamed(Program p, String s) {
        if (s == null || s.isBlank()) return null;
        if (!isAddr(p, s)) {
            List<Function> named = functionsNamed(p, s);
            if (!named.isEmpty()) return named.get(0);
        }
        try {
            return p.getFunctionManager().getFunctionAt(addr(p, s));
        } catch (Exception e) {
            return null;
        }
    }

    /** The string `text` names: the one that is it, else (in any case) the
     *  only one that is it or has it — "LS_COLORS" is that string, not a
     *  help text that mentions it. Not of the file's own tables. Null for
     *  none; an error lists several. */
    private static Address string(Program p, String text) {
        String low = text.toLowerCase(Locale.ROOT);
        Map<Address, String> same = new TreeMap<>(), folded = new TreeMap<>(), having = new TreeMap<>();
        for (Data d : p.getListing().getDefinedData(true)) {
            String v = Prog.stringDataValue(d);
            if (v == null || Prog.metaBlock(p.getMemory().getBlock(d.getMinAddress()))) continue;
            String vl = v.toLowerCase(Locale.ROOT);
            (v.equals(text) ? same : vl.equals(low) ? folded : vl.contains(low) ? having : new HashMap<Address, String>()).put(d.getMinAddress(), v);
        }
        if (same.isEmpty()) undefined(p, text).forEach(a -> same.put(a, text));
        Map<Address, String> found = !same.isEmpty() ? same : !folded.isEmpty() ? folded : having;
        if (found.size() < 2) return found.isEmpty() ? null : found.keySet().iterator().next();
        List<String> some = found.entrySet().stream().limit(5).map(e -> e.getKey() + " " + clip(e.getValue())).toList();
        throw Err.badArgs(found.size() + " strings " + (found == having ? "have" : "are") + " \"" + text + "\": " + String.join(", ", some)
            + (found.size() > some.size() ? ", …" : "")).hint("use an address, or more of the text");
    }

    /** Where `text` is between two NULs in data nothing defines: Ghidra makes
     *  no string of one as short as "GROW". */
    private static List<Address> undefined(Program p, String text) {
        byte[] b = text.getBytes(StandardCharsets.UTF_8), want = Arrays.copyOf(b, b.length + 1);
        List<Address> out = new ArrayList<>();
        for (MemoryBlock in : p.getMemory().getBlocks()) {
            if (!in.isInitialized() || in.isExecute() || Prog.metaBlock(in)) continue;
            for (Address a = in.getStart(); a != null && out.size() < 10; a = Prog.next(a)) {
                a = p.getMemory().findBytes(a, in.getEnd(), want, null, true, TaskMonitor.DUMMY);
                if (a == null) break;
                try {
                    boolean starts = a.equals(in.getStart()) || p.getMemory().getByte(a.previous()) == 0;
                    if (starts && p.getListing().getDefinedDataContaining(a) == null) out.add(a);
                } catch (MemoryAccessException e) {
                    // the end of what is there
                }
            }
        }
        return out;
    }

    private static String clip(String s) {
        String t = s.strip().replaceAll("\\s+", " ");
        return "\"" + (t.length() > 40 ? t.substring(0, 40) + "…" : t) + "\"";
    }

    /** Functions named exactly `name` (simple, qualified or mangled — see
     *  symbolsNamed), in memory first (an import's thunk before its EXTERNAL
     *  function), then global, via the symbol table index — no scan over all
     *  functions. */
    public static List<Function> functionsNamed(Program p, String name) {
        List<Function> out = new ArrayList<>();
        Map<Function, Integer> ranks = new HashMap<>();
        Set<Address> seen = new HashSet<>();
        FunctionManager fm = p.getFunctionManager();
        for (Symbol sym : symbolsNamed(p, name)) {
            try {
                // A mangled alias is a label at the function entry.
                if (sym.getSymbolType() != SymbolType.FUNCTION && !Names.looksMangled(sym.getName())) continue;
                Function f = fm.getFunctionAt(sym.getAddress());
                if (f == null || !seen.add(f.getEntryPoint())) continue;
                out.add(f);
                ranks.put(f, rank(sym));
            } catch (Exception ignored) {
                // broken symbol
            }
        }
        out.sort(Comparator.comparingInt((Function f) -> -ranks.get(f)));
        if (out.isEmpty()) {
            // Default names (FUN_00101234 …) are dynamic: parse the address.
            try {
                Address a = SymbolUtilities.parseDynamicName(p.getAddressFactory(), name);
                Function f = a == null ? null : fm.getFunctionAt(a);
                if (f != null && f.getName().equals(name)) out.add(f);
            } catch (Exception ignored) {}
        }
        return out;
    }

    /** Function for an address token (exact entry, else containing). */
    private static Function functionAtAddr(Program p, String s) {
        try {
            Address a = addr(p, s);
            Function f = p.getFunctionManager().getFunctionAt(a);
            return f != null ? f : Prog.containing(p, a);
        } catch (Exception e) {
            return null;
        }
    }

    /** Read-only lookup: an address (the function holding it), an exact
     *  name, or a name plus an offset (`main+0x2c`). */
    public static Function function(Program p, String s) {
        if (s == null) return null;
        if (isAddr(p, s)) return functionAtAddr(p, s);
        List<Function> exact = functionsNamed(p, s);
        return exact.isEmpty() ? null : exact.get(0);
    }

    /** `function`, or not_found with what is close. */
    public static Function functionFor(Program p, String t) {
        Function f = function(p, t);
        if (f != null) return f;
        if (Overloads.at(t) > 0) throw nothing(p, t);
        if (isAddr(p, t)) {
            Address a = addr(p, t);
            if (!p.getMemory().contains(a)) throw notInMemory(p, a);
            throw Err.notFound("no function contains " + a).hint("`gd fn create " + a + "` makes one");
        }
        throw Err.notFound("no function named '" + t + "'").hint(Suggest.functions(p, t)).hint(SendRows.close(p, t));
    }

    /** The name in `t`, which may have an offset (`init+0x10`), or null: an
     *  address. */
    public static String nameIn(Program p, String t) {
        if (t == null) return null;
        Matcher off = OFFSET_EXPR.matcher(t.trim());
        String name = off.matches() && symbolsNamed(p, t.trim()).isEmpty() ? off.group(1) : t;
        return isAddr(p, name) ? null : name;
    }

    /** What `t` names that isn't at `took`: nothing for an address. An
     *  import and its stubs are one. As a target takes each back. */
    public static List<String> others(Program p, String t, Address took) {
        if (t == null || isAddr(p, t)) return List.of();
        Map<Address, String> all = new LinkedHashMap<>();
        int best = 0;
        for (Symbol s : symbolsNamed(p, t)) {
            Function f = p.getFunctionManager().getFunctionAt(s.getAddress());
            if (s.isExternal() || rank(s) < best) continue;
            if (rank(s) > best) all.clear(); // as `addr` prefers them
            best = rank(s);
            all.putIfAbsent(f == null ? s.getAddress() : Prog.thunkBase(f).getEntryPoint(),
                (f == null ? s.getName(true) : Overloads.said(f)) + " at " + s.getAddress());
        }
        Function f = p.getFunctionManager().getFunctionAt(took);
        all.remove(f == null ? took : Prog.thunkBase(f).getEntryPoint());
        return List.copyOf(all.values());
    }

    /** What is at `a`, as `others` says it. */
    public static String said(Program p, String t, Address a) {
        Function f = p.getFunctionManager().getFunctionAt(a);
        return (f == null ? t : Overloads.said(f)) + " at " + a;
    }

    /** Nothing has the name `t`: the error, with what is close, the
     *  functions of the name but for its parameters first. */
    public static Err nothing(Program p, String t) {
        List<Function> named = Overloads.at(t) > 0 ? functionsNamed(p, t.substring(0, Overloads.at(t)).trim()) : List.of();
        Err e = Err.notFound("nothing named '" + t + "'");
        if (!named.isEmpty()) return e.hint(Suggest.hint(named.stream().map(Overloads::said).distinct().limit(Suggest.MAX).toList()));
        return e.hint(Suggest.symbols(p, t)).hint(SendRows.close(p, t));
    }

    /** Lookup for mutating commands: an address or an exact, unambiguous
     *  name. Never a substring guess — a miss lists candidates instead. */
    public static Function functionExact(Program p, String s) {
        if (s == null || s.isBlank()) throw Err.badArgs("target required");
        if (isAddr(p, s)) {
            String name = nameIn(p, s);
            if (name != null && functionsNamed(p, name).size() > 1) functionExact(p, name); // says which
            Function f = functionAtAddr(p, s);
            if (f != null) return f;
            Address a = addr(p, s);
            throw p.getMemory().contains(a) ? Err.notFound("no function at " + s) : notInMemory(p, a);
        }
        List<Function> exact = functionsNamed(p, s);
        if (exact.size() == 1) return exact.get(0);
        // An import and its thunks are one function (thunks follow it).
        Set<Function> bases = new LinkedHashSet<>();
        for (Function f : exact) bases.add(Prog.thunkBase(f));
        if (bases.size() == 1) return bases.iterator().next();
        if (exact.size() > 1) {
            StringBuilder sb = new StringBuilder();
            for (Function f : exact) {
                if (sb.length() > 0) sb.append(", ");
                sb.append(Overloads.said(f)).append('@').append(f.getEntryPoint());
                if (sb.length() > 300) {
                    sb.append(", …");
                    break;
                }
            }
            throw Err.badArgs(exact.size() + " functions are named '" + s + "' (" + sb + "); use one with its parameters, or an address");
        }
        String low = s.toLowerCase(Locale.ROOT);
        List<String> cands = new ArrayList<>();
        for (Function f : p.getFunctionManager().getFunctions(true)) {
            if (cands.size() >= 5) break;
            if (Prog.ok(() -> Names.qn(f).toLowerCase(Locale.ROOT).contains(low))) cands.add(Names.qn(f));
        }
        throw Err.notFound("no function named '" + s + "'")
            .hint(cands.isEmpty() ? Suggest.functions(p, s) : Suggest.hint(cands));
    }

    /** A type by name or C type string: an exact program type ("/a/b" path or
     *  bare name; one that isn't C's in backquotes: Quoted), else Ghidra's own
     *  parser over the program + built-in types ("uint", "unsigned long",
     *  "char *", "uint[8]", "qa_point *"), of the size it has here. */
    public static DataType dataType(Program p, String name) {
        if (name == null || name.isBlank()) return null;
        DataType dt = programType(p, name);
        if (dt != null || name.startsWith("/") || Quoted.type(name) != null) return dt;
        DataTypeManager dtm = p.getDataTypeManager();
        try {
            return new DataTypeParser(dtm, dtm, null, DataTypeParser.AllowedDataTypes.ALL).parse(plainC(name)).clone(dtm);
        } catch (Exception e) {
            return null;
        }
    }

    /** The program's own type of that name or path, or null. Reads only:
     *  Ghidra's parser opens a transaction. */
    static DataType programType(Program p, String name) {
        DataTypeManager dtm = p.getDataTypeManager();
        if (name.startsWith("/")) return atPath(dtm, name.trim());
        String[] q = Quoted.type(name);
        if (q == null) return byName(dtm, plainC(name));
        DataType dt = q[0].startsWith("/") ? inPlace(dtm, q[0]) : byName(dtm, q[0]);
        return dt == null ? null : behind(dtm, dt, q[1]);
    }

    /** At the top, or anywhere. */
    private static DataType byName(DataTypeManager dtm, String t) {
        DataType dt = dtm.getDataType(t.startsWith("/") ? t : "/" + t);
        if (dt != null) return dt;
        List<DataType> found = new ArrayList<>();
        dtm.findDataTypes(t, found);
        return found.isEmpty() ? null : found.get(0);
    }

    /** The types with the name in `t` (`Foo *`) when none is at the top,
     *  where a bare name leads, and there are several. */
    public static List<DataType> sameNamed(Program p, String t) {
        String name = t == null ? "" : bare(t);
        DataTypeManager dtm = p.getDataTypeManager();
        List<DataType> found = new ArrayList<>();
        if (name.isEmpty() || name.startsWith("/") || dtm.getDataType("/" + name) != null) return found;
        dtm.findDataTypes(name, found);
        return found.size() > 1 ? found : List.of();
    }

    /** `Foo` of `struct Foo *[4]`. */
    private static String bare(String t) {
        String[] q = Quoted.type(t);
        return q != null ? q[0] : plainC(t).replaceAll("(?:\\s*(?:\\*\\d*|\\[\\d*\\]))+$", "");
    }

    private static final Pattern PATH_TYPE = Pattern.compile("(/.*?[^\\s*\\[\\]])\\s*((?:\\*\\d*|\\[\\d+\\]|\\s)*)");
    private static final Pattern POINTER_OR_DIMS = Pattern.compile("\\*(\\d*)|((?:\\[\\d+\\])+)");

    /** `/Demangler/IOService *[4]`: a path, and what C puts after a type. */
    private static DataType atPath(DataTypeManager dtm, String s) {
        DataType dt = inPlace(dtm, s);
        java.util.regex.Matcher m = PATH_TYPE.matcher(s);
        if (dt != null || !m.matches()) return dt;
        dt = inPlace(dtm, m.group(1));
        return dt == null ? null : behind(dtm, dt, m.group(2));
    }

    /** The type of that path, or Ghidra's own (`/string`). A slash in a name
     *  (Go's) has a backslash before it; without, Ghidra finds most. */
    private static DataType inPlace(DataTypeManager dtm, String path) {
        DataType dt = null;
        try {
            CategoryPath at = new CategoryPath(path);
            if (!at.isRoot()) dt = dtm.getDataType(at.getParent(), at.getName());
        } catch (IllegalArgumentException e) {
            return null; // `/a//b`
        }
        if (dt == null) dt = dtm.getDataType(path);
        if (dt != null || path.lastIndexOf('/') > 0) return dt;
        DataType own = BuiltInDataTypeManager.getDataTypeManager().getDataType(path);
        return own == null ? null : own.clone(dtm);
    }

    /** `dt` with the pointers and dimensions of `s` behind it. */
    private static DataType behind(DataTypeManager dtm, DataType dt, String s) {
        java.util.regex.Matcher w = POINTER_OR_DIMS.matcher(s);
        while (w.find()) {
            if (w.group(2) == null) {
                dt = w.group(1).isEmpty() ? dtm.getPointer(dt) : new PointerDataType(dt, Integer.parseInt(w.group(1)) / 8, dtm);
                continue;
            }
            String[] dims = w.group(2).substring(1).split("\\D+");
            for (int i = dims.length; i-- > 0; ) dt = new ArrayDataType(dt, Integer.parseInt(dims[i]), -1, dtm);
        }
        return dt;
    }

    /** C qualifiers and tags Ghidra's parsers reject: "const struct foo *"
     *  names the type "foo *". */
    private static final Pattern C_NOISE = Pattern.compile(
        "\\b(?:struct|union|enum|class|const|volatile|restrict|__restrict)\\b\\s*");

    /** A C type or signature as Ghidra spells it (see C_NOISE). */
    public static String plainC(String s) {
        return C_NOISE.matcher(s).replaceAll("").trim();
    }

    /** dataType, or not_found "<what> not found: name" with close names. */
    public static DataType type(Program p, String name, String what) {
        DataType dt = dataType(p, name);
        if (dt != null) return dt;
        throw noType(p, name, what);
    }

    /** The error for a type there isn't. */
    static Err noType(Program p, String name, String what) {
        String base = name == null ? "" : bare(name);
        List<String> like = typesLike(p, base, Suggest.MAX);
        String hint = like.isEmpty() ? Suggest.types(p, base) : Suggest.hint(like);
        return Err.notFound(what + " not found: " + name).hint(hint.isEmpty() ? "`gd type create` defines one" : hint);
    }

    /** Up to `max` program type paths whose name contains `part`. */
    static List<String> typesLike(Program p, String part, int max) {
        List<String> out = new ArrayList<>();
        if (part.isBlank()) return out;
        String low = part.toLowerCase(Locale.ROOT);
        Iterator<DataType> it = p.getDataTypeManager().getAllDataTypes();
        while (it.hasNext() && out.size() < max) {
            DataType dt = it.next();
            if (dt.getName().toLowerCase(Locale.ROOT).contains(low)) out.add(dt.getPathName());
        }
        return out;
    }

    public static Structure struct(Program p, String name) {
        DataType dt = dataType(p, name);
        if (dt instanceof Structure s) return s;
        if (dt != null) throw Err.badArgs("not a structure: " + name);
        List<String> like = typesLike(p, bare(name), Suggest.MAX);
        throw Err.notFound("type not found: " + name)
            .hint(like.isEmpty() ? "`gd type create 'struct " + plainC(name) + ";'` makes an empty one" : Suggest.hint(like));
    }
}
