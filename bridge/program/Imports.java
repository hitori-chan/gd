package bridge.program;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.Memory;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.symbol.ExternalLocation;
import ghidra.program.model.symbol.Symbol;
import ghidra.program.model.symbol.SymbolIterator;
import ghidra.program.model.symbol.SymbolTable;
import ghidra.program.model.symbol.SymbolType;

/** What a program takes from other files. Ghidra has the functions as
 *  external symbols, with a stand-in for each in the EXTERNAL block it
 *  makes; of data (a variable, another file's vtable or typeinfo) an ELF
 *  has only a label there. */
public final class Imports {
    private final Program p;
    private final Map<Symbol, Address> at;
    private final Set<Address> taken;

    public Imports(Program p) {
        this.p = p;
        at = addresses(p);
        taken = new HashSet<>(at.values());
    }

    /** Each one's symbol, once. */
    public List<Symbol> all() {
        List<Symbol> out = new ArrayList<>();
        for (Symbol s : p.getSymbolTable().getExternalSymbols()) {
            if (s.getSymbolType() == SymbolType.FUNCTION || s.getSymbolType() == SymbolType.LABEL) out.add(s);
        }
        MemoryBlock ext = p.getMemory().getBlock(MemoryBlock.EXTERNAL_BLOCK_NAME);
        if (ext == null) return out;
        for (SymbolIterator it = p.getSymbolTable().getSymbolIterator(ext.getStart(), true); it.hasNext(); ) {
            Symbol s = it.next();
            if (s.getAddress().compareTo(ext.getEnd()) > 0) break;
            if (data(s)) out.add(s);
        }
        return out;
    }

    /** The address of an external symbol to act on, or null. */
    public Address address(Symbol s) {
        return at.get(s);
    }

    /** Whether `s` is the label of imported data. */
    public boolean data(Symbol s) {
        return s.getSymbolType() == SymbolType.LABEL && s.isPrimary() && !s.isDynamic() && inBlock(s)
            && !taken.contains(s.getAddress());
    }

    /** Whether `s` says no more than an import's own symbol does: the
     *  function its calls go through, or the stand-in for it. */
    public boolean repeats(Symbol s) {
        if (s.isExternal()) return false;
        if (inBlock(s) && taken.contains(s.getAddress())) return true;
        if (!(s.getObject() instanceof Function f)) return false;
        Function to = Prog.thunkBase(f);
        return to.isExternal() && (inBlock(s) || s.getAddress().equals(at.get(to.getSymbol())));
    }

    private static boolean inBlock(Symbol s) {
        return outside(s.getProgram(), s.getAddress());
    }

    /** `a` is in the block Ghidra makes for imports, which no file has. */
    static boolean outside(Program p, Address a) {
        MemoryBlock b = a.isMemoryAddress() ? p.getMemory().getBlock(a) : null;
        return b != null && b.isExternalBlock();
    }

    /** The import's symbol as the file has it: mangled, where it is. */
    public static String symbol(Symbol s) {
        String mangled = mangled(s);
        return mangled != null ? mangled : Names.qn(s);
    }

    /** Its mangled name, when `s` has another. */
    public static String mangled(Symbol s) {
        if (!s.isExternal()) return Names.mangledAlias(s.getProgram(), s.getAddress());
        ExternalLocation l = s.getProgram().getExternalManager().getExternalLocation(s);
        return l == null ? null : l.getOriginalImportedName();
    }

    /** An import's address to act on (the abstract EXTERNAL:000000xx
     *  alone is not): the lowest of its thunks (PLT stub, EXTERNAL-block
     *  thunk), else a symbol for it in the EXTERNAL block (data imports).
     *  Thunks report the thunked function's namespace, so they are found
     *  through the external function, not by scanning every symbol. Keyed
     *  by symbol: C++ overloads share a simple name. */
    private static Map<Symbol, Address> addresses(Program p) {
        Map<Symbol, Address> got = new HashMap<>();
        Memory mem = p.getMemory();
        SymbolTable st = p.getSymbolTable();
        for (Symbol s : st.getExternalSymbols()) {
            try {
                if (!(s.getObject() instanceof Function f)) continue;
                Address[] thunks = f.getFunctionThunkAddresses(true);
                if (thunks == null) continue;
                for (Address a : thunks) {
                    if (mem.contains(a)) got.merge(s, a, (x, y) -> x.compareTo(y) <= 0 ? x : y);
                }
            } catch (Exception ignored) {}
        }
        MemoryBlock ext = mem.getBlock(MemoryBlock.EXTERNAL_BLOCK_NAME);
        if (ext == null) return got;
        Map<String, Address> labels = new HashMap<>();
        for (SymbolIterator it = st.getSymbolIterator(ext.getStart(), true); it.hasNext(); ) {
            Symbol s = it.next();
            if (s.getAddress().compareTo(ext.getEnd()) > 0) break;
            labels.merge(Names.qn(s), s.getAddress(), (x, y) -> x.compareTo(y) <= 0 ? x : y);
        }
        for (Symbol s : st.getExternalSymbols()) {
            Address a = labels.get(Names.qn(s));
            if (a != null) got.putIfAbsent(s, a);
        }
        return got;
    }
}
