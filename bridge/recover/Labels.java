package bridge.recover;

import java.util.ArrayList;
import java.util.List;

import bridge.program.Names;
import bridge.program.Prog;

import ghidra.app.cmd.label.SetLabelPrimaryCmd;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Program;
import ghidra.program.model.symbol.SourceType;
import ghidra.program.model.symbol.Symbol;
import ghidra.program.model.symbol.SymbolIterator;
import ghidra.program.model.symbol.SymbolType;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

/** Before analysis: symbols that aren't what they look like. Ghidra calls
 *  what is at an address by the first symbol it reads. That may be an
 *  assembler's own label where the source has a name too: LLVM puts `ltmp0`
 *  at the start of each section of a Mach-O object. Or a second name of what
 *  Ghidra knows by the first alone: Linux's `__x86_return_thunk` is
 *  `__pi___x86_return_thunk` too. And the symbols Linux has for the room
 *  before each of its functions, to patch code into: `__pfx_vfs_read` is 16
 *  NOPs. */
public final class Labels {
    private Labels() {}

    public static Void aside(Program p, TaskMonitor m) throws CancelledException {
        List<Symbol> names = new ArrayList<>();
        for (SymbolIterator it = p.getSymbolTable().getSymbolIterator("ltmp*", true); it.hasNext(); ) {
            m.checkCancelled();
            Symbol s = it.next();
            if (!s.isPrimary() || !Names.compilers(s)) continue;
            for (Symbol other : p.getSymbolTable().getSymbols(s.getAddress())) {
                if (other.getSource() != SourceType.IMPORTED || Names.compilers(other)) continue;
                names.add(other);
                break;
            }
        }
        names.addAll(fixups(p));
        for (Symbol s : names) new SetLabelPrimaryCmd(s.getAddress(), s.getName(), s.getParentNamespace()).applyTo(p);
        for (String before : ROOMS) room(p, before, m);
        helpers(p, m);
        return null;
    }

    /** eBPF's helpers, which code calls by number: Ghidra names all 211 when
     *  it loads a program, and then gives only one without a name its
     *  prototype, and its name with that. */
    private static void helpers(Program p, TaskMonitor m) throws CancelledException {
        if (Prog.helpers(p).isEmpty()) return;
        List<Symbol> all = new ArrayList<>();
        for (Symbol s : p.getSymbolTable().getPrimarySymbolIterator(Prog.helpers(p), true)) {
            m.checkCancelled();
            if (s.getSymbolType() == SymbolType.LABEL) all.add(s);
        }
        all.forEach(Symbol::delete);
    }

    /** The names that calls are read by (a processor's call fixups, by which
     *  a call of `__x86_indirect_thunk_rax` is one of what `rax` points to),
     *  where something else is before them. */
    private static List<Symbol> fixups(Program p) {
        List<Symbol> out = new ArrayList<>();
        for (String name : Fixups.targets(p).keySet()) {
            for (Symbol s : p.getSymbolTable().getGlobalSymbols(name)) {
                if (!s.isPrimary() && s.getSource() == SourceType.IMPORTED && s.getAddress().isMemoryAddress()) out.add(s);
            }
        }
        return out;
    }

    private static final List<String> ROOMS = List.of("__pfx_", "__cfi_");

    /** The name of the room before a function. */
    static boolean room(String name) {
        return ROOMS.stream().anyMatch(name::startsWith);
    }

    /** More than any kernel leaves before a function. */
    private static final long ROOM = 128;

    /** `__pfx_f`, or with a hash of its type `__cfi_f`, is a function to its
     *  symbol, and to Ghidra, which has it run on into `f`: every function
     *  would be there twice. It is a label. */
    private static void room(Program p, String before, TaskMonitor m) throws CancelledException {
        List<Function> none = new ArrayList<>();
        for (SymbolIterator it = p.getSymbolTable().getSymbolIterator(before + "*", true); it.hasNext(); ) {
            m.checkCancelled();
            Symbol s = it.next();
            Function f = p.getFunctionManager().getFunctionAt(s.getAddress());
            if (f == null || !s.getAddress().isMemoryAddress()) continue;
            for (Symbol of : p.getSymbolTable().getSymbols(s.getName().substring(before.length()))) {
                if (!of.getAddress().hasSameAddressSpace(s.getAddress())) continue;
                long behind = of.getAddress().subtract(s.getAddress());
                if (behind > 0 && behind <= ROOM) {
                    none.add(f);
                    break;
                }
            }
        }
        for (Function f : none) {
            Address at = f.getEntryPoint();
            p.getFunctionManager().removeFunction(at);
            p.getSymbolTable().removeExternalEntryPoint(at);
        }
    }
}
