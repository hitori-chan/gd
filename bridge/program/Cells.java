package bridge.program;

import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;

import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Data;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.ReferenceManager;

/** Pointers the linker or the compiler made so that code can reach a symbol:
 *  the GOT's slots, Mach-O's symbol pointers, the constants ARM keeps among
 *  its code. They hold that address for good, so what reads one uses the
 *  symbol. (A program's own pointer variable is another matter: it can come
 *  to hold anything.) */
public final class Cells {
    private Cells() {}

    private static final Set<String> GOT = Set.of(".got", ".got.plt", "%got", "__got", "__auth_got", "__nl_symbol_ptr", "__la_symbol_ptr");

    /** A use of a symbol by way of the pointer at `cell`. */
    public record Use(Reference ref, Address cell) {}

    /** The code that reads a cell holding one of `targets`: not a stub that
     *  only jumps there, nor where the function goes on to refer to the
     *  target itself (Ghidra followed the address it read). */
    public static List<Use> uses(Program p, Iterable<Address> targets) {
        ReferenceManager rm = p.getReferenceManager();
        List<Use> out = new ArrayList<>();
        for (Address t : targets) {
            List<Address> cells = new ArrayList<>();
            TreeSet<Address> direct = new TreeSet<>();
            for (Reference r : rm.getReferencesTo(t)) {
                if (is(p, r.getFromAddress())) cells.add(r.getFromAddress());
                else direct.add(r.getFromAddress());
            }
            for (Address cell : cells) {
                TreeMap<Address, Reference> reads = new TreeMap<>();
                for (Reference r : rm.getReferencesTo(cell)) {
                    if (p.getListing().getInstructionAt(r.getFromAddress()) != null) reads.put(r.getFromAddress(), r);
                }
                reads.forEach((at, r) -> {
                    Function f = Prog.containing(p, at);
                    if (f != null && f.isThunk()) return;
                    Address use = direct.ceiling(at), again = reads.higherKey(at);
                    boolean followed = use != null && (again == null || use.compareTo(again) < 0)
                        && (use.equals(at) || f != null && f.getBody().contains(use));
                    if (!followed) out.add(new Use(r, cell));
                });
            }
        }
        return out;
    }

    /** A pointer at `a` is such a cell. */
    private static boolean is(Program p, Address a) {
        MemoryBlock b = p.getMemory().getBlock(a);
        if (b == null) return false;
        Data d = p.getListing().getDefinedDataAt(a);
        return d != null && d.isPointer() && (GOT.contains(b.getName()) || b.isExecute());
    }

    /** `a` is in the GOT. */
    public static boolean inGot(Program p, Address a) {
        MemoryBlock b = p.getMemory().getBlock(a);
        return b != null && GOT.contains(b.getName());
    }
}
