package bridge.recover;

import java.util.ArrayList;
import java.util.Iterator;
import java.util.List;

import bridge.program.Prog;

import ghidra.app.util.PseudoDisassembler;
import ghidra.program.model.address.Address;
import ghidra.program.model.data.PointerDataType;
import ghidra.program.model.data.Undefined;
import ghidra.program.model.listing.Data;
import ghidra.program.model.listing.Listing;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.Memory;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.reloc.Relocation;
import ghidra.program.model.symbol.RefType;
import ghidra.program.model.symbol.ReferenceManager;
import ghidra.program.model.symbol.SourceType;
import ghidra.program.model.util.CodeUnitInsertionException;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

/** Pointers Ghidra has as bytes. A relocation says a word is one. The
 *  loader gives a variable with a symbol its size alone (`undefined8`, or
 *  `undefined1[16]` for a table of two), so what it points to has no
 *  reference from it. */
final class Pointers {
    private Pointers() {}

    static int run(Program p, TaskMonitor m) throws CancelledException {
        Memory mem = p.getMemory();
        int word = p.getDefaultPointerSize();
        if (word != 4 && word != 8) return 0;
        List<Address> slots = new ArrayList<>();
        for (Iterator<Relocation> it = p.getRelocationTable().getRelocations(); it.hasNext(); ) {
            m.checkCancelled();
            Address at = it.next().getAddress();
            MemoryBlock b = mem.getBlock(at);
            if (b == null || !b.isInitialized() || b.isExecute() || Prog.metaBlock(b)) continue;
            if (!p.getReferenceManager().hasReferencesFrom(at)) slots.add(at);
        }
        int n = 0;
        for (Address at : slots) {
            m.checkCancelled();
            Address to = Entries.pointer(p, at, word);
            if (to != null && mem.contains(to) && refer(p, at, to, word)) n++;
        }
        return n;
    }

    private static boolean refer(Program p, Address at, Address to, int word) {
        Listing l = p.getListing();
        Data d = l.getDefinedDataContaining(at);
        if (d != null && d.hasStringValue()) return false;
        Address code = PseudoDisassembler.getNormalizedDisassemblyAddress(p, to);
        if (l.getInstructionAt(code) != null) to = code; // Thumb's low bit
        if (d == null || d.getMinAddress().equals(at) && d.getLength() == word && Undefined.isUndefined(d.getDataType())) {
            Address end = at.add(word - 1);
            try {
                if (d != null) l.clearCodeUnits(at, end, false);
                if (l.isUndefined(at, end)) l.createData(at, PointerDataType.dataType, word);
            } catch (CodeUnitInsertionException e) {
                // the reference alone
            }
        }
        // The pointer has one, by all its bits.
        ReferenceManager refs = p.getReferenceManager();
        if (refs.getReference(at, to, 0) == null) {
            refs.removeAllReferencesFrom(at);
            refs.addMemoryReference(at, to, RefType.DATA, SourceType.ANALYSIS, 0);
        }
        return true;
    }
}
