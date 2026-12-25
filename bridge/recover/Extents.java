package bridge.recover;

import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Map;
import java.util.NavigableMap;
import java.util.Set;
import java.util.TreeMap;
import java.util.WeakHashMap;

import ghidra.app.util.bin.format.elf.ElfConstants;
import ghidra.app.util.bin.format.elf.ElfSymbol;
import ghidra.app.util.bin.format.elf.ElfSymbolTable;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

/** Where functions start and end by the file's symbols, whose sizes Ghidra
 *  doesn't keep: for a program with no table to unwind by, as the Linux
 *  kernel and its modules are. */
final class Extents {
    private Extents() {}

    private record Kept(Address base, NavigableMap<Address, UnwindTable.Entry> all) {}

    /** The file stays as it is, and is long to read. */
    private static final Map<Program, Kept> KEPT = Collections.synchronizedMap(new WeakHashMap<>());

    /** Empty where a table says it, or the file has no symbols of its own:
     *  a library's exported ones are some of its functions. */
    static NavigableMap<Address, UnwindTable.Entry> of(Program p, TaskMonitor m) throws CancelledException {
        for (String table : new String[] {".eh_frame", ".ARM.exidx"}) if (p.getMemory().getBlock(table) != null) return Collections.emptyNavigableMap();
        Kept kept = KEPT.get(p);
        if (kept == null || !kept.base.equals(p.getImageBase())) {
            kept = new Kept(p.getImageBase(), Collections.unmodifiableNavigableMap(read(p, m)));
            KEPT.put(p, kept);
        }
        return kept.all;
    }

    private static NavigableMap<Address, UnwindTable.Entry> read(Program p, TaskMonitor m) throws CancelledException {
        TreeMap<Address, UnwindTable.Entry> out = new TreeMap<>();
        ElfFile file = ElfFile.of(p);
        if (file == null) return out;
        Map<String, Address> named = new HashMap<>();
        Set<String> twice = new HashSet<>(); // static functions of two files
        Map<Address, String> parts = new HashMap<>();
        for (ElfSymbolTable t : file.elf.getSymbolTables()) {
            if (t.isDynamic()) continue;
            for (ElfSymbol s : t.getSymbols()) {
                m.checkCancelled();
                String name = s.isFunction() ? s.getNameAsString() : null;
                if (name == null || Labels.room(name)) continue;
                Address at = file.at(s);
                if (at != null && file.elf.e_machine() == ElfConstants.EM_ARM) at = at.getNewAddress(at.getOffset() & ~1L); // Thumb's
                MemoryBlock b = at == null ? null : p.getMemory().getBlock(at);
                if (b == null || !b.isExecute()) continue;
                boolean part = name.endsWith(".cold");
                Address end = s.getSize() > 0 && s.getSize() <= b.getEnd().subtract(at) + 1 ? at.addWrap(s.getSize()) : null;
                if (part && end == null) continue;
                // of two names the one that says more
                UnwindTable.Entry had = out.get(at);
                if (had != null && had.end() != null && (end == null || had.end().compareTo(end) >= 0)) continue;
                out.put(at, new UnwindTable.Entry(!part, end, true, null));
                if (part) parts.put(at, name.substring(0, name.length() - ".cold".length()));
                else if (named.put(name, at) != null) twice.add(name);
            }
        }
        parts.forEach((at, of) -> {
            if (named.containsKey(of) && !twice.contains(of)) out.computeIfPresent(at, (k, e) -> new UnwindTable.Entry(e.function(), e.end(), true, named.get(of)));
        });
        return out;
    }
}
