package bridge.recover;

import java.util.Map;
import java.util.NavigableMap;
import java.util.NavigableSet;

import bridge.program.Prog;

import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Program;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

/** What auto-analysis gets wrong, put right after it (measured on an arm64e
 *  kext, docs/RESEARCH.md, and on one C source built for many targets):
 *
 *  - {@link JumpTables}, {@link OpenTables}: tables Ghidra cannot read, so
 *    their cases are left out of the function;
 *  - {@link Splits}: a function cut in two at its first instruction, a data
 *    symbol made a function;
 *  - {@link GlobalEntries}: 64-bit PowerPC's functions with two entries;
 *  - {@link Entries}: functions left inside other code, or that only data
 *    points to;
 *  - {@link Unwind}: functions only the exception tables name, and
 *    {@link Leaves}: those a Windows program's leave out;
 *  - {@link NoReturn}: calls a function ends in, which don't return;
 *  - {@link Pointers}: relocated words that are bytes to Ghidra;
 *  - {@link Jumps}: import stubs taken for functions that call, jumps out
 *    of the program's memory;
 *  - {@link Addresses}: addresses made in a register, with no reference;
 *  - {@link Alone}: functions nothing refers to, once all else is known.
 *
 *  Each pass leaves alone what it does not recognise exactly. What the
 *  loader left undone comes before analysis: {@link Relocations}. */
public final class Recover {
    private final Program p;
    private final TaskMonitor m;
    private final Map<String, Integer> counts;
    // What a round needn't read again.
    private final Cases cases;
    private final OpenTables open;
    private final NoReturn noReturn;

    /** `counts`: what the rounds change, added up. */
    public Recover(Program p, Cases cases, TaskMonitor m, Map<String, Integer> counts) {
        this.p = p;
        this.m = m;
        this.counts = counts;
        this.cases = cases;
        open = new OpenTables(p, cases);
        noReturn = new NoReturn(p);
    }

    /** Run every pass once; false when none changed anything. The code a
     *  pass brings in is analysed before the next round (a case may hold
     *  another switch). `last`: no more come, whatever this one changes. */
    public boolean round(boolean last) throws CancelledException {
        int before = counts.values().stream().mapToInt(Integer::intValue).sum();
        add("functions_removed", Splits.data(p, m));
        add("functions_removed", Splits.fill(p, m));
        add("functions_joined", Splits.join(p, m));
        add("functions_joined", GlobalEntries.join(p, m));
        GlobalEntries.conventions(p, m);
        // before what looks at the functions calls go to
        Fixups.set(p, m);
        add("import_stubs", Jumps.stubs(p, m));
        NavigableMap<Address, UnwindTable.Entry> unwound = UnwindTable.read(p, m);
        if (Unwind.read(p, unwound, m)) unwound = UnwindTable.read(p, m); // it goes by the code, too
        add("functions_added", Entries.inCode(p, unwound, m));
        add("jump_tables", JumpTables.run(p, cases, m));
        add("functions_added", Entries.inVtables(p, m));
        NavigableSet<Address> starts = unwound.navigableKeySet();
        boolean ended = noReturn.run(unwound, m) > 0;
        add("functions_removed", Unwind.parts(p, unwound, m));
        add("functions_added", Unwind.run(p, unwound, m));
        add("functions_removed", Unwind.inside(p, unwound, m));
        add("functions_removed", Splits.handlers(p, m));
        add("functions_added", Leaves.run(p, unwound, m));
        add("functions_joined", Splits.inside(p, starts, m));
        add("functions_added", Tails.run(p, m));
        // once each function has its own code: a switch is one's
        add("jump_tables", open.run(starts, m));
        add("pointers", Pointers.run(p, m));
        add("functions_added", Entries.inTables(p, m));
        add("functions_added", Entries.inVectors(p, m));
        add("functions_added", Jumps.reached(p, m));
        add("tail_calls", Jumps.outside(p, m));
        Jumps.names(p, m);
        if (!last && (ended || counts.values().stream().mapToInt(Integer::intValue).sum() > before)) return true;
        // once all code is known
        int never = noReturn.mark(m);
        add("never_return", never);
        if (!last && never > 0) return true;
        add("addresses", Addresses.run(p, cases, m));
        int alone = Alone.run(p, unwound, m);
        add("functions_added", alone);
        return alone > 0;
    }

    private void add(String k, int n) {
        Prog.plainAddresses(p);
        if (n > 0) counts.merge(k, n, Integer::sum);
    }
}
