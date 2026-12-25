package bridge.recover;

import java.util.LinkedHashMap;
import java.util.Map;

import ghidra.app.plugin.core.analysis.AutoAnalysisManager;
import ghidra.app.util.opinion.PeLoader;
import ghidra.framework.options.Options;
import ghidra.program.model.listing.Program;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

/** What Ghidra doesn't do in the passes of gd's analysis, or in the later
 *  ones, where gd knows better or the first did it. The options are the
 *  user's: they are as they were when it ends. */
public final class Passes implements AutoCloseable {
    /** Ghidra's guess that a function doesn't return, from three calls with
     *  what may be data or a function behind them. It ends every function
     *  that calls it there. In CPython for ARM64 Windows it takes
     *  `_Py_Dealloc` for one, of 9,000 calls. Off in a Windows program whose
     *  table says where each function ends: NoReturn knows by that. */
    private static final String STOPS = "Non-Returning Functions - Discovered";
    /** Its guess that a jump past another function's start goes to a
     *  function: a call at the end of one ("Shared Return Calls"). It takes
     *  a switch for such a jump too, to its first case, and makes that a
     *  function again as often as `Unwind.inside` takes it back. Off after
     *  the first pass, where the unwind tables say what functions there are. */
    private static final String JUMPS = "Shared Return Calls.Assume Contiguous Functions Only";
    /** How long it decompiles a function for the targets of its jumps: each
     *  one that jumps by a register, in every pass, though what that finds
     *  the first pass did. An interpreter's loop takes all the time there
     *  is, once for each of its jumps that isn't in a function: a minute,
     *  if left to Ghidra. */
    private static final String SECONDS = "Decompiler Switch Analysis.Analysis Decompiler Timeout (sec)";
    /** Its guess of calling conventions: it decompiles each function that has
     *  none, in every pass, and nothing in the passes needs it. So once, at
     *  the end. There, too, one the decompiler isn't done with takes all the
     *  time there is (ninja's `real_main`, 9 KB). */
    private static final String CONVENTIONS = "Call Convention ID";
    private static final String THEIR_SECONDS = CONVENTIONS + ".Analysis Decompiler Timeout (sec)";
    private static final int FIRST = 20, FEW = 10;

    private final AutoAnalysisManager am;
    private final Options options;
    private final Program p;
    private final boolean recover;
    private final Map<String, Object> were = new LinkedHashMap<>();
    private boolean first = true;
    /** The conventions are still to do. */
    private boolean owed;

    /** `recover`: what Ghidra gets wrong is put right. */
    public Passes(Program p, AutoAnalysisManager am, boolean recover, TaskMonitor m) throws CancelledException {
        this.p = p;
        this.am = am;
        this.recover = recover;
        options = p.getOptions(Program.ANALYSIS_PROPERTIES);
        boolean ends = recover && PeLoader.PE_NAME.equals(p.getExecutableFormat()) && !UnwindTable.read(p, m).isEmpty();
        Map<String, Object> to = new LinkedHashMap<>();
        if (ends && options.getBoolean(STOPS, true)) to.put(STOPS, false);
        // the symbols tell a function from a jump into another's cold part
        if (recover && options.getBoolean(JUMPS, true) && !Extents.of(p, m).isEmpty()) to.put(JUMPS, false);
        owed = am.getAnalyzer(CONVENTIONS) != null && options.getBoolean(CONVENTIONS, true);
        if (owed) to.put(CONVENTIONS, false);
        if (owed && options.getInt(THEIR_SECONDS, 0) > FEW) to.put(THEIR_SECONDS, FEW);
        if (options.getInt(SECONDS, 0) > FIRST) to.put(SECONDS, FIRST);
        set(to);
    }

    /** The passes are over: what was left for the end, scheduled. */
    public void last() {
        if (!owed) return;
        owed = false;
        apply(Map.of(CONVENTIONS, true));
        am.scheduleOneTimeAnalysis(am.getAnalyzer(CONVENTIONS), p.getMemory());
    }

    /** The first pass is over. */
    public void later(TaskMonitor m) throws CancelledException {
        if (!first) return;
        first = false;
        Map<String, Object> to = new LinkedHashMap<>();
        if (recover && options.getBoolean(JUMPS, true) && !UnwindTable.read(p, m).isEmpty()) to.put(JUMPS, false);
        if (options.getInt(SECONDS, 0) > FEW) to.put(SECONDS, FEW);
        set(to);
    }

    @Override
    public void close() {
        apply(were);
    }

    private void set(Map<String, Object> to) {
        to.forEach((k, v) -> were.putIfAbsent(k, v instanceof Integer ? (Object) options.getInt(k, 0) : (Object) options.getBoolean(k, true)));
        apply(to);
    }

    private void apply(Map<String, Object> to) {
        if (to.isEmpty()) return;
        int tx = p.startTransaction("gd analysis options");
        try {
            to.forEach((k, v) -> {
                if (v instanceof Integer i) options.setInt(k, i);
                else options.setBoolean(k, (Boolean) v);
            });
            am.initializeOptions();
        } finally {
            p.endTransaction(tx, true);
        }
    }
}
