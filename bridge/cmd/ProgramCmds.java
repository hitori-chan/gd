package bridge.cmd;

import java.io.IOException;
import java.util.Map;
import java.util.TreeMap;

import com.google.gson.JsonObject;

import bridge.Err;
import bridge.Json;
import bridge.Programs;
import bridge.Registry;
import bridge.Req;
import bridge.code.KeptC;
import bridge.cxx.ClassTypes;
import bridge.cxx.VtableLabels;
import bridge.golang.Golang;
import bridge.objc.Prototypes;
import bridge.objc.Setup;
import bridge.program.Variadics;
import bridge.recover.Cases;
import bridge.recover.CasesAway;
import bridge.recover.Devices;
import bridge.recover.GlobalEntries;
import bridge.recover.HiddenStrings;
import bridge.recover.Linux;
import bridge.recover.Outlined;
import bridge.recover.Passes;
import bridge.recover.Recover;
import bridge.recover.Undefined;
import bridge.recover.UnwindTable;
import bridge.recover.Warnings;
import bridge.rust.RustStrings;
import bridge.work.Baseline;
import bridge.work.ByHand;
import bridge.xnu.Dispatch;

import ghidra.app.plugin.core.analysis.AnalysisWorker;
import ghidra.app.plugin.core.analysis.AutoAnalysisManager;
import ghidra.framework.model.DomainFile;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Program;
import ghidra.program.model.symbol.Symbol;
import ghidra.program.util.GhidraProgramUtilities;
import ghidra.util.SystemUtilities;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

/** A program analyzed, saved, deleted. */
public final class ProgramCmds {
    private ProgramCmds() {}

    public static void register(Registry r) {
        r.project("delete_program", "Delete a program from the project (released first if open; check: only whether it may)", ProgramCmds::delete);
        r.prog("analyze", "Run auto-analysis on the current program", ProgramCmds::analyze);
        r.prog("save", "Save the current program's changes to the project", ProgramCmds::save);
    }

    static JsonObject programRef(Program p, DomainFile df) {
        return Json.obj("program", df.getName(), "program_path", df.getPathname(),
            "language", p.getLanguageID(), "imagebase", p.getImageBase());
    }

    private static JsonObject delete(Req r) {
        DomainFile df = r.programs.resolve(r.opt("program"));
        r.programs.notShown(df);
        r.programs.unchanged(df, r.opt("state"));
        if (r.bool("check", false)) return Json.obj("deleted", null);
        r.programs.close(df.getPathname());
        KeptC.delete(df);
        try {
            df.delete(); // manages its own commit
        } catch (IOException e) {
            throw Err.badState("delete failed (file in use?): " + e.getMessage());
        }
        return Json.obj("deleted", df.getPathname());
    }

    private static JsonObject analyze(Req r) throws Exception {
        JsonObject recovered = runAnalysis(r.p, r.m, r.bool("recover", true), Baseline.now(r.p));
        boolean saved = false;
        if (r.bool("save", false) && !r.programs.shared(r.p)) {
            try {
                Programs.save(r.p, r.m);
                saved = true;
            } catch (Err e) {
                throw new Err(e.code, "analysis completed but save failed: " + e.getMessage());
            }
        }
        Program p = r.bind(); // re-probed: analysis may have cycled the file
        noteEntryOutside(r, p);
        JsonObject d = Json.putAll(InfoCmds.counted(InfoCmds.meta(p), p), "saved", saved);
        recovered.entrySet().forEach(e -> d.add(e.getKey(), e.getValue()));
        return d;
    }

    private static JsonObject save(Req r) throws Exception {
        boolean changed = r.p.isChanged();
        Programs.save(r.p, r.m);
        DomainFile df = r.p.getDomainFile();
        return Json.obj("saved", df.getName(), "program_path", df.getPathname(), "changed", changed);
    }

    /**
     * Run auto-analysis synchronously. What Ghidra needs for that:
     *  - the analysis must run inside a program transaction, otherwise
     *    startAnalysis aborts (program.hasTerminatedTransaction());
     *  - it runs where it is asked for: inline, or, in a GUI whose tool
     *    shows the program, in that tool's analysis thread, where nothing
     *    else analyzes meanwhile;
     *  - one reAnalyzeAll pass isn't enough: by what the first brings in,
     *    the next finds more (glibc's libm: 21 functions), now and then a
     *    third. What analysis gets wrong is put right after each (Recover),
     *    so that the next has that code too.
     */
    static JsonObject runAnalysis(Program p, TaskMonitor m, boolean recover, Baseline.Before before) throws Exception {
        AutoAnalysisManager am = AutoAnalysisManager.getAnalysisManager(p);
        if (SystemUtilities.isInHeadlessMode() || am.getAnalysisTool() == null) {
            JsonObject recovered = analysis(am, p, m, recover, before);
            // Undo takes back writes, not the analysis.
            p.clearUndo();
            return recovered;
        }
        JsonObject[] recovered = new JsonObject[1];
        am.scheduleWorker(new AnalysisWorker() {
            @Override public String getWorkerName() { return "gd analyze"; }
            @Override public boolean analysisWorkerCallback(Program on, Object context, TaskMonitor both) throws Exception {
                recovered[0] = analysis(am, p, m, recover, before);
                return true;
            }
        }, null, true, m);
        return recovered[0];
    }

    /** Run what is scheduled; `cases`: null without the recovery. */
    private static void settle(AutoAnalysisManager am, Cases cases, TaskMonitor m) throws CancelledException {
        if (cases != null) cases.schedule(am);
        am.setProtectedLocations(UnwindTable.known(am.getProgram(), m)); // for one run
        if (SystemUtilities.isInHeadlessMode()) am.waitForAnalysis(3600, m);
        else am.startAnalysis(m, false); // waitForAnalysis is for a program a tool shows
    }

    private static JsonObject analysis(AutoAnalysisManager am, Program p, TaskMonitor m, boolean recover, Baseline.Before before)
            throws Exception {
        m.setMessage("analyzing " + p.getName());
        Setup.before(p);
        Variadics.conventions(p);
        am.initializeOptions();
        Map<String, Integer> counts = new TreeMap<>();
        try (ByHand hand = new ByHand(p, m)) {
            try {
                int entries = recover ? Req.tx(p, "gd global entries", () -> GlobalEntries.before(p, m)) : 0;
                if (entries > 0) counts.put("functions_added", entries);
                int ways = recover ? Req.tx(p, "gd Linux's tables", () -> Linux.before(p, m)) : 0;
                if (ways > 0) counts.put("linux_flows", ways);
                try (Passes ghidras = new Passes(p, am, recover, m)) {
                    passes(am, p, m, ghidras, recover, counts);
                }
            } finally {
                // One cut short has made what it made, too, but for an
                // import's, whose program goes.
                if (before != Baseline.NOTHING || !m.isCancelled()) Req.tx(p, "gd functions set by hand", () -> {
                    hand.restore();
                    CasesAway.after(p, TaskMonitor.DUMMY);
                    Baseline.record(p, before, counts);
                    return null;
                });
            }
        }
        JsonObject recovered = new JsonObject();
        counts.forEach(recovered::addProperty);
        // What Ghidra's own analysis records: the GUI does not offer to
        // analyze again, and scripts that require analysis run.
        int tx = p.startTransaction("gd mark analyzed");
        try {
            GhidraProgramUtilities.markProgramAnalyzed(p);
        } finally {
            p.endTransaction(tx, true);
        }
        return recovered;
    }

    /** Without `recover` what analysis gets wrong is left. */
    private static void passes(AutoAnalysisManager am, Program p, TaskMonitor m, Passes ghidras, boolean recover, Map<String, Integer> counts)
            throws Exception {
        Cases cases = recover ? new Cases(p) : null;
        for (int pass = 1, had = -1; pass <= 3; pass++) {
            m.checkCancelled();
            m.setMessage("analyzing pass " + pass + " of " + p.getName());
            am.reAnalyzeAll(null);
            Golang go = Golang.schedule(p, am, m);
            try {
                Req.tx(p, "gd analyze pass " + pass, () -> {
                    settle(am, cases, m);
                    return null;
                });
            } finally {
                if (go != null) go.close(p);
            }
            if (go != null) go.count(counts);
            ghidras.later(m);
            if (recover) recover(am, p, cases, m, counts);
            int fns = p.getFunctionManager().getFunctionCount();
            if (fns == had) break; // converged
            had = fns;
        }
        if (recover) Req.tx(p, "gd memory outside the file", () -> {
            int registers = Devices.run(p, m);
            if (registers > 0) counts.put("registers", registers);
            Undefined.narrow(p, m);
            int outlined = Outlined.run(p, m); // once every function is known
            if (outlined > 0) counts.put("outlined", outlined);
            settle(am, cases, m);
            return null;
        });
        Req.tx(p, "gd calling conventions", () -> {
            ghidras.last();
            settle(am, cases, m);
            return null;
        });
        if (recover) Req.tx(p, "gd classes and dispatch tables", () -> {
            int named = VtableLabels.run(p, m);
            if (named > 0) counts.put("vtables_named", named);
            int n = ClassTypes.all(p, m);
            if (n > 0) counts.put("classes_typed", n);
            Dispatch.run(p, m, counts);
            settle(am, cases, m); // the handlers it made functions
            Variadics.all(p, m);
            Prototypes.all(p, m);
            Warnings.arguments(p, m);
            int strings = HiddenStrings.run(p, m);
            if (strings > 0) counts.put("strings_added", strings);
            int literals = RustStrings.run(p, m);
            if (literals > 0) counts.put("rust_literals", literals);
            return null;
        });
    }

    /** Rounds of the recovery after one pass of the analysis, at most. */
    private static final int ROUNDS = 4;

    /** Put right what analysis got wrong, and analyse what that brings in,
     *  until it changes nothing. */
    private static void recover(AutoAnalysisManager am, Program p, Cases cases, TaskMonitor m, Map<String, Integer> counts) throws Exception {
        m.setMessage("recovering " + p.getName());
        Recover recovery = new Recover(p, cases, m, counts);
        for (int round = 1; round <= ROUNDS; round++) {
            boolean last = round == ROUNDS;
            boolean more = Req.tx(p, "gd recover " + round, () -> {
                boolean changed = recovery.round(last);
                int methods = Setup.methods(p, m);
                if (methods > 0) counts.merge("functions_added", methods, Integer::sum);
                settle(am, cases, m);
                return changed || methods > 0;
            });
            if (!more) return;
        }
    }

    /** The program's entry (as `info` names it) outside memory, where a
     *  loader misread a thinned kernel's: analysis has nowhere to start. */
    static void noteEntryOutside(Req r, Program p) {
        for (String name : new String[] {"entry", "_start", "start"}) {
            for (Symbol s : p.getSymbolTable().getGlobalSymbols(name)) {
                Address a = s.getAddress();
                if (!a.isMemoryAddress() || p.getMemory().contains(a) || !p.getSymbolTable().isExternalEntryPoint(a)) continue;
                r.notes.add("entry point " + a + " is outside memory, so analysis cannot start there: "
                    + "`gd fn create ADDR` at the real entry, then `gd open --analyze`");
                return;
            }
        }
    }
}
