package bridge.recover;

import ghidra.app.plugin.core.analysis.AutoAnalysisManager;
import ghidra.app.services.AbstractAnalyzer;
import ghidra.app.services.AnalysisPriority;
import ghidra.app.services.AnalyzerType;
import ghidra.app.util.importer.MessageLog;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.listing.Program;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

/** Something of gd's in the midst of Ghidra's analysis, once in the one that
 *  starts next. */
public final class Step extends AbstractAnalyzer {
    public interface Body {
        void run(TaskMonitor m, MessageLog log) throws Exception;
    }

    private final Body body;

    private Step(String name, AnalysisPriority priority, Body body) {
        super(name, "What gd adds to Ghidra's analysis", AnalyzerType.BYTE_ANALYZER);
        this.body = body;
        setPriority(priority);
        setSupportsOneTimeAnalysis();
    }

    /** At `priority` among Ghidra's analyzers. */
    public static void schedule(AutoAnalysisManager am, String name, AnalysisPriority priority, Body body) {
        am.scheduleOneTimeAnalysis(new Step(name, priority, body), am.getProgram().getMemory());
    }

    @Override
    public boolean canAnalyze(Program p) {
        return true;
    }

    @Override
    public boolean added(Program p, AddressSetView set, TaskMonitor m, MessageLog log) throws CancelledException {
        try {
            body.run(m, log);
            return true;
        } catch (CancelledException e) {
            throw e;
        } catch (Exception e) {
            m.checkCancelled();
            log.appendMsg(getName() + ": " + e);
            System.err.println("bridge: " + getName() + ": " + e);
            return false;
        }
    }
}
