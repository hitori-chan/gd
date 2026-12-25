package bridge.recover;

import java.util.Iterator;
import java.util.List;

import bridge.code.Declared;

import ghidra.app.cmd.function.NewFunctionStackAnalysisCmd;
import ghidra.app.plugin.core.analysis.ConstantPropagationAnalyzer;
import ghidra.app.plugin.core.analysis.DecompilerSwitchAnalyzer;
import ghidra.app.plugin.core.function.StackVariableAnalyzer;
import ghidra.app.services.AbstractAnalyzer;
import ghidra.app.util.importer.MessageLog;
import ghidra.framework.options.Options;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Program;
import ghidra.util.classfinder.ClassSearcher;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

/** What Ghidra's analysis finds in code by following it, for code read when
 *  no analysis runs: where switches go, addresses made by two instructions,
 *  and what is on the stack. */
public final class Followed {
    private Followed() {}

    /** In the functions `code` lies in (caller holds a transaction); an
     *  analyzer that is off for the program stays so. */
    public static void follow(Program p, AddressSetView code, TaskMonitor m) throws CancelledException {
        if (code.isEmpty()) return;
        for (Class<? extends AbstractAnalyzer> c : List.of(DecompilerSwitchAnalyzer.class, ConstantPropagationAnalyzer.class)) {
            AbstractAnalyzer a = of(p, c);
            if (on(p, a)) a.added(p, code, m, new MessageLog());
        }
        if (!on(p, of(p, StackVariableAnalyzer.class))) return;
        // The analyzer itself passes over a function that has variables there.
        AddressSet at = new AddressSet();
        for (Iterator<Function> it = p.getFunctionManager().getFunctionsOverlapping(code); it.hasNext(); ) at.add(it.next().getEntryPoint());
        for (Address a : at.getAddresses(true)) {
            m.checkCancelled();
            Declared.keepingLocals(p.getFunctionManager().getFunctionAt(a), () -> new NewFunctionStackAnalysisCmd(a, true).applyTo(p, m));
        }
    }

    private static boolean on(Program p, AbstractAnalyzer a) {
        return a != null && p.getOptions(Program.ANALYSIS_PROPERTIES).getBoolean(a.getName(), a.getDefaultEnablement(p));
    }

    /** The one of a kind that is for `p`, set as its options say; null for
     *  none. */
    static <T extends AbstractAnalyzer> T of(Program p, Class<T> kind) {
        T a = ClassSearcher.getInstances(kind).stream().filter(x -> x.canAnalyze(p)).findFirst().orElse(null);
        if (a == null) return null;
        Options all = p.getOptions(Program.ANALYSIS_PROPERTIES);
        a.optionsChanged(all.getOptions(a.getName()), p);
        return a;
    }
}
