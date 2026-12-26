package bridge.recover;

import java.util.Iterator;
import java.util.List;

import bridge.code.Declared;
import bridge.program.Prog;

import ghidra.app.cmd.function.NewFunctionStackAnalysisCmd;
import ghidra.app.plugin.core.analysis.ConstantPropagationAnalyzer;
import ghidra.app.plugin.core.analysis.DecompilerCallConventionAnalyzer;
import ghidra.app.plugin.core.analysis.DecompilerFunctionAnalyzer;
import ghidra.app.plugin.core.analysis.DecompilerSwitchAnalyzer;
import ghidra.app.plugin.core.function.SharedReturnAnalyzer;
import ghidra.app.plugin.core.function.StackVariableAnalyzer;
import ghidra.app.plugin.core.function.X86FunctionPurgeAnalyzer;
import ghidra.app.services.AbstractAnalyzer;
import ghidra.app.util.importer.MessageLog;
import ghidra.framework.options.Options;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.listing.FlowOverride;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Program;
import ghidra.program.model.symbol.FlowType;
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
        try {
            followed(p, code, m);
        } finally {
            Prog.plainAddresses(p);
        }
    }

    private static void followed(Program p, AddressSetView code, TaskMonitor m) throws CancelledException {
        tails(p, code, m);
        for (Class<? extends AbstractAnalyzer> c : List.of(DecompilerSwitchAnalyzer.class, ConstantPropagationAnalyzer.class)) {
            AbstractAnalyzer a = of(p, c);
            if (on(p, a)) a.added(p, code, m, new MessageLog());
        }
        tails(p, code, m); // by the addresses found
        if (!on(p, of(p, StackVariableAnalyzer.class))) return;
        // The analyzer itself passes over a function that has variables there.
        AddressSet at = new AddressSet();
        for (Iterator<Function> it = p.getFunctionManager().getFunctionsOverlapping(code); it.hasNext(); ) at.add(it.next().getEntryPoint());
        for (Address a : at.getAddresses(true)) {
            m.checkCancelled();
            Declared.keepingLocals(p.getFunctionManager().getFunctionAt(a), () -> new NewFunctionStackAnalysisCmd(a, true).applyTo(p, m));
        }
    }

    /** What the functions at `made` take and return, and how they are called:
     *  the rest of the analysis says it of those there were. */
    public static void signatures(Program p, AddressSetView made, TaskMonitor m) throws CancelledException {
        if (made.isEmpty()) return;
        for (Class<? extends AbstractAnalyzer> c : List.of(X86FunctionPurgeAnalyzer.class, DecompilerFunctionAnalyzer.class, DecompilerCallConventionAnalyzer.class)) {
            AbstractAnalyzer a = of(p, c);
            if (on(p, a)) a.added(p, made, m, new MessageLog());
        }
        Prog.plainAddresses(p);
    }

    /** The jumps of `code` to other functions are calls at the end of theirs.
     *  Ghidra looks for them as it makes the function they go to, which is
     *  none of another file's. */
    static void tails(Program p, AddressSetView code, TaskMonitor m) throws CancelledException {
        if (!on(p, of(p, SharedReturnAnalyzer.class))) return;
        for (Instruction in : p.getListing().getInstructions(code, true)) {
            m.checkCancelled();
            FlowType flow = in.getFlowType();
            if (!flow.isJump() || flow.isConditional() || in.getFlowOverride() != FlowOverride.NONE || in.getFlows().length != 1) continue;
            Function to = p.getFunctionManager().getFunctionAt(in.getFlows()[0]), by = p.getFunctionManager().getFunctionContaining(in.getMinAddress());
            if (to == null || to.isExternal() || to.equals(by) || by != null && by.getEntryPoint().equals(in.getMinAddress())) continue;
            in.setFlowOverride(FlowOverride.CALL_RETURN);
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
