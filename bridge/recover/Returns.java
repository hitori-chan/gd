package bridge.recover;

import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Deque;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.NavigableMap;
import java.util.Set;
import java.util.concurrent.Callable;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.FutureTask;
import java.util.stream.Stream;

import bridge.program.Gaps;
import bridge.program.Handlers;
import bridge.program.Prog;
import bridge.program.Unread;
import bridge.work.Baseline;
import bridge.work.ByHand;
import bridge.work.Kept;

import ghidra.app.cmd.disassemble.DisassembleCommand;
import ghidra.app.cmd.function.CreateFunctionCmd;
import ghidra.app.plugin.core.analysis.AnalysisWorker;
import ghidra.app.plugin.core.analysis.AutoAnalysisManager;
import ghidra.app.util.PseudoDisassembler;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.listing.FlowOverride;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Listing;
import ghidra.program.model.listing.Program;
import ghidra.program.model.symbol.SourceType;
import ghidra.util.SystemUtilities;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

/** What someone says of a function: that it never returns, or that it does.
 *  The code of what calls it ends there, or goes on. What people did to the
 *  code behind stays: functions of theirs, comments, tags. */
public final class Returns {
    private final Program p;
    private final NoReturn n;
    private final NavigableMap<Address, UnwindTable.Entry> unwound;
    /** Functions someone said never return, and those someone removed. */
    private final AddressSetView said, removed;
    private final Set<Function> held = new LinkedHashSet<>();
    private final List<Address> cut = new ArrayList<>();
    /** The functions there are again. */
    private final AddressSet made = new AddressSet();

    private Returns(Program p, AddressSetView never, AddressSetView back, TaskMonitor m) throws CancelledException {
        this.p = p;
        said = never;
        removed = Baseline.removed(p);
        unwound = UnwindTable.read(p, m);
        n = new NoReturn(p);
        n.starts = unwound.keySet();
        n.pads = Handlers.landings(p, m);
        n.theirs = ByHand.people(p);
        n.back = back;
        n.data = false; // the file's, or made for code that may come back
    }

    /** The functions that so never return, or do, as well; those that would,
     *  but for what someone said of them; and the calls that end their
     *  functions still, as another starts behind. */
    public record Also(List<Function> functions, Set<Function> held, List<Address> cut) {}

    /** `f` never returns, or, not `never`, does (caller holds a
     *  transaction); those someone said never return, and those they said do,
     *  stay as they are. */
    public static Also say(Program p, Function f, boolean never, AddressSetView saidNever, AddressSetView saidReturn, TaskMonitor m)
            throws Exception {
        Function of = Prog.thunkBase(f);
        return alone(p, m, () -> {
            Returns r = new Returns(p, saidNever, saidReturn, m);
            return new Also(never ? r.never(of, m) : r.back(of, m), r.held, r.cut);
        });
    }

    /** Run `body`, and no analysis: ClearFlowAndRepairCmd starts what is
     *  queued, which is some for every change since the program was opened.
     *  In a window Ghidra analyses each change anyway. */
    private static <T> T alone(Program p, TaskMonitor m, Callable<T> body) throws Exception {
        if (!SystemUtilities.isInHeadlessMode()) return body.call();
        AutoAnalysisManager am = AutoAnalysisManager.getAnalysisManager(p);
        FutureTask<T> task = new FutureTask<>(body);
        am.scheduleWorker(new AnalysisWorker() {
            @Override public String getWorkerName() { return "gd"; }
            @Override public boolean analysisWorkerCallback(Program on, Object context, TaskMonitor both) {
                am.cancelQueuedTasks();
                task.run();
                return true;
            }
        }, null, false, m);
        try {
            return task.get();
        } catch (ExecutionException e) {
            throw e.getCause() instanceof Exception x ? x : e;
        }
    }

    private List<Function> never(Function f, TaskMonitor m) throws CancelledException {
        Kept kept = new Kept(p, m);
        CasesAway cases = CasesAway.before(p, m);
        f.setNoReturn(true);
        n.end(n.calls(f), m);
        List<Function> also = n.stay(n.callers(f), m);
        for (Function g : Stream.concat(Stream.of(f), also.stream()).toList()) {
            for (Function by : n.callers(g)) if (!also.contains(by) && said.contains(by.getEntryPoint()) && !n.leaves(by, m)) held.add(by);
        }
        Set<Function> shorter = new LinkedHashSet<>();
        for (Function g : Stream.concat(Stream.of(f), also.stream()).toList()) {
            for (Instruction call : n.calls(g)) if (p.getFunctionManager().getFunctionContaining(call.getMinAddress()) instanceof Function by) shorter.add(by);
        }
        cases.settle(shorter);
        kept.back();
        return also;
    }

    /** `first` returns, and what never did as it called that. */
    private List<Function> back(Function first, TaskMonitor m) throws CancelledException {
        List<Function> out = new ArrayList<>(List.of(first));
        first.setNoReturn(false);
        for (int i = 0; i < out.size(); i++) {
            m.checkCancelled();
            Function f = out.get(i);
            Set<Function> longer = new LinkedHashSet<>();
            AddressSet unread = new AddressSet();
            for (Instruction call : n.calls(f)) {
                if (NoReturn.jumps(call) || last(call, m)) continue;
                if (call.getFlowOverride() == FlowOverride.CALL_RETURN) call.setFlowOverride(FlowOverride.NONE);
                Address on = call.getFallThrough();
                if (on != null && p.getListing().getUndefinedDataAt(on) != null) unread.add(on);
                Function by = p.getFunctionManager().getFunctionContaining(call.getMinAddress());
                if (by == null) continue;
                // of nothing but that call Ghidra made a thunk
                if (by.isThunk()) by.setThunkedFunction(null);
                longer.add(by);
            }
            DisassembleCommand code = new DisassembleCommand(unread, null, true);
            if (!unread.isEmpty()) code.applyTo(p, m);
            Unwind.fix(p, longer, m);
            if (!unread.isEmpty()) again(code.getDisassembledAddressSet(), m);
            for (Function by : n.callers(f)) {
                boolean theirs = said.contains(by.getEntryPoint()) || n.back.contains(by.getEntryPoint());
                if (!by.hasNoReturn() && !theirs || !n.leaves(by, m)) continue;
                if (theirs) {
                    held.add(by);
                    continue;
                }
                by.setNoReturn(false);
                out.add(by);
            }
        }
        for (AddressSetView more; !(more = CasesAway.back(p, m)).isEmpty(); ) again(more, m);
        // as the analysis found of those there were
        Set<Function> there = new LinkedHashSet<>();
        p.getFunctionManager().getFunctions(made, true).forEach(there::add);
        n.stay(there, m);
        Followed.signatures(p, made, m);
        return out.subList(1, out.size());
    }

    /** The function of `call` ends there, whatever it calls: by the tables,
     *  as what is behind is no code (PowerPC's traceback table), or as
     *  another starts there, past the fill. One that nothing leads to may be
     *  that very code, which someone made a function. */
    private boolean last(Instruction call, TaskMonitor m) throws CancelledException {
        Address a = NoReturn.behind(call);
        Map.Entry<Address, UnwindTable.Entry> in = unwound.floorEntry(call.getMinAddress());
        Address end = in == null ? null : in.getValue().end();
        if (end != null && call.getMinAddress().compareTo(end) < 0) return a.compareTo(end) >= 0 || at(a) == null;
        while (a != null && p.getMemory().contains(a)) {
            m.checkCancelled();
            if (unwound.containsKey(a)) return true;
            Function f = p.getFunctionManager().getFunctionAt(a);
            if (f != null) {
                if (f.getSymbol().getSource() == SourceType.DEFAULT && !p.getReferenceManager().hasReferencesTo(a)) return false;
                cut.add(call.getMinAddress());
                return true;
            }
            Instruction next = at(a);
            if (next != null && Gaps.nop(next)) a = next.getMaxAddress().next();
            else if (Unread.filler(p, a)) a = a.addWrap(Unread.alignment(p));
            else return next == null;
        }
        return false;
    }

    /** What `a` is as code, read as such or not; null for none. */
    private Instruction at(Address a) {
        Instruction in = p.getListing().getInstructionAt(a);
        try {
            return in != null ? in : new PseudoDisassembler(p).disassemble(a);
        } catch (Exception e) {
            return null;
        }
    }

    /** What the analysis finds in `code`, read again: functions, where
     *  switches go, whose cases are read by that, and calls that end it, of
     *  which Ghidra sees those by an address in the call. */
    private void again(AddressSetView code, TaskMonitor m) throws CancelledException {
        called(code, m);
        Followed.follow(p, code, m);
        AddressSet all = new AddressSet(code);
        p.getFunctionManager().getFunctionsOverlapping(code).forEachRemaining(f -> all.add(f.getBody()));
        called(all, m);
        List<Instruction> last = new ArrayList<>();
        for (Instruction in : p.getListing().getInstructions(all, true)) {
            m.checkCancelled();
            if (!in.getFlowType().isCall() || !in.hasFallthrough()) continue;
            for (Address to : in.getFlows()) if (p.getFunctionManager().getFunctionAt(to) instanceof Function f && Prog.thunkBase(f).hasNoReturn()) last.add(in);
        }
        n.end(last, m);
    }

    /** The functions only `code`, read again, calls, which went with it: but
     *  for those someone removed. And its jumps to others. */
    private void called(AddressSetView code, TaskMonitor m) throws CancelledException {
        Followed.tails(p, code, m);
        Deque<AddressSetView> todo = new ArrayDeque<>(List.of(code));
        while (!todo.isEmpty()) {
            for (Instruction in : p.getListing().getInstructions(todo.poll(), true)) {
                m.checkCancelled();
                if (!in.getFlowType().isCall()) continue;
                for (Address to : in.getFlows()) {
                    if (removed.contains(to) || p.getListing().getInstructionAt(to) == null || p.getFunctionManager().getFunctionContaining(to) != null) continue;
                    new CreateFunctionCmd(to).applyTo(p, m);
                    Function f = p.getFunctionManager().getFunctionAt(to);
                    if (f == null) continue;
                    made.add(to);
                    todo.add(f.getBody());
                }
            }
        }
    }
}
