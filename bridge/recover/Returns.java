package bridge.recover;

import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Deque;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.NavigableMap;
import java.util.Set;
import java.util.concurrent.Callable;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.FutureTask;
import java.util.stream.Collectors;
import java.util.stream.Stream;

import bridge.program.Gaps;
import bridge.program.Handlers;
import bridge.program.Patches;
import bridge.program.Prog;
import bridge.program.Rewritten;
import bridge.program.Unread;
import bridge.work.Baseline;
import bridge.work.ByHand;
import bridge.work.Kept;

import ghidra.app.cmd.disassemble.DisassembleCommand;
import ghidra.app.cmd.function.CreateFunctionCmd;
import ghidra.app.plugin.core.analysis.AnalysisWorker;
import ghidra.app.plugin.core.analysis.AutoAnalysisManager;
import ghidra.app.util.PseudoDisassembler;
import ghidra.program.disassemble.Disassembler;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.block.FollowFlow;
import ghidra.program.model.listing.FlowOverride;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Program;
import ghidra.program.model.symbol.FlowType;
import ghidra.program.model.symbol.RefType;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.SourceType;
import ghidra.util.SystemUtilities;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

/** What someone says of a function: that it never returns, or that it does.
 *  The code of what calls it ends there, or goes on. What people did to the
 *  code behind stays: functions of theirs, comments, tags. */
public final class Returns {
    private final Program p;
    final NoReturn n;
    private final NavigableMap<Address, UnwindTable.Entry> unwound;
    /** Functions someone said never return, and those someone removed. */
    private final AddressSetView said, removed;
    private final Set<Function> held = new LinkedHashSet<>();
    /** The functions that end earlier now, or later. */
    private final Set<Function> changed = new HashSet<>();
    private final List<Address> cut = new ArrayList<>();
    /** The functions there are again. */
    private final AddressSet made = new AddressSet();

    Returns(Program p, AddressSetView never, AddressSetView back, TaskMonitor m) throws CancelledException {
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
     *  but for what someone said of them; the calls that end their functions
     *  still, as another starts behind; and the functions with a patch whose
     *  code is another now. */
    public record Also(List<Function> functions, Set<Function> held, List<Address> cut, Set<Function> patched) {}

    /** `f` never returns, or, not `never`, does (caller holds a
     *  transaction); those someone said never return, and those they said do,
     *  stay as they are. */
    public static Also say(Program p, Function f, boolean never, AddressSetView saidNever, AddressSetView saidReturn, TaskMonitor m)
            throws Exception {
        Function of = Prog.thunkBase(f);
        return alone(p, m, () -> {
            Returns r = new Returns(p, saidNever, saidReturn, m);
            Set<Function> patched = Rerouted.patched(p, m);
            List<Function> also = never ? r.never(of, m) : r.back(of, m);
            patched.addAll(Rerouted.patched(p, m));
            patched.removeIf(g -> g.isDeleted() || !r.changed.contains(g));
            return new Also(also, r.held, r.cut, patched);
        });
    }

    Set<Function> held() {
        return held;
    }

    /** `code` was read: what the analysis finds in it. */
    void found(AddressSetView code, TaskMonitor m) throws CancelledException {
        again(code, m);
        for (AddressSetView more; !(more = CasesAway.back(p, m)).isEmpty(); ) again(more, m);
        found(m);
    }

    /** What the analysis finds of the functions made by the way. */
    private void found(TaskMonitor m) throws CancelledException {
        Set<Function> there = new LinkedHashSet<>();
        p.getFunctionManager().getFunctions(made, true).forEach(there::add);
        n.stay(there, m);
        Followed.signatures(p, made, m);
    }

    /** Nothing leads to `code` any more: it is none, and what only it led
     *  to. What people did there stays. */
    void clear(AddressSetView code, TaskMonitor m) throws CancelledException {
        clearing(m, () -> n.clear(code, m));
    }

    /** These end their functions by now: what is behind one alone is no
     *  code. */
    void end(List<Instruction> calls, TaskMonitor m) throws CancelledException {
        clearing(m, () -> {
            for (Instruction call : calls) call.setFlowOverride(FlowOverride.NONE);
            n.end(calls, m);
        });
    }

    private interface Clears {
        void run() throws CancelledException;
    }

    /** `body` clears code, and with it what is there. */
    private void clearing(TaskMonitor m, Clears body) throws CancelledException {
        clearing(m, body, new AddressSet());
    }

    /** `tried`: what was cleared so before, and Ghidra may read again. */
    private void clearing(TaskMonitor m, Clears body, AddressSet tried) throws CancelledException {
        Kept kept = new Kept(p, m);
        AddressSet written = Rewritten.code(p, m), read = Rewritten.read(p), gone = starts(m);
        body.run();
        for (Address a : starts(m).subtract(gone).getAddresses(true)) if (!reached(p.getFunctionManager().getFunctionAt(a))) Prog.remove(p, a);
        kept.back();
        // no function's any more by then, and cleared as such
        written.add(read.subtract(Rewritten.read(p)));
        AddressSet behind = Rewritten.cut(p, written, m);
        // what refers to one Ghidra may make a function
        for (Address a : removed.getAddresses(true)) Prog.remove(p, a);
        gone.delete(starts(m));
        Rewritten.Mark.GONE.add(p, gone);
        AddressSetView left = n.left(behind, new AddressSet(), m).subtract(tried);
        tried.add(left);
        if (!left.isEmpty()) clearing(m, () -> n.clear(left, m), tried);
    }

    /** Code elsewhere goes to `f`. ClearFlowAndRepairCmd makes a function of
     *  any code that is left beside what it cleared. */
    private boolean reached(Function f) {
        for (Reference r : p.getReferenceManager().getReferencesTo(f.getEntryPoint())) {
            if (r.getReferenceType().isFlow() && !f.getBody().contains(r.getFromAddress())) return true;
        }
        return false;
    }

    private AddressSet starts(TaskMonitor m) throws CancelledException {
        AddressSet out = new AddressSet();
        for (Function f : p.getFunctionManager().getFunctions(true)) {
            m.checkCancelled();
            out.add(f.getEntryPoint());
        }
        return out;
    }

    /** Run `body`, and no analysis: ClearFlowAndRepairCmd starts what is
     *  queued, which is some for every change since the program was opened.
     *  In a window Ghidra analyses each change anyway. */
    static <T> T alone(Program p, TaskMonitor m, Callable<T> body) throws Exception {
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

    List<Function> never(Function f, TaskMonitor m) throws CancelledException {
        List<Function> also = new ArrayList<>();
        clearing(m, () -> never(f, also, m));
        return also;
    }

    private void never(Function f, List<Function> also, TaskMonitor m) throws CancelledException {
        CasesAway cases = CasesAway.before(p, m);
        f.setNoReturn(true);
        n.end(n.calls(f), m);
        also.addAll(n.stay(n.callers(f), m));
        for (Function g : Stream.concat(Stream.of(f), also.stream()).toList()) {
            for (Function by : n.callers(g)) if (!also.contains(by) && said.contains(by.getEntryPoint()) && !n.leaves(by, m)) held.add(by);
        }
        Set<Function> shorter = new LinkedHashSet<>();
        for (Function g : Stream.concat(Stream.of(f), also.stream()).toList()) {
            for (Instruction call : n.calls(g)) if (p.getFunctionManager().getFunctionContaining(call.getMinAddress()) instanceof Function by) shorter.add(by);
        }
        cases.settle(shorter);
        changed.addAll(shorter);
    }

    /** `first` returns, and what never did as it called that. */
    List<Function> back(Function first, TaskMonitor m) throws Exception {
        List<Function> out = new ArrayList<>(List.of(first));
        first.setNoReturn(false);
        for (int i = 0; i < out.size(); i++) {
            m.checkCancelled();
            Function f = out.get(i);
            Map<Function, AddressSetView> longer = new LinkedHashMap<>(); // what they led to that is no code
            AddressSet unread = new AddressSet();
            for (Instruction call : n.calls(f)) {
                if (NoReturn.jumps(call) || last(call, m)) continue;
                Function by = p.getFunctionManager().getFunctionContaining(call.getMinAddress());
                if (by != null && !longer.containsKey(by)) longer.put(by, Rerouted.open(p, by, m));
                if (call.getFlowOverride() == FlowOverride.CALL_RETURN) call.setFlowOverride(FlowOverride.NONE);
                Address on = call.getFallThrough();
                if (on != null && p.getListing().getUndefinedDataAt(on) != null) unread.add(on);
                // of nothing but that call Ghidra made a thunk
                if (by != null && by.isThunk()) by.setThunkedFunction(null);
            }
            DisassembleCommand code = new DisassembleCommand(unread, null, true);
            if (!unread.isEmpty()) code.applyTo(p, m);
            changed.addAll(longer.keySet());
            AddressSet read = unread.isEmpty() ? unread : new AddressSet(code.getDisassembledAddressSet());
            // a patch may have been read there meanwhile
            for (Map.Entry<Function, AddressSetView> by : longer.entrySet()) read.add(Rerouted.on(p, by.getKey(), by.getValue(), new AddressSet(), m));
            Disassembler.clearBadInstructionErrors(p, read, m); // a patch that is gone was in its way
            n.end(ended(Rewritten.back(p, read, m), m), m);
            Rewritten.led(p, read, m);
            Unwind.fix(p, longer.keySet(), m);
            if (!read.isEmpty()) again(read, m);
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
        found(m); // as the analysis found of those there were
        // what was read since may show that one never does
        return out.stream().skip(1).filter(by -> !by.hasNoReturn()).toList();
    }

    /** The calls at `at` that end their functions, whatever they call. */
    List<Instruction> ended(AddressSetView at, TaskMonitor m) throws CancelledException {
        List<Instruction> out = new ArrayList<>();
        for (Instruction call : p.getListing().getInstructions(at, true)) if (last(call, m)) out.add(call);
        return out;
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

    /** What `a` is as code, read as such or not, or was before a patch made
     *  it none; null for none. */
    private Instruction at(Address a) {
        Instruction in = p.getListing().getInstructionAt(a);
        if (in != null) return in;
        PseudoDisassembler dis = new PseudoDisassembler(p);
        try {
            in = dis.disassemble(a);
            byte[] had = in == null ? Patches.before(p, a, Rerouted.LONGEST) : null;
            return had == null ? in : dis.disassemble(a, had);
        } catch (Exception e) {
            return null;
        }
    }

    /** What the analysis finds in `code`, read again: functions, where
     *  switches go, whose cases are read by that, and calls that end it, of
     *  which Ghidra sees those by an address in the call. */
    private void again(AddressSetView code, TaskMonitor m) throws CancelledException {
        called(code, m);
        // one anywhere may keep what leads to `code` from being read
        boolean patched = Patches.any(p);
        Set<Reference> had = patched ? refers(with(code), m) : Set.of();
        Followed.follow(p, code, m);
        AddressSet all = with(code);
        all.add(cases(code, m));
        called(all, m);
        if (patched) {
            // a function is followed from its start, so more than `code` is
            AddressSet found = new AddressSet(code);
            Map<Address, Long> jumps = had.stream().filter(r -> r.getReferenceType().isJump()).collect(Collectors.groupingBy(Reference::getFromAddress, Collectors.counting()));
            for (Reference r : refers(all, m)) {
                if (had.contains(r)) continue;
                // where a jump goes that is as it was the patch may hide
                if (r.getReferenceType().isJump() && jumps.getOrDefault(r.getFromAddress(), 0L) == 1) p.getReferenceManager().delete(r);
                else found.add(r.getFromAddress());
            }
            Rewritten.Mark.FOUND.add(p, found);
        }
        List<Instruction> last = new ArrayList<>();
        for (Instruction in : p.getListing().getInstructions(all, true)) {
            m.checkCancelled();
            if (!in.getFlowType().isCall() || !in.hasFallthrough()) continue;
            for (Address to : in.getFlows()) if (p.getFunctionManager().getFunctionAt(to) instanceof Function f && Prog.thunkBase(f).hasNoReturn()) last.add(in);
        }
        n.end(last, m);
    }

    /** `code`, and the functions it is in. */
    private AddressSet with(AddressSetView code) {
        AddressSet all = new AddressSet(code);
        p.getFunctionManager().getFunctionsOverlapping(code).forEachRemaining(f -> all.add(f.getBody()));
        return all;
    }

    /** The cases of the switches of `code` that is no function's. */
    private AddressSetView cases(AddressSetView code, TaskMonitor m) throws CancelledException {
        AddressSet alone = alone(code);
        if (alone.isEmpty()) return alone;
        AddressSet all = new FollowFlow(p, alone, CALLS).getFlowAddressSet(m);
        m.checkCancelled();
        return alone(all);
    }

    /** What of `code` is no function's. */
    private AddressSet alone(AddressSetView code) {
        AddressSet out = new AddressSet(code);
        p.getFunctionManager().getFunctionsOverlapping(code).forEachRemaining(f -> out.delete(f.getBody()));
        return out;
    }

    private static final FlowType[] CALLS = {RefType.UNCONDITIONAL_CALL, RefType.CONDITIONAL_CALL, RefType.COMPUTED_CALL,
        RefType.CONDITIONAL_COMPUTED_CALL};

    /** What the analysis says the code of `in` refers to. */
    Set<Reference> refers(AddressSetView in, TaskMonitor m) throws CancelledException {
        Set<Reference> out = new HashSet<>();
        for (Address from : p.getReferenceManager().getReferenceSourceIterator(in, true)) {
            m.checkCancelled();
            for (Reference r : p.getReferenceManager().getReferencesFrom(from)) if (r.getSource() == SourceType.ANALYSIS) out.add(r);
        }
        return out;
    }

    /** The functions only `code`, read again, calls, which went with it: but
     *  for those someone removed. One may be part of another by now, which
     *  runs on into it. And its jumps to others. */
    private void called(AddressSetView code, TaskMonitor m) throws CancelledException {
        Followed.tails(p, code, m);
        Jumps.outside(p, code, m);
        AddressSet gone = Rewritten.Mark.GONE.in(p);
        Deque<AddressSetView> todo = new ArrayDeque<>(List.of(code));
        while (!todo.isEmpty()) {
            for (Instruction in : p.getListing().getInstructions(todo.poll(), true)) {
                m.checkCancelled();
                if (!in.getFlowType().isCall()) continue;
                for (Address to : in.getFlows()) {
                    if (removed.contains(to) || p.getListing().getInstructionAt(to) == null) continue;
                    Function over = p.getFunctionManager().getFunctionContaining(to);
                    if (over != null && (over.getEntryPoint().equals(to) || !gone.contains(to))) continue;
                    new CreateFunctionCmd(to).applyTo(p, m);
                    Function f = p.getFunctionManager().getFunctionAt(to);
                    if (f == null) continue;
                    made.add(to);
                    gone.delete(to, to);
                    Rewritten.Mark.GONE.remove(p, new AddressSet(to));
                    todo.add(f.getBody());
                }
            }
        }
    }
}
