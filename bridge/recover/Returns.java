package bridge.recover;

import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Deque;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.NavigableMap;
import java.util.Set;

import bridge.program.Gaps;
import bridge.program.Handlers;
import bridge.program.Prog;
import bridge.program.Unread;
import bridge.work.Baseline;
import bridge.work.ByHand;
import bridge.work.Kept;

import ghidra.app.cmd.disassemble.DisassembleCommand;
import ghidra.app.cmd.function.CreateFunctionCmd;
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
    private final List<Address> cut = new ArrayList<>();

    private Returns(Program p, AddressSetView said, TaskMonitor m) throws CancelledException {
        this.p = p;
        this.said = said;
        removed = Baseline.removed(p);
        unwound = UnwindTable.read(p, m);
        n = new NoReturn(p);
        n.starts = unwound.keySet();
        n.pads = Handlers.landings(p, m);
        n.theirs = ByHand.people(p);
        n.data = false; // the file's, or made for code that may come back
    }

    /** The functions that so never return, or do, as well; and the calls that
     *  end their functions still, as another starts behind. */
    public record Also(List<Function> functions, List<Address> cut) {}

    /** `f` never returns, or, not `never`, does (caller holds a
     *  transaction); of the functions `said` has, none returns by that. */
    public static Also say(Program p, Function f, boolean never, AddressSetView said, TaskMonitor m) throws CancelledException {
        Returns r = new Returns(p, said, m);
        Function of = Prog.thunkBase(f);
        return new Also(never ? r.never(of, m) : r.back(of, m), r.cut);
    }

    private List<Function> never(Function f, TaskMonitor m) throws CancelledException {
        Kept kept = new Kept(p, m);
        f.setNoReturn(true);
        n.end(n.calls(f), m);
        List<Function> also = n.stay(n.callers(f), m);
        kept.back();
        return also;
    }

    /** `first` returns, and what never did as it called that. */
    private List<Function> back(Function first, TaskMonitor m) throws CancelledException {
        List<Function> out = new ArrayList<>(List.of(first));
        first.setNoReturn(false);
        AddressSet read = new AddressSet();
        Set<Function> all = new LinkedHashSet<>();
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
                if (by != null) longer.add(by);
            }
            if (!unread.isEmpty()) read.add(read(unread, m));
            Unwind.fix(p, longer, m);
            all.addAll(longer);
            for (Function by : n.callers(f)) {
                if (!by.hasNoReturn() || said.contains(by.getEntryPoint()) || !n.leaves(by, m)) continue;
                by.setNoReturn(false);
                out.add(by);
            }
        }
        Followed.follow(p, read, m);
        // the cases of a switch are read by that
        if (!read.isEmpty()) for (Function f : all) called(f.getBody(), m);
        return out.subList(1, out.size());
    }

    /** The function of `call` ends there, whatever it calls: by the tables,
     *  or as another starts behind it, past the fill. One that nothing leads
     *  to may be that very code, which someone made a function. */
    private boolean last(Instruction call, TaskMonitor m) throws CancelledException {
        Address a = NoReturn.behind(call);
        Map.Entry<Address, UnwindTable.Entry> in = unwound.floorEntry(call.getMinAddress());
        Address end = in == null ? null : in.getValue().end();
        if (end != null && call.getMinAddress().compareTo(end) < 0) return a.compareTo(end) >= 0;
        PseudoDisassembler dis = new PseudoDisassembler(p);
        while (a != null && p.getMemory().contains(a)) {
            m.checkCancelled();
            if (unwound.containsKey(a)) return true;
            Function f = p.getFunctionManager().getFunctionAt(a);
            if (f != null) {
                if (f.getSymbol().getSource() == SourceType.DEFAULT && !p.getReferenceManager().hasReferencesTo(a)) return false;
                cut.add(call.getMinAddress());
                return true;
            }
            Instruction next = p.getListing().getInstructionAt(a);
            try {
                if (next == null) next = dis.disassemble(a);
            } catch (Exception e) {
                // no instruction
            }
            if (next != null && Gaps.nop(next)) a = next.getMaxAddress().next();
            else if (Unread.filler(p, a)) a = a.addWrap(Unread.alignment(p));
            else return false;
        }
        return false;
    }

    /** The code at `unread` again; what was read. */
    private AddressSetView read(AddressSet unread, TaskMonitor m) throws CancelledException {
        DisassembleCommand code = new DisassembleCommand(unread, null, true);
        code.applyTo(p, m);
        called(code.getDisassembledAddressSet(), m);
        return code.getDisassembledAddressSet();
    }

    /** The functions only `code`, read again, calls, which went with it: but
     *  for those someone removed. */
    private void called(AddressSetView code, TaskMonitor m) throws CancelledException {
        Deque<AddressSetView> todo = new ArrayDeque<>(List.of(code));
        while (!todo.isEmpty()) {
            for (Instruction in : p.getListing().getInstructions(todo.poll(), true)) {
                m.checkCancelled();
                if (!in.getFlowType().isCall()) continue;
                for (Address to : in.getFlows()) {
                    if (removed.contains(to) || p.getListing().getInstructionAt(to) == null || p.getFunctionManager().getFunctionContaining(to) != null) continue;
                    new CreateFunctionCmd(to).applyTo(p, m);
                    Function f = p.getFunctionManager().getFunctionAt(to);
                    if (f != null) todo.add(f.getBody());
                }
            }
        }
    }
}
