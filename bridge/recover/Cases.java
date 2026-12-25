package bridge.recover;

import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Proxy;
import java.util.ArrayList;
import java.util.Collection;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

import ghidra.app.cmd.disassemble.DisassembleCommand;
import ghidra.app.cmd.function.CreateFunctionCmd;
import ghidra.app.plugin.core.analysis.AutoAnalysisManager;
import ghidra.app.plugin.core.analysis.ConstantPropagationAnalyzer;
import ghidra.app.services.AnalysisPriority;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Program;
import ghidra.program.model.pcode.JumpTable;
import ghidra.program.model.symbol.RefType;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.SourceType;
import ghidra.program.util.SymbolicPropogator;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

/** Where a switch's jump goes, said to the listing, by references, and to
 *  the decompiler; and which of them Ghidra's analysis follows. */
public final class Cases {
    /** Ghidra's constant propagation goes on at each target of a computed
     *  jump with a copy of what it knows, as often as it comes there, and a
     *  copy grows with each target it still has to go to. An interpreter
     *  comes to its one jump from each of its 250 instructions, or has the
     *  jump at the end of each: 60,000 targets, and 8 GB don't do. Of so many
     *  it has plain jumps instead, which it doesn't follow; `rest` does. */
    private static final int FOLLOWED = 1024;
    /** How far it goes on in code it has been through, if there is no call. */
    private static final int AGAIN = 16;

    private final Program p;
    final ComputedJumps computed;
    /** How many jumps are followed to a case. */
    private final Map<Address, Integer> followed = new HashMap<>();
    /** The jumps that aren't. */
    private final Map<Instruction, Collection<Reference>> cut = new LinkedHashMap<>();
    /** Functions with such, by the size `rest` saw. */
    private final Map<Address, Long> seen = new HashMap<>();

    public Cases(Program p) {
        this.p = p;
        computed = new ComputedJumps(p);
    }

    /** In the analysis that starts next: Ghidra reads tables too, before it
     *  propagates constants, 4 before the references. */
    public void schedule(AutoAnalysisManager am) {
        Step.schedule(am, "gd switch cases", before(5), (m, log) -> limit(m));
        Step.schedule(am, "gd constants of cases", before(3), (m, log) -> rest(m));
    }

    private static AnalysisPriority before(int steps) {
        AnalysisPriority at = AnalysisPriority.REFERENCE_ANALYSIS;
        for (int i = 0; i < steps; i++) at = at.before();
        return at;
    }

    /** Of every jump, whether it is followed. */
    private void limit(TaskMonitor m) throws CancelledException {
        followed.clear();
        cut.clear();
        for (Instruction in : computed.all(m)) {
            m.checkCancelled();
            Map<Address, Reference> to = new LinkedHashMap<>();
            boolean plain = false;
            for (Reference r : in.getReferencesFrom()) {
                if (!r.getReferenceType().isJump()) continue;
                to.put(r.getToAddress(), r);
                plain |= !r.getReferenceType().isComputed();
            }
            if (to.size() < 2) continue;
            if (!plain && to.size() * ways(in) <= FOLLOWED && follow(to.keySet())) continue;
            cut.put(in, to.values());
            type(to.values(), RefType.UNCONDITIONAL_JUMP);
        }
    }

    private boolean follow(Collection<Address> to) {
        int least = to.stream().mapToInt(a -> followed.getOrDefault(a, 0)).min().orElse(0);
        if (least * to.size() >= FOLLOWED) return false;
        for (Address a : to) followed.merge(a, 1, Integer::sum);
        return true;
    }

    /** How often Ghidra comes to `jump`, at most. */
    private int ways(Instruction jump) {
        int n = 1;
        Instruction in = jump;
        for (int i = 0; i < AGAIN; i++) {
            for (Reference r : p.getReferenceManager().getReferencesTo(in.getMinAddress())) if (r.getReferenceType().isJump()) n++;
            Instruction before = in.getPrevious();
            if (before == null || before.getFlowType().isCall() || !in.getMinAddress().equals(before.getFallThrough())) break;
            in = before;
        }
        return n;
    }

    private void type(Collection<Reference> of, RefType type) {
        for (Reference r : of) {
            Reference now = p.getReferenceManager().getReference(r.getFromAddress(), r.getToAddress(), r.getOperandIndex());
            if (now != null && now.getReferenceType() != type) p.getReferenceManager().updateRefType(now, type);
        }
    }

    /** Propagate constants to the cases no jump is followed to: from the
     *  function's start, and at each of their jumps once. */
    private void rest(TaskMonitor m) throws CancelledException {
        Map<Function, List<Collection<Reference>>> of = new LinkedHashMap<>();
        cut.forEach((in, to) -> {
            Function f = p.getFunctionManager().getFunctionContaining(in.getMinAddress());
            if (f == null || to.stream().allMatch(r -> followed.containsKey(r.getToAddress()))) return;
            Long size = f.getBody().getNumAddresses();
            if (!size.equals(seen.get(f.getEntryPoint()))) of.computeIfAbsent(f, k -> new ArrayList<>()).add(to);
        });
        if (of.isEmpty()) return;
        ConstantPropagationAnalyzer constants = Followed.of(p, ConstantPropagationAnalyzer.class);
        if (constants == null) return;
        for (Map.Entry<Function, List<Collection<Reference>>> e : of.entrySet()) {
            Function f = e.getKey();
            m.checkCancelled();
            m.setMessage("Constants of the cases of " + f.getName());
            seen.put(f.getEntryPoint(), f.getBody().getNumAddresses());
            // One jump is enough to reach a case.
            Set<Address> reached = new HashSet<>();
            List<Collection<Reference>> jumps = e.getValue().stream()
                .filter(to -> to.stream().filter(r -> !followed.containsKey(r.getToAddress()) & reached.add(r.getToAddress())).count() > 0).toList();
            try {
                for (Collection<Reference> to : jumps) type(to, RefType.COMPUTED_JUMP);
                SymbolicPropogator flow = new SymbolicPropogator(p, false);
                boolean small = p.getDefaultPointerSize() <= 2; // as Ghidra's asks
                flow.setParamRefCheck(true);
                flow.setReturnRefCheck(true);
                flow.setParamPointerRefCheck(small);
                flow.setStoredRefCheck(!small);
                constants.flowConstants(p, f.getEntryPoint(), once(f, m), flow, m);
            } finally {
                for (Collection<Reference> to : jumps) type(to, RefType.UNCONDITIONAL_JUMP);
            }
        }
    }

    /** `f`'s code for a propagation, which asks before each instruction
     *  whether it is in it: a computed jump is so once. */
    AddressSetView once(Function f, TaskMonitor m) throws CancelledException {
        Set<Address> jumps = new HashSet<>(), left = new HashSet<>();
        for (Instruction in : computed.of(f, m)) jumps.add(in.getMinAddress());
        left.addAll(jumps);
        AddressSetView body = f.getBody();
        return (AddressSetView) Proxy.newProxyInstance(Cases.class.getClassLoader(), new Class<?>[] {AddressSetView.class}, (self, method, args) -> {
            if (method.getName().equals("contains") && args[0] instanceof Address a && jumps.contains(a) && !left.remove(a)) return false;
            try {
                return method.invoke(body, args);
            } catch (InvocationTargetException e) {
                throw e.getCause();
            }
        });
    }

    /** `jump`, in `f`, goes to `cases`: `f` has their code. */
    void give(Function f, Instruction jump, List<Address> cases, TaskMonitor m) throws CancelledException {
        set(f, jump, cases);
        CreateFunctionCmd.fixupFunctionBody(p, f, m);
    }

    /** The same, but for `f`'s body; what was read as code. */
    AddressSet set(Function f, Instruction jump, List<Address> cases) {
        AddressSet read = new AddressSet();
        ArrayList<Address> to = new ArrayList<>(new LinkedHashSet<>(cases));
        Set<Address> had = of(jump);
        RefType type = follow(to) ? RefType.COMPUTED_JUMP : RefType.UNCONDITIONAL_JUMP;
        for (Address a : to) {
            if (!had.contains(a)) jump.addOperandReference(0, a, type, SourceType.ANALYSIS);
            if (p.getListing().getInstructionAt(a) != null) continue;
            DisassembleCommand code = new DisassembleCommand(a, null, true);
            code.applyTo(p);
            read.add(code.getDisassembledAddressSet());
        }
        try {
            new JumpTable(jump.getMinAddress(), to, true, 0).writeOverride(f);
        } catch (Exception ignored) {
            // the references alone give the listing its cases
        }
        return read;
    }

    /** Where `in` goes, as far as the listing knows. */
    static Set<Address> of(Instruction in) {
        Set<Address> out = new HashSet<>();
        for (Reference r : in.getReferencesFrom()) {
            if (r.getReferenceType().isFlow()) out.add(r.getToAddress());
        }
        return out;
    }
}
