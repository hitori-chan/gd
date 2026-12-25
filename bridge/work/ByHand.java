package bridge.work;

import java.util.Collections;
import java.util.Iterator;
import java.util.Map;
import java.util.TreeMap;
import java.util.WeakHashMap;
import java.util.function.Predicate;

import bridge.code.Declared;
import bridge.program.Prog;
import bridge.recover.Returns;

import ghidra.program.database.function.OverlappingFunctionException;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionManager;
import ghidra.program.model.listing.Program;
import ghidra.program.model.listing.Variable;
import ghidra.program.model.symbol.SourceType;
import ghidra.program.model.symbol.Symbol;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

/** What people did to a program's functions, kept through another analysis:
 *  Ghidra makes a function again wherever a call goes, and gd's passes take
 *  back those they hold for parts of others. While one of these is open, the
 *  passes leave the functions people made, or set something of, alone. */
public final class ByHand implements AutoCloseable {
    private static final Map<Program, ByHand> OPEN = Collections.synchronizedMap(new WeakHashMap<>());

    private final Program p;
    /** Where functions start: people's, those they removed, and all there were. */
    private final AddressSet theirs = new AddressSet(), removed, before;
    /** The code of a function whose end was given, or that had taken in one
     *  that was removed. */
    private final Map<Address, AddressSetView> bodies = new TreeMap<>();
    /** Functions someone said never return, and that do. */
    private final AddressSet never, back;

    public ByHand(Program p, TaskMonitor m) throws CancelledException {
        this.p = p;
        FunctionManager fm = p.getFunctionManager();
        before = Baseline.entries(p);
        AddressSet made = Baseline.recorded(p) ? Baseline.analyzed(p) : null;
        removed = made == null ? new AddressSet() : made.subtract(before);
        never = Baseline.saidNever(p);
        back = Baseline.saidReturn(p);
        AddressSet said = never.union(back);
        for (Function f : fm.getFunctions(true)) {
            m.checkCancelled();
            Address a = f.getEntryPoint();
            if (people(made, said, f)) theirs.add(a);
            if (Baseline.end(p, a) != null) bodies.put(a, f.getBody());
        }
        for (Address a : removed.getAddresses(true)) {
            Function in = fm.getFunctionContaining(a);
            if (in != null) bodies.put(in.getEntryPoint(), in.getBody());
        }
        OPEN.put(p, this);
    }

    /** Whether a function is one that people made, or set something of;
     *  while an analysis runs, by what there was before it. */
    public static Predicate<Function> people(Program p) {
        if (OPEN.containsKey(p)) return ByHand::has;
        AddressSet made = Baseline.recorded(p) ? Baseline.analyzed(p) : null, said = Baseline.saidNever(p).union(Baseline.saidReturn(p));
        return f -> people(made, said, f);
    }

    /** `said`: those someone said never return, or do. */
    private static boolean people(AddressSet made, AddressSet said, Function f) {
        return made != null && !made.contains(f.getEntryPoint()) || said.contains(f.getEntryPoint()) || touched(f);
    }

    /** Someone set its prototype, a variable or a tag. (A name says so itself.) */
    private static boolean touched(Function f) {
        if (!f.getTags().isEmpty()) return true;
        boolean own = Baseline.own(f); // the prototype, with its arguments
        if (!own && f.getSignatureSource() == SourceType.USER_DEFINED) return true;
        for (Variable v : own ? f.getLocalVariables() : f.getAllVariables()) if (v.getSource() == SourceType.USER_DEFINED) return true;
        for (Variable v : f.getAllVariables()) if (Declared.comment(v) != null) return true;
        return false;
    }

    /** An analysis runs, and `f` is a person's. */
    public static boolean has(Function f) {
        ByHand open = OPEN.get(f.getProgram());
        return open != null && open.theirs.contains(f.getEntryPoint());
    }

    /** Take back what the analysis made of it (in a transaction); also of
     *  one that was cancelled, so nothing stops this. */
    public void restore() throws Exception {
        FunctionManager fm = p.getFunctionManager();
        for (Address a : removed.getAddresses(true)) Prog.remove(p, a);
        for (Map.Entry<Address, AddressSetView> e : bodies.entrySet()) {
            Function f = fm.getFunctionAt(e.getKey());
            if (f == null || f.getBody().hasSameAddresses(e.getValue())) continue;
            AddressSetView body = e.getValue();
            for (Iterator<Function> it = fm.getFunctionsOverlapping(body); it.hasNext(); ) {
                Function g = it.next();
                if (g.equals(f)) continue;
                if (before.contains(g.getEntryPoint())) body = body.subtract(g.getBody());
                else Prog.remove(p, g.getEntryPoint());
            }
            try {
                f.setBody(body);
            } catch (OverlappingFunctionException x) {
                // as the analysis has it
            }
        }
        for (Address a : never.union(back).getAddresses(true)) {
            Function f = a.isExternalAddress() ? external(a) : fm.getFunctionAt(a);
            if (f != null && f.hasNoReturn() != never.contains(a)) Returns.say(p, f, never.contains(a), never, back, TaskMonitor.DUMMY);
        }
    }

    private Function external(Address a) {
        return p.getSymbolTable().getPrimarySymbol(a) instanceof Symbol s && s.getObject() instanceof Function f ? f : null;
    }

    @Override public void close() {
        OPEN.remove(p, this);
    }
}
