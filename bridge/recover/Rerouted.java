package bridge.recover;

import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Deque;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;
import java.util.stream.Collectors;

import bridge.Err;
import bridge.program.Patches;
import bridge.program.Prog;
import bridge.program.Rewritten;
import bridge.program.Rewritten.Mark;
import bridge.program.Unread;

import ghidra.app.cmd.disassemble.DisassembleCommand;
import ghidra.app.cmd.function.CreateFunctionCmd;
import ghidra.program.database.function.OverlappingFunctionException;
import ghidra.program.disassemble.Disassembler;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressRange;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.data.Undefined;
import ghidra.program.model.listing.FlowOverride;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionIterator;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Program;
import ghidra.program.model.listing.Variable;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.pcode.PcodeOp;
import ghidra.program.model.symbol.RefType;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.SourceType;
import ghidra.program.model.util.IntPropertyMap;
import ghidra.program.model.util.PropertyMapManager;
import ghidra.program.model.util.StringPropertyMap;
import ghidra.util.exception.CancelledException;
import ghidra.util.exception.DuplicateNameException;
import ghidra.util.exception.NoValueException;
import ghidra.util.task.TaskMonitor;

/** Where code goes after a write over it. A function is the code it runs:
 *  what it no longer comes to is none of it, what it comes to now is read as
 *  code, and it returns if a way out of it is there. */
public final class Rerouted {
    /** Functions a patch lets return, or keeps from it: 1 where they never
     *  did before. */
    private static final String RETURNS = "gd patched returns";
    /** Functions `unsure` since a patch: 1 for one that had a way out. */
    private static final String UNSURE = "gd patched unsure";
    /** By function, where on its stack Ghidra made a variable for a patch. */
    private static final String VARIABLES = "gd patched variables";

    /** A function before the write: the code it ran, where that led to no
     *  code, and whether it had a way out. */
    private record Was(Function f, AddressSetView code, AddressSetView open, boolean leaves) {}

    /** Functions that return now, or never do, and those that so do as
     *  well; those someone said something else of. */
    public record Now(Set<Function> back, Set<Function> never, Set<Function> held) {}

    private final Program p;
    private final TaskMonitor m;
    /** What is written, and where an instruction starts that may have some of
     *  it. */
    private final AddressSetView range, starts;
    private final List<Was> were = new ArrayList<>();
    /** Functions that come to bytes of the write which are no instruction, or
     *  one that Ghidra doesn't know: nobody can say where they go from there,
     *  so they keep the code behind, and return if they did. */
    private final Set<Function> unsure = new HashSet<>();
    /** Functions that run code of the write which is none's, as it went on
     *  into another's when they were read. */
    private final Set<Function> partly = new HashSet<>();
    /** The bytes to write are the file's. */
    private final boolean restores;

    private Rerouted(Program p, AddressSetView range, boolean restores, TaskMonitor m) {
        this.p = p;
        this.m = m;
        this.range = range;
        starts = range.union(before(range.getMinAddress()));
        this.restores = restores;
    }

    private static AddressSet before(Address a) {
        long n = Math.min(LONGEST - 1, a.subtract(a.getAddressSpace().getMinAddress()));
        return n == 0 ? new AddressSet() : new AddressSet(a.subtract(n), a.previous());
    }

    /** Before a write in `range`. */
    public static Rerouted before(Program p, AddressSetView range, boolean restores, TaskMonitor m) throws CancelledException {
        Rerouted r = new Rerouted(p, range, restores, m);
        Set<Function> of = new LinkedHashSet<>();
        p.getFunctionManager().getFunctionsOverlapping(range).forEachRemaining(of::add);
        AddressSet all = new AddressSet(range);
        if (Rewritten.unread(p, range.getMinAddress()) instanceof AddressRange had) all.add(had);
        for (Address a : p.getListing().getUndefinedRanges(all, true, m).getAddresses(true)) {
            m.checkCancelled();
            for (Address from : leading(p, a)) if (p.getFunctionManager().getFunctionContaining(from) instanceof Function f) of.add(f);
        }
        r.partly.addAll(running(p, range, m));
        r.partly.removeAll(of);
        of.addAll(r.partly);
        // cases that lead there weren't found for the patch
        FunctionIterator before = p.getFunctionManager().getFunctions(range.getMinAddress(), false);
        if (restores && before.hasNext() && before.next() instanceof Function f && r.lost(f)) of.add(f);
        r.were.addAll(r.were(of));
        return r;
    }

    /** The functions that run `code`, also where it is none's. */
    private static Set<Function> running(Program p, AddressSetView code, TaskMonitor m) throws CancelledException {
        Set<Function> out = new LinkedHashSet<>();
        Set<Address> seen = new HashSet<>();
        Deque<Address> todo = new ArrayDeque<>();
        for (Instruction in : p.getListing().getInstructions(code, true)) todo.add(in.getMinAddress());
        for (Address a; (a = todo.poll()) != null; ) {
            m.checkCancelled();
            if (!seen.add(a)) continue;
            if (p.getFunctionManager().getFunctionContaining(a) instanceof Function f) out.add(f);
            else todo.addAll(leading(p, a));
        }
        return out;
    }

    /** The functions that have a patch, or had the code it is in. */
    static Set<Function> patched(Program p, TaskMonitor m) throws Exception {
        Set<Function> out = new LinkedHashSet<>();
        for (AddressRange w : Patches.written(p)) {
            AddressSet at = new AddressSet(w);
            out.addAll(running(p, at, m));
            for (Address a : at.getAddresses(true)) for (Address from : leading(p, a)) if (p.getFunctionManager().getFunctionContaining(from) instanceof Function f) out.add(f);
            FunctionIterator before = p.getFunctionManager().getFunctions(w.getMinAddress(), false);
            if (before.hasNext()) out.add(before.next());
        }
        return out;
    }

    private List<Was> were(Set<Function> of) throws CancelledException {
        List<Was> out = new ArrayList<>();
        NoReturn n = new NoReturn(p);
        for (Function f : of) {
            if (f.isThunk()) continue;
            out.add(new Was(f, code(p, f, m), open(p, f, m), n.leaves(f, m)));
        }
        return out;
    }

    /** `f`, which is unsure since a patch, had a way out before; null for one
     *  that isn't, or no more: that patch is gone, or a call before it ends
     *  `f` now. */
    static Boolean left(Program p, Function f, TaskMonitor m) throws CancelledException {
        Integer left = kept(p, UNSURE, f.getEntryPoint());
        return left == null || !unsure(p, f, m) ? null : left == 1;
    }

    /** `f` comes to what a patch made no instruction. */
    static boolean unsure(Program p, Function f, TaskMonitor m) throws CancelledException {
        return written(p, open(p, f, m));
    }

    /** `f` is what it was, without what is no code any more. */
    static void keep(Program p, Function f, TaskMonitor m) throws CancelledException {
        set(f, f.getBody().subtract(p.getListing().getUndefinedRanges(f.getBody(), true, m)));
    }

    /** An instruction was written over at one of `starts`. */
    private static boolean written(Program p, AddressSetView starts) {
        for (Address a : starts.getAddresses(true)) if (Rewritten.before(p, a) != null) return true;
        return false;
    }

    /** After it (in its transaction), which read `code` again; `never` and
     *  `returns`: what someone said of functions. */
    public Now after(Rewritten.Read code, AddressSetView never, AddressSetView returns) throws Exception {
        Now now = new Now(new LinkedHashSet<>(), new LinkedHashSet<>(), new LinkedHashSet<>());
        AddressSet read = new AddressSet(), anew = new AddressSet();
        Map<Function, Set<Integer>> had = variables();
        if (!code.ended().isEmpty()) {
            for (Instruction call : new Returns(p, never, returns, m).ended(code.ended(), m)) call.setFlowOverride(FlowOverride.CALL_RETURN);
        }
        if (!restores) Jumps.outside(p, code.code(), m);
        if (restores && !any(all())) anew.add(found(code.code()));
        for (Was w : were) read.add(on(p, w.f, w.open.subtract(starts), range, m));
        read.add(past(never, returns));
        for (Was w : were) {
            // where it goes may not have been known for the patch
            if (restores) for (Instruction in : p.getListing().getInstructions(code(p, w.f, m), true)) if (lost(in)) anew.add(in.getMinAddress());
            boolean is = open(p, w.f, m).intersects(starts);
            if (is) unsure.add(w.f);
            keep(p, UNSURE, w.f.getEntryPoint(), is ? w.leaves ? 1 : 0 : null);
        }
        AddressSetView ended = Rewritten.back(p, read, m);
        anew.add(read);
        if (restores) anew.add(code.anew());
        AddressSetView dead = bodies().intersect(Mark.LED.in(p)).subtract(all());
        for (Was w : were) {
            if (w.f.isDeleted()) continue;
            AddressSetView is = code(p, w.f, m);
            anew.add(is.subtract(w.code)); // what was no function's has no stack
            if (restores && !is.contains(w.code)) anew.add(w.f.getEntryPoint()); // nor what is none any more
        }
        AddressSet led = new AddressSet(read);
        List<Instruction> since = new ArrayList<>();
        if (restores) p.getListing().getInstructions(code.since(), true).forEach(since::add);
        if (!anew.isEmpty() || !turned().isEmpty() || !dead.isEmpty() || !since.isEmpty()) {
            Returns.alone(p, m, () -> {
                Returns r = new Returns(p, never, returns, m);
                AddressSet known = all();
                r.n.end(r.ended(ended, m), m);
                if (!since.isEmpty()) r.end(since, m);
                if (!anew.isEmpty()) found(r, anew);
                bodies();
                // the cases of a switch, read by that
                led.add(all().subtract(known));
                // by now it is known what they call
                for (Was w : turned()) turn(w.f, r, never, returns, now);
                if (!dead.isEmpty()) {
                    AddressSet near = near(dead);
                    List<Was> stopped = were(stopped(near));
                    r.clear(dead, m);
                    on(stopped, near, r);
                    for (Was w : stopped) if (turned(w)) turn(w.f, r, never, returns, now);
                }
                bodies();
                now.held.addAll(r.held());
                return null;
            });
        }
        if (!restores) {
            Mark.LED.add(p, led);
            made(had);
        } else if (any(all())) {
            Rewritten.led(p, led, m);
        } else {
            Mark.LED.remove(p, all());
            unmade();
            for (Was w : were) keep(p, RETURNS, w.f.getEntryPoint(), null);
        }
        return now;
    }

    /** What the analysis finds in `code`, read again. The rest of the
     *  functions, with no patch left, refers to what it did all along: from a
     *  function's start on Ghidra would find more, as it knows by now where
     *  jumps by a register go. */
    private void found(Returns r, AddressSetView code) throws Exception {
        AddressSet stays = restores && !any(all()) ? all().subtract(code) : new AddressSet();
        Set<Reference> had = r.refers(stays, m);
        r.found(code, m);
        for (Reference x : r.refers(stays, m)) if (!had.contains(x) && !x.getReferenceType().isFlow()) p.getReferenceManager().delete(x);
    }

    /** The variables on the functions' stacks that Ghidra made by itself. */
    private Map<Function, Set<Integer>> variables() {
        Map<Function, Set<Integer>> out = new HashMap<>();
        for (Was w : were) {
            if (w.f.isDeleted()) continue;
            Set<Integer> at = new TreeSet<>();
            for (Variable v : w.f.getLocalVariables()) if (own(v)) at.add(v.getStackOffset());
            out.put(w.f, at);
        }
        return out;
    }

    /** One with a type or a comment is someone's. */
    private static boolean own(Variable v) {
        return v.isStackVariable() && v.getSource() == SourceType.DEFAULT && v.getComment() == null && Undefined.isUndefined(v.getDataType());
    }

    /** Ghidra makes one where code refers to the stack: keep which are there
     *  for the patch, that weren't in `had`. */
    private void made(Map<Function, Set<Integer>> had) throws Exception {
        PropertyMapManager maps = p.getUsrPropertyManager();
        StringPropertyMap map = maps.getStringPropertyMap(VARIABLES);
        for (Map.Entry<Function, Set<Integer>> now : variables().entrySet()) {
            Address at = now.getKey().getEntryPoint();
            Set<Integer> more = now.getValue();
            more.removeAll(had.getOrDefault(now.getKey(), Set.of()));
            if (more.isEmpty()) continue;
            if (map == null) map = maps.createStringPropertyMap(VARIABLES);
            if (map.hasProperty(at)) for (String of : map.getString(at).split(" ")) more.add(Integer.valueOf(of));
            map.add(at, more.stream().map(String::valueOf).collect(Collectors.joining(" ")));
        }
    }

    /** No patch is left: nor are those, unless code refers to them. */
    private void unmade() {
        StringPropertyMap map = p.getUsrPropertyManager().getStringPropertyMap(VARIABLES);
        if (map == null) return;
        for (Was w : were) {
            if (w.f.isDeleted() || !map.hasProperty(w.f.getEntryPoint())) continue;
            Set<String> made = Set.of(map.getString(w.f.getEntryPoint()).split(" "));
            map.remove(w.f.getEntryPoint());
            for (Variable v : w.f.getLocalVariables()) {
                if (own(v) && made.contains(String.valueOf(v.getStackOffset())) && p.getReferenceManager().getReferencesTo(v).length == 0) w.f.removeVariable(v);
            }
        }
    }

    /** `f` has a jump that nobody knows where it goes. */
    private boolean lost(Function f) throws CancelledException {
        for (Instruction in : p.getListing().getInstructions(code(p, f, m), true)) if (lost(in)) return true;
        return false;
    }

    /** The functions go on where what an earlier patch led to, and nothing
     *  does now, is in the way: no instruction is read over another. */
    private AddressSet past(AddressSetView never, AddressSetView returns) throws Exception {
        AddressSet dead = new AddressSet(), open = new AddressSet(), read = new AddressSet();
        for (Was w : were) {
            AddressSet to = open(p, w.f, m);
            if (to.intersects(starts)) continue; // it keeps what it had
            open.add(to.subtract(w.open.subtract(starts)));
            dead.add(w.code.intersect(Mark.LED.in(p)));
        }
        for (Was w : were) dead.delete(code(p, w.f, m));
        AddressSet near = near(dead);
        if (!open.intersects(near)) return read;
        List<Was> stopped = were(stopped(near));
        Returns.alone(p, m, () -> {
            Returns r = new Returns(p, never, returns, m);
            r.clear(dead, m);
            on(stopped, near, r);
            return null;
        });
        for (Was w : were) if (!w.f.isDeleted()) read.add(on(p, w.f, w.open.subtract(starts).subtract(near), range, m));
        return read;
    }

    /** `code`, and where an instruction starts that may have some of it. */
    private static AddressSet near(AddressSetView code) {
        AddressSet out = new AddressSet(code);
        for (AddressRange r : code) out.add(before(r.getMinAddress()));
        return out;
    }

    /** Other functions that come to where no code is, `near` some that a
     *  patch led to: what they run there may start before it, and end in it. */
    private Set<Function> stopped(AddressSetView near) throws CancelledException {
        Set<Function> out = new LinkedHashSet<>();
        for (Address a : p.getListing().getUndefinedRanges(near, true, m).getAddresses(true)) {
            m.checkCancelled();
            for (Address from : leading(p, a)) if (p.getFunctionManager().getFunctionContaining(from) instanceof Function f) out.add(f);
        }
        for (Was w : were) out.remove(w.f);
        return out;
    }

    /** They go on, as that is gone. */
    private void on(List<Was> stopped, AddressSetView near, Returns r) throws Exception {
        AddressSet more = new AddressSet();
        for (Was w : stopped) {
            more.add(on(p, w.f, w.open.subtract(near), range, m));
            more.add(code(p, w.f, m).subtract(w.code));
        }
        were.addAll(stopped);
        if (more.isEmpty()) return;
        r.n.end(r.ended(Rewritten.back(p, more, m), m), m);
        Rewritten.led(p, more, m);
        r.found(more, m);
        bodies();
    }

    /** The functions' code that was read or followed beside a patch, but not
     *  `read`: without what the analysis so took it to refer to, or to call. */
    private AddressSet found(AddressSetView read) throws CancelledException {
        AddressSet out = Mark.FOUND.in(p).intersect(all());
        Mark.FOUND.remove(p, out);
        for (Instruction in : p.getListing().getInstructions(out.subtract(read), true)) {
            m.checkCancelled();
            boolean calls = in.getPrototype().getFlowType(in.getInstructionContext()) == RefType.COMPUTED_CALL;
            for (Reference r : in.getReferencesFrom()) {
                if (r.getSource() == SourceType.ANALYSIS && (calls || !r.getReferenceType().isFlow())) p.getReferenceManager().delete(r);
            }
            if (calls && in.getFlowOverride() == FlowOverride.CALL_RETURN) in.setFlowOverride(FlowOverride.NONE);
        }
        return out;
    }

    /** The code the functions have. */
    private AddressSet all() {
        AddressSet out = new AddressSet();
        for (Was w : were) if (!w.f.isDeleted()) out.add(w.f.getBody());
        return out;
    }

    private boolean any(AddressSetView code) throws Exception {
        for (AddressRange r : code) if (Patches.any(p, r)) return true;
        return false;
    }

    /** Those that have a way out, and had none, or the reverse. */
    private List<Was> turned() throws CancelledException {
        List<Was> out = new ArrayList<>();
        for (Was w : were) if (turned(w)) out.add(w);
        return out;
    }

    private boolean turned(Was w) throws CancelledException {
        return !w.f.isDeleted() && !unsure.contains(w.f) && new NoReturn(p).leaves(w.f, m) != w.leaves;
    }

    /** `f` has a way out, or has none any more. */
    private void turn(Function f, Returns r, AddressSetView never, AddressSetView returns, Now now) throws Exception {
        Address at = f.getEntryPoint();
        Integer was = kept(p, RETURNS, at);
        boolean is = f.hasNoReturn(), to = was != null ? was == 1 : !new NoReturn(p).leaves(f, m);
        keep(p, RETURNS, at, was != null || is == to ? null : is ? 1 : 0);
        if (is == to || never.contains(at) || returns.contains(at)) return;
        (to ? now.never : now.back).add(f);
        (to ? now.never : now.back).addAll(to ? r.never(f, m) : r.back(f, m));
    }

    /** What the map `name` has of `a`; null for nothing. */
    private static Integer kept(Program p, String name, Address a) {
        IntPropertyMap map = p.getUsrPropertyManager().getIntPropertyMap(name);
        try {
            return map != null && map.hasProperty(a) ? map.getInt(a) : null;
        } catch (NoValueException e) {
            return null;
        }
    }

    /** `value` in the map `name` for `a`; null for nothing. */
    private static void keep(Program p, String name, Address a, Integer value) {
        IntPropertyMap map = p.getUsrPropertyManager().getIntPropertyMap(name);
        try {
            if (map == null && value != null) map = p.getUsrPropertyManager().createIntPropertyMap(name);
        } catch (DuplicateNameException e) {
            throw Err.internal(e.getMessage());
        }
        if (value != null) map.add(a, value);
        else if (map != null) map.remove(a);
    }

    /** Each function's code is what it was, without what it no longer comes
     *  to, and with what it comes to now; the former. */
    private AddressSet bodies() throws CancelledException {
        AddressSet gone = new AddressSet();
        for (Was w : were) {
            if (w.f.isDeleted() || w.f.isThunk() || unsure.contains(w.f)) continue;
            AddressSet less = w.code.subtract(code(p, w.f, m));
            gone.add(less);
            set(w.f, w.f.getBody().subtract(less));
        }
        for (Was w : were) {
            if (w.f.isDeleted() || w.f.isThunk()) continue;
            boolean all = restores && partly.contains(w.f);
            join(p, w.f, code(p, w.f, m).subtract(all ? w.f.getBody() : w.code));
        }
        return gone;
    }

    /** `code`, but what is another's, is `f`'s too. */
    private static void join(Program p, Function f, AddressSet code) {
        List<Function> others = new ArrayList<>();
        p.getFunctionManager().getFunctionsOverlapping(code).forEachRemaining(others::add);
        for (Function g : others) if (!g.equals(f)) code.delete(g.getBody());
        set(f, f.getBody().union(code));
    }

    // ── functions made and removed ────────────────────────────────────────

    /** Functions were made at `made` (in the write's transaction), of code
     *  that `read` is part of: what the analysis finds in them, and the stubs
     *  that go there. */
    public static void made(Program p, AddressSetView made, AddressSetView read, TaskMonitor m) throws CancelledException {
        AddressSet code = new AddressSet(read);
        Set<Function> stubs = new LinkedHashSet<>();
        for (Address a : made.getAddresses(true)) {
            m.checkCancelled();
            code.add(p.getFunctionManager().getFunctionAt(a).getBody());
            for (Reference r : p.getReferenceManager().getReferencesTo(a)) {
                stubs.add(p.getFunctionManager().getFunctionContaining(r.getFromAddress()));
                if (p.getListing().getInstructionAt(r.getFromAddress()) != null) continue;
                // the cell a stub loads the address from
                for (Reference by : p.getReferenceManager().getReferencesTo(r.getFromAddress())) stubs.add(p.getFunctionManager().getFunctionContaining(by.getFromAddress()));
            }
        }
        for (Function f : stubs) if (f != null && !f.isThunk() && f.getBody().getNumAddresses() <= STUB) CreateFunctionCmd.fixupFunctionBody(p, f, m);
        Followed.follow(p, code, m);
        Followed.signatures(p, made, m);
    }

    /** No instruction is longer: x86's. */
    static final int LONGEST = 15;

    /** No stub is longer. */
    private static final int STUB = 32;

    /** Remove the function at `entry` (in the write's transaction): its code
     *  is that of a function that runs on into it. */
    public static void remove(Program p, Address entry, TaskMonitor m) throws CancelledException {
        Set<Function> into = new LinkedHashSet<>();
        for (Address from : leading(p, entry)) into.add(p.getFunctionManager().getFunctionContaining(from));
        into.removeIf(f -> f == null || f.isThunk() || f.getEntryPoint().equals(entry));
        Prog.remove(p, entry);
        for (Function f : into) {
            AddressSet more = new AddressSet(code(p, f, m));
            if (!more.contains(entry)) continue; // it calls that at its end
            join(p, f, more);
            Followed.follow(p, more, m);
        }
    }

    private static void set(Function f, AddressSetView body) {
        try {
            if (!body.equals(f.getBody())) f.setBody(body);
        } catch (OverlappingFunctionException e) {
            throw Err.internal(f.getEntryPoint() + ": " + e.getMessage());
        }
    }

    // ── what code leads to ────────────────────────────────────────────────

    /** The code `f` runs. */
    static AddressSetView code(Program p, Function f, TaskMonitor m) throws CancelledException {
        return CreateFunctionCmd.getFunctionBody(p, f.getEntryPoint(), m);
    }

    /** Where `f`'s code leads to, and no code is. */
    static AddressSet open(Program p, Function f, TaskMonitor m) throws CancelledException {
        AddressSet out = new AddressSet();
        if (none(p, f.getEntryPoint())) out.add(f.getEntryPoint());
        for (Instruction in : p.getListing().getInstructions(code(p, f, m), true)) {
            m.checkCancelled();
            // the branch says where a delay slot goes on
            if (in.isInDelaySlot()) continue;
            if (in.getFallThrough() instanceof Address on && none(p, on)) out.add(on);
            for (Address to : in.getFlows()) if (none(p, to)) out.add(to);
        }
        return out;
    }

    /** Read as code what `f` leads to: not `had`, which was none before.
     *  Fill is no code, but where someone wrote it. */
    static AddressSet on(Program p, Function f, AddressSetView had, AddressSetView written, TaskMonitor m) throws CancelledException {
        AddressSet read = new AddressSet(), tried = new AddressSet(had);
        while (true) {
            AddressSet open = open(p, f, m).subtract(tried);
            if (open.isEmpty()) break;
            tried.add(open);
            for (Address a : open.getAddresses(true)) if (!written.contains(a) && fill(p, a)) open.delete(a, a);
            DisassembleCommand code = new DisassembleCommand(open, null, true);
            if (open.isEmpty() || !code.applyTo(p, m)) continue;
            read.add(code.getDisassembledAddressSet());
        }
        Disassembler.clearBadInstructionErrors(p, tried.subtract(had).subtract(read), m);
        return read;
    }

    /** Bytes that may be code, and are nothing. */
    private static boolean none(Program p, Address a) {
        MemoryBlock b = p.getMemory().getBlock(a);
        return b != null && b.isInitialized() && b.isExecute() && p.getListing().getUndefinedDataAt(a) != null;
    }

    /** As `Unread.filler`, but a NOP: what leads there goes on past it. */
    private static boolean fill(Program p, Address a) {
        try {
            return Unread.filler(p, a) && p.getMemory().getByte(a) != (byte) 0x90;
        } catch (Exception e) {
            return true;
        }
    }

    /** The instructions that go to `a`, or on there, or have their delay slot
     *  there. */
    private static List<Address> leading(Program p, Address a) {
        List<Address> out = new ArrayList<>();
        for (Reference r : p.getReferenceManager().getReferencesTo(a)) if (r.getReferenceType().isFlow()) out.add(r.getFromAddress());
        if (Rewritten.into(p, a) instanceof Instruction before) out.add(before.getMinAddress());
        return out;
    }

    /** `in` jumps to where it computes, and nothing says where. */
    private static boolean lost(Instruction in) {
        if (!in.getFlowType().isComputed() || !in.getFlowType().isJump() || in.getFlows().length > 0) return false;
        for (PcodeOp op : in.getPcode()) if (op.getOpcode() == PcodeOp.BRANCHIND) return true;
        return false;
    }
}
