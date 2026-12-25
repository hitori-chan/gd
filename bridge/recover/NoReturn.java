package bridge.recover;

import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Deque;
import java.util.HashSet;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.NavigableMap;
import java.util.Set;
import java.util.stream.Stream;

import bridge.program.Gaps;
import bridge.program.Handlers;
import bridge.program.Prog;
import bridge.program.Registers;
import bridge.program.Unread;

import ghidra.app.cmd.disassemble.DisassembleCommand;
import ghidra.app.cmd.function.CreateFunctionCmd;
import ghidra.app.plugin.core.analysis.AutoAnalysisManager;
import ghidra.app.plugin.core.clear.ClearFlowAndRepairCmd;
import ghidra.app.util.opinion.PeLoader;
import ghidra.app.util.sourcelanguage.RustSourceLanguage;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.lang.InjectPayload;
import ghidra.program.model.listing.CodeUnit;
import ghidra.program.model.listing.FlowOverride;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.MemoryAccessException;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.scalar.Scalar;
import ghidra.program.model.symbol.FlowType;
import ghidra.program.model.symbol.RefType;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.SourceType;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

/** Calls that don't return, by the unwind tables: a compiler never lets one
 *  function run on into the next, so a call that is one's last instruction
 *  doesn't come back, and else the caller takes the next function in. What
 *  it calls may do so elsewhere (`error(0, …)`), and is said to never return
 *  only where nothing says it does. Ghidra knows those by name (`abort`),
 *  and guesses at others from three such calls on. */
public final class NoReturn {
    private final Program p;
    /** Ends that need no second look. */
    private final Set<Address> settled = new HashSet<>();
    /** What the last calls of functions go to, not a stub of it. */
    private final Set<Function> ending = new LinkedHashSet<>();
    /** Where the tables say functions start. */
    private Set<Address> starts = Set.of();
    /** Where the unwinder goes. */
    private Set<Address> pads = Set.of();
    /** Those that nothing says return, while they are looked for. */
    private Set<Function> never = Set.of();
    private final Needs needs;
    private final boolean rust, go, pe;

    NoReturn(Program p) {
        this.p = p;
        needs = new Needs(p);
        pe = PeLoader.PE_NAME.equals(p.getExecutableFormat());
        go = Handlers.go(p);
        rust = p.getSourceLanguageIDs().contains(RustSourceLanguage.RUST_ID);
    }

    /** How far a load reaches on ARM, its constants after the code. */
    private static final int MAX_POOL = 4096;
    /** glibc's, which return if their status is 0; Ghidra doesn't have them. */
    private static final Set<String> RETURN = Set.of("error", "error_at_line");
    /** Instructions read of what follows a call. */
    private static final int MAX_BLOCK = 100;

    /** End functions at the call that is their last instruction, by what the
     *  tables say, or in a PE without them the fill behind; how many calls. */
    int run(NavigableMap<Address, UnwindTable.Entry> unwound, TaskMonitor m) throws CancelledException {
        starts = unwound.keySet();
        pads = Handlers.landings(p, m);
        List<Instruction> last = new ArrayList<>();
        for (Map.Entry<Address, UnwindTable.Entry> e : unwound.entrySet()) {
            m.checkCancelled();
            // The tables have other data's addresses too.
            Address start = e.getKey();
            MemoryBlock b = p.getMemory().getBlock(start);
            if (b == null || !b.isExecute()) continue;
            // Where the table has no end, the next one's start.
            Address end = e.getValue().end(), t = end != null ? end : unwound.higherKey(start);
            Instruction call = t == null || settled.contains(t) ? null : before(start, t);
            if (call == null) continue;
            settled.add(t);
            if (!call.getFlowType().isCall() || !call.hasFallthrough()) continue;
            Function f = callee(p, call);
            if (f != null) ending.add(Prog.thunkBase(f));
            Instruction next = p.getListing().getInstructionAt(call.getFallThrough());
            // A trap: once `mark` has found that it never returns.
            if (f == null || next == null || Gaps.nop(next) || !Gaps.padding(next) || end != null && next.getMinAddress().compareTo(end) >= 0) last.add(call);
        }
        if (Fill.has(p) && unwound.isEmpty()) {
            for (Instruction in : p.getListing().getInstructions(true)) {
                m.checkCancelled();
                Address from = Fill.is(in) ? in.getFallFrom() : null;
                Instruction call = from == null ? null : p.getListing().getInstructionAt(from);
                if (call == null || !call.getFlowType().isCall() || !call.hasFallthrough() || !Fill.upTo(p, in.getMinAddress())) continue;
                last.add(call);
                Function f = callee(p, call);
                if (f != null) ending.add(Prog.thunkBase(f));
            }
        }
        end(last, m);
        for (Instruction call : last) again(call);
        return last.size();
    }

    /** The functions found not to return: a call of each ends a function,
     *  and none comes back, as far as the code shows. For when all code is
     *  known; how many. */
    int mark(TaskMonitor m) throws CancelledException {
        ending.removeIf(f -> f.isDeleted() || f.hasNoReturn());
        // Of two whose calls follow each other neither returns, unless one
        // is found to.
        never = new LinkedHashSet<>(ending);
        for (boolean fewer = true; fewer; ) {
            fewer = false;
            for (Function f : List.copyOf(never)) if (returns(f, m)) fewer |= never.remove(f);
        }
        List<Instruction> calls = new ArrayList<>();
        for (Function f : never) {
            f.setNoReturn(true);
            calls.addAll(calls(f));
        }
        end(calls, m);
        Set<Function> all = new LinkedHashSet<>();
        for (Function f : p.getFunctionManager().getFunctions(true)) all.add(f);
        return never.size() + stay(all, m).size();
    }

    /** Someone says that `f` never returns, or, not `never`, that it does:
     *  the code of what calls it ends there, or goes on. The functions that
     *  so never return, or do, as well. */
    public static List<Function> say(Program p, Function f, boolean never, TaskMonitor m) throws CancelledException {
        NoReturn n = new NoReturn(p);
        n.starts = UnwindTable.read(p, m).keySet();
        n.pads = Handlers.landings(p, m);
        Function of = Prog.thunkBase(f);
        if (!never) return n.back(of, m);
        of.setNoReturn(true);
        n.end(n.calls(of), m);
        return n.stay(n.callers(of), m);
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
            for (Instruction call : calls(f)) {
                if (jumps(call)) continue;
                if (call.getFlowOverride() == FlowOverride.CALL_RETURN) call.setFlowOverride(FlowOverride.NONE);
                Address on = call.getFallThrough();
                if (on != null && p.getListing().getUndefinedDataAt(on) != null) unread.add(on);
                Function by = p.getFunctionManager().getFunctionContaining(call.getMinAddress());
                if (by != null) longer.add(by);
            }
            if (!unread.isEmpty()) read(unread, m);
            Unwind.fix(p, longer, m);
            for (Function by : callers(f)) {
                if (!by.hasNoReturn() || !leaves(by, m)) continue;
                by.setNoReturn(false);
                out.add(by);
            }
        }
        return out.subList(1, out.size());
    }

    /** The code at `unread` again, and the functions only it calls, which
     *  went with it. */
    private void read(AddressSet unread, TaskMonitor m) throws CancelledException {
        DisassembleCommand code = new DisassembleCommand(unread, null, true);
        code.applyTo(p, m);
        for (Instruction in : p.getListing().getInstructions(code.getDisassembledAddressSet(), true)) {
            m.checkCancelled();
            if (!in.getFlowType().isCall()) continue;
            for (Address to : in.getFlows()) {
                if (p.getFunctionManager().getFunctionContaining(to) == null && p.getListing().getInstructionAt(to) != null) new CreateFunctionCmd(to).applyTo(p, m);
            }
        }
    }

    /** The functions with a call of `f`, or a jump there. */
    private Set<Function> callers(Function f) {
        Set<Function> out = new LinkedHashSet<>();
        for (Reference r : uses(p, f)) {
            Function by = r.getReferenceType().isFlow() ? p.getFunctionManager().getFunctionContaining(r.getFromAddress()) : null;
            if (by != null && !by.equals(f) && !by.isThunk()) out.add(by);
        }
        return out;
    }

    /** Those of `todo` no path of whose own code comes back, and those that
     *  then don't either as they call one. */
    private List<Function> stay(Set<Function> todo, TaskMonitor m) throws CancelledException {
        List<Function> out = new ArrayList<>();
        while (!todo.isEmpty()) {
            List<Instruction> calls = new ArrayList<>();
            Set<Function> next = new LinkedHashSet<>();
            for (Function f : todo) {
                m.checkCancelled();
                if (f.isDeleted() || f.isThunk() || f.hasNoReturn() || leaves(f, m)) continue;
                f.setNoReturn(true);
                out.add(f);
                calls.addAll(calls(f));
                next.addAll(callers(f));
            }
            end(calls, m);
            todo = next;
        }
        return out;
    }

    /** The calls of `f`, and of its stubs. */
    private List<Instruction> calls(Function f) {
        List<Instruction> out = new ArrayList<>();
        for (Reference r : uses(p, f)) {
            Instruction in = r.getReferenceType().isCall() ? p.getListing().getInstructionAt(r.getFromAddress()) : null;
            if (in != null) out.add(in);
        }
        return out;
    }

    /** The calls end their functions there: what followed one alone is no
     *  code of it. */
    private void end(List<Instruction> calls, TaskMonitor m) throws CancelledException {
        Set<Function> callers = new LinkedHashSet<>();
        AddressSet dead = new AddressSet();
        for (Instruction call : calls) {
            Address after = call.getFallThrough();
            if (after == null) continue;
            call.setFlowOverride(FlowOverride.CALL_RETURN);
            Function f = p.getFunctionManager().getFunctionContaining(call.getMinAddress());
            if (f != null) callers.add(f);
            if (go && Handlers.recovered(call)) continue;
            for (Instruction next = p.getListing().getInstructionAt(after); next != null; next = p.getListing().getInstructionAt(next.getMaxAddress().next())) {
                Address a = next.getMinAddress();
                if (another(next) || pads.contains(a) || used(a)) break;
                if (Gaps.padding(next)) continue; // a constant may be behind it
                dead.add(a);
                break;
            }
        }
        if (!dead.isEmpty()) new ClearFlowAndRepairCmd(dead, known(m), true, false, true).applyTo(p, m);
        for (Function f : callers) {
            m.checkCancelled();
            if (!f.isDeleted()) CreateFunctionCmd.fixupFunctionBody(p, f, m);
        }
    }

    /** Where code that ends there leaves alone what it leads to: the tables'
     *  functions, stubs, those with a name of the file's or the user's, and
     *  those something else refers to as well. Ghidra would find that out
     *  too, by following each and all it calls, for each call: minutes in a
     *  Go program, which has no such table. */
    private AddressSet known(TaskMonitor m) throws CancelledException {
        AddressSet out = new AddressSet();
        for (Address a : starts) out.add(a);
        for (Function f : p.getFunctionManager().getFunctions(true)) {
            m.checkCancelled();
            if (f.isThunk() || f.getSymbol().getSource() != SourceType.DEFAULT
                || p.getReferenceManager().getReferenceCountTo(f.getEntryPoint()) != 1) out.add(f.getEntryPoint());
        }
        return out;
    }

    /** MIPS: a function knows its data, and what it calls, by its own
     *  address in t9. Where Ghidra ran on into it from the call before, it
     *  had none: its constants are read again. */
    private void again(Instruction call) {
        Address next = p.getLanguage().getProcessor().toString().equals("MIPS") ? behind(call) : null;
        Function f = next == null ? null : p.getFunctionManager().getFunctionAt(next);
        if (f != null) AutoAnalysisManager.getAnalysisManager(p).codeDefined(f.getBody());
    }

    /** Code goes to `a`, or something points to it: not the constant a load
     *  reads there. */
    private boolean used(Address a) {
        for (Reference r : p.getReferenceManager().getReferencesTo(a)) if (!r.getReferenceType().isRead()) return true;
        return false;
    }

    /** The last instruction from `start` to `t`, over what no code runs on
     *  into: padding, a pool of constants, bytes nobody read. A trap before
     *  a function's end is code of it, which the call before it may return
     *  to (`log(); __builtin_trap();`). In a PE, whose compiler puts one after
     *  a call that never returns, it says no more than that this may be one. */
    private Instruction before(Address start, Address t) {
        boolean traps = !pe;
        for (Address next = t; ; ) {
            CodeUnit u = p.getListing().getDefinedCodeUnitBefore(next);
            if (u == null || !u.getMinAddress().hasSameAddressSpace(start) || u.getMinAddress().compareTo(start) < 0) return null;
            if (next.subtract(u.getMaxAddress()) > Words.MAX_FILL || t.subtract(u.getMaxAddress()) > MAX_POOL) return null;
            if (u instanceof Instruction in && !in.isInDelaySlot() && !GlobalEntries.restores(in) && !(traps ? Gaps.nop(in) : Gaps.padding(in))) return in;
            next = u.getMinAddress();
        }
    }

    private static Function callee(Program p, Instruction call) {
        Address[] to = call.getFlows();
        return to.length == 1 ? p.getFunctionManager().getFunctionAt(to[0]) : null;
    }

    /** What refers to `f` or to a stub of it. */
    private static List<Reference> uses(Program p, Function f) {
        List<Reference> out = new ArrayList<>();
        p.getReferenceManager().getReferencesTo(f.getEntryPoint()).forEach(out::add);
        Address[] stubs = f.getFunctionThunkAddresses(true);
        for (Address a : stubs == null ? new Address[0] : stubs) p.getReferenceManager().getReferencesTo(a).forEach(out::add);
        return out;
    }

    /** `f` may come back. One function may end with a call of `error(1, …)`
     *  and another go on after `error(0, …)`, so every call has to show that
     *  it doesn't. */
    private boolean returns(Function f, TaskMonitor m) throws CancelledException {
        // Ghidra has the library's prototype, and marks those that don't.
        if (f.isExternal() && (f.getSignatureSource() == SourceType.IMPORTED || RETURN.contains(f.getName()))) return true;
        if (!f.isExternal()) {
            boolean out = leaves(f, m);
            if (!out || returned) return out;
        }
        for (Reference r : uses(p, f)) {
            m.checkCancelled();
            Instruction in = r.getReferenceType().isFlow() ? p.getListing().getInstructionAt(r.getFromAddress()) : null;
            if (in == null) continue;
            if (jumps(in)) {
                // What a function ends with a jump to returns for it, but
                // for Microsoft's compiler, which ends one so at any call.
                if (pe) continue;
                Function g = p.getFunctionManager().getFunctionContaining(in.getMinAddress());
                if (g != null && g != f && !stub(g)) return true;
            } else if (comesBack(in, rust && !f.isExternal()) || f.isExternal() && breaks(in)) {
                return true;
            }
        }
        return false;
    }

    /** The last function `leaves` looked at has a return. */
    private boolean returned;

    /** A path of `f`'s own code may lead out of it: to a return, to another
     *  function, to where it isn't known, or to another stack. */
    private boolean leaves(Function f, TaskMonitor m) throws CancelledException {
        AddressSetView body = f.getBody();
        returned = false;
        if (p.getListing().getInstructionAt(f.getEntryPoint()) == null) return true;
        if (fixed(f)) return returned = true;
        boolean out = false;
        for (Instruction in : p.getListing().getInstructions(body, true)) {
            m.checkCancelled();
            if (in.isInDelaySlot()) continue; // the branch before it says how it goes on
            FlowType flow = in.getFlowType();
            Address on = in.getFallThrough();
            if (Gaps.padding(in) && !Gaps.nop(in)) { // arm64's has the flow of a jump
                Address next = Linux.goesOn(in);
                out |= next == null ? resumes(in) : !body.contains(next);
                continue;
            }
            if (jumps(in) || flow.isJump()) out |= !stays(in, body);
            else if (flow.isTerminal() && !flow.isCall()) {
                if (!crashes(in)) return returned = true;
                continue;
            }
            out |= on != null && !body.contains(on) && !next(in, on);
        }
        return out || switches(body, m);
    }

    /** A call of `f` goes on by what the processor's call fixup says of it.
     *  The code may not show it: Linux's `__x86_indirect_thunk_rax` is a
     *  call with a trap behind it, whose return goes to what `rax` holds. */
    private boolean fixed(Function f) {
        String fixup = f.getCallFixup();
        InjectPayload does = fixup == null ? null
            : p.getCompilerSpec().getPcodeInjectLibrary().getPayload(InjectPayload.CALLFIXUP_TYPE, fixup);
        return does != null && does.isFallThru();
    }

    /** All that leads to `end` stores at address 0, where nothing is: Go's
     *  `*(*int)(nil) = 0` in what never returns, with a return behind it. */
    private boolean crashes(Instruction end) {
        if (p.getMemory().contains(end.getMinAddress().getNewAddress(0))) return false;
        Deque<Instruction> run = new ArrayDeque<>();
        for (Instruction in = end; run.size() < MAX_BLOCK && !jumpedTo(p, in.getMinAddress()); run.addFirst(in)) {
            Address from = in.getFallFrom();
            in = from == null ? null : p.getListing().getInstructionAt(from);
            if (in == null || in.getFlowType().isJump()) break;
        }
        Registers r = new Registers(p);
        for (Instruction in : run) {
            Long at = r.stores(in);
            if (at != null && at == 0) return true;
            if (in.getFlowType().isCall()) r = new Registers(p); // it may change any
            else r.run(in);
        }
        return false;
    }

    private boolean switches(AddressSetView body, TaskMonitor m) throws CancelledException {
        for (Instruction in : p.getListing().getInstructions(body, true)) {
            m.checkCancelled();
            if (Switches.at(in)) return true;
        }
        return false;
    }

    /** The jump `in` goes on in `body`, or, as a call at the function's end,
     *  to what never returns. */
    private boolean stays(Instruction in, AddressSetView body) {
        if (in.getFlowType().isComputed() || in.getFlows().length == 0) {
            // by a register, or by an import's cell
            Set<Address> to = new HashSet<>();
            for (Reference r : in.getReferencesFrom()) {
                if (r.getReferenceType().isFlow() && !r.getReferenceType().isIndirect()) to.add(r.getToAddress());
                for (Reference cell : p.getReferenceManager().getReferencesFrom(r.getToAddress())) if (cell.isExternalReference()) to.add(cell.getToAddress());
            }
            return to.size() == 1 && ends(to.iterator().next());
        }
        return Stream.of(in.getFlows()).allMatch(a -> body.contains(a) && !inside(a) || ends(a));
    }

    /** `a` is in the middle of an instruction: what runs from there isn't
     *  what was read. Linux's `retbleed_untrain_ret` hides its return so.
     *  Past x86's `lock` it is the same instruction. */
    private boolean inside(Address a) {
        Instruction in = p.getListing().getInstructionContaining(a);
        if (in == null || in.getMinAddress().equals(a)) return false;
        try {
            return !(in.getMinAddress().next().equals(a) && in.getByte(0) == (byte) 0xf0 && Fixups.x86(p));
        } catch (MemoryAccessException e) {
            return true;
        }
    }

    private boolean ends(Address a) {
        Function f = p.getFunctionManager().getFunctionAt(a);
        return f != null && f.hasNoReturn();
    }

    /** What follows the call `in` is a function others call: compilers let
     *  none run on into the next, so the call doesn't come back. Nor does
     *  it to zeros that are no instruction, as PowerPC's traceback table
     *  behind a function starts with. */
    private boolean next(Instruction in, Address on) {
        while (in != null && (GlobalEntries.restores(in) || Gaps.nop(in))) in = in.getPrevious();
        if (in == null || !in.getFlowType().isCall()) return false;
        Function f = p.getFunctionManager().getFunctionAt(on);
        return f != null ? Tails.called(p, f) : p.getListing().getInstructionAt(on) == null && zeros(on);
    }

    private boolean zeros(Address a) {
        try {
            return p.getMemory().getInt(a) == 0;
        } catch (MemoryAccessException e) {
            return false;
        }
    }

    /** Windows' `__fastfail`, which ends the process there and then. */
    static boolean fast(Instruction trap) {
        Scalar code = trap.getMnemonicString().equals("brk") ? trap.getScalar(0) : null;
        return code != null && code.getUnsignedValue() == 0xf003 && PeLoader.PE_NAME.equals(trap.getProgram().getExecutableFormat());
    }

    /** Code may go on after a trap, as Linux's does after a warning's `ud2`:
     *  something follows that nothing else accounts for. */
    private boolean resumes(Instruction trap) {
        Address a = fast(trap) ? null : trap.getMaxAddress().next();
        if (a == null || starts.contains(a) || pads.contains(a) || p.getFunctionManager().getFunctionContaining(a) != null) return false;
        MemoryBlock b = p.getMemory().getBlock(a);
        if (b == null || !b.isInitialized() || !b.equals(p.getMemory().getBlock(trap.getMinAddress()))) return false;
        Instruction next = p.getListing().getInstructionAt(a);
        return next != null ? !Gaps.padding(next) : !Unread.filler(p, a);
    }

    /** The code after the call may be where it comes back to: not where
     *  that is no code of the function, or none any call leads to, or one
     *  more place that something else leads to and that doesn't go on. For
     *  one that `says` in its type whether it returns, as Rust's do, that
     *  something else leads there is enough. */
    private boolean comesBack(Instruction call, boolean says) {
        Instruction in = after(call);
        if (in == null || trap(in) || needs.noCallBefore(in.getMinAddress())) return false;
        if (!jumpedTo(p, in.getMinAddress())) return true;
        if (says) return false;
        for (int n = 0; n < MAX_BLOCK && in != null; n++) {
            Function f = in.getFlowType().isCall() ? callee(p, in) : null;
            if (f != null && (Prog.thunkBase(f).hasNoReturn() || never.contains(Prog.thunkBase(f)))) return false;
            FlowType flow = jumps(in) ? RefType.UNCONDITIONAL_JUMP : in.getFlowType();
            if (flow.isJump() || flow.isTerminal() && !flow.isCall()) return !trap(in);
            in = after(in);
        }
        return in != null;
    }

    /** The trap after the call of an import is `__debugbreak()`, with more
     *  of the function behind it: Microsoft's compiler puts the same one
     *  after a call that never returns, but clang none there, and nothing
     *  else tells the two apart. */
    private boolean breaks(Instruction call) {
        Instruction in = after(call);
        if (in == null || !Gaps.padding(in) || Gaps.nop(in) || fast(in)) return false;
        Instruction on = p.getListing().getInstructionAfter(in.getMinAddress());
        return on != null && on.getMinAddress().equals(in.getMaxAddress().next()) && !Gaps.padding(on) && !another(on) && !pads.contains(on.getMinAddress());
    }

    /** `in` is a jump, though Ghidra may take it for a call; not one known
     *  to be a return, as ARM's `ldr pc,[sp],#4`. */
    static boolean jumps(Instruction in) {
        return in.getFlowOverride() != FlowOverride.RETURN && in.getPrototype().getFlowType(in.getInstructionContext()).isJump();
    }

    /** Where `in` would go on, had it no override: past its delay slot, or
     *  what gives the caller its r2 back. */
    private static Address behind(Instruction in) {
        Address a = in.getMinAddress().addWrap(in.getDefaultFallThroughOffset());
        Instruction next = in.getProgram().getListing().getInstructionAt(a);
        return GlobalEntries.restores(next) ? next.getMaxAddress().next() : a;
    }

    /** What runs after `in`; null where a function ends there, or it is the
     *  unwinder's to go to. */
    private Instruction after(Instruction in) {
        Address a = in.getFlowOverride() == FlowOverride.CALL_RETURN || in.getFlowType().isCall() && in.hasFallthrough() ? behind(in) : in.getFallThrough();
        Instruction next = a == null ? null : p.getListing().getInstructionAt(a);
        while (next != null && Gaps.nop(next) && !another(next) && !jumpedTo(p, next.getMinAddress())) next = p.getListing().getInstructionAt(next.getMaxAddress().next());
        return next == null || another(next) || pads.contains(next.getMinAddress()) ? null : next;
    }

    /** A linker's, to reach what isn't in the program: one without an entry
     *  of its own. */
    private boolean stub(Function g) {
        return g.isThunk() && (!starts.contains(g.getEntryPoint()) || p.getMemory().getBlock(g.getEntryPoint()).getName().startsWith(".plt"));
    }

    /** `in` stops, or jumps to what does. */
    private boolean trap(Instruction in) {
        for (int n = 0; n < 4 && in != null && in.getFlowType() == RefType.UNCONDITIONAL_JUMP && in.getFlows().length == 1; n++) {
            in = p.getListing().getInstructionAt(in.getFlows()[0]);
        }
        return in != null && Gaps.padding(in) && !Gaps.nop(in) && Linux.goesOn(in) == null;
    }

    /** A function starts at `in`. */
    private boolean another(Instruction in) {
        return starts.contains(in.getMinAddress()) || p.getFunctionManager().getFunctionAt(in.getMinAddress()) != null;
    }

    private static boolean jumpedTo(Program p, Address a) {
        for (Reference r : p.getReferenceManager().getReferencesTo(a)) {
            if (r.getReferenceType().isFlow() && p.getListing().getInstructionAt(r.getFromAddress()) != null) return true;
        }
        return false;
    }
}
