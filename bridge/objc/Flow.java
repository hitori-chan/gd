package bridge.objc;

import java.util.*;

import ghidra.program.model.address.Address;
import ghidra.program.model.lang.Language;
import ghidra.program.model.lang.Register;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Program;
import ghidra.program.model.pcode.PcodeOp;
import ghidra.program.model.pcode.Varnode;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

/** What the registers hold at each call of one function, as far as its own
 *  instructions say: constants, `self`, class objects. Read from p-code,
 *  forward over every path; where paths join, what they agree on. */
final class Flow {
    /** What a register or a stack slot holds. */
    sealed interface Value {}

    /** A number or an address. */
    record Const(long v) implements Value {}

    /** One of a few numbers: another on each path that leads here. */
    record OneOf(Set<Long> all) implements Value {}

    private static final int FEW = 4;

    /** An instance of a class, or (`meta`) the class object; of that class
     *  itself (`exact`), or of any deriving from it. */
    record Obj(String cls, boolean meta, boolean exact) implements Value {}

    /** The address of an instance variable, by its offset in the object. */
    record Member(Obj of, long off) implements Value {}

    /** The function's own argument in the `n`th register for them. */
    record Param(int n) implements Value {}

    /** An address in the function's stack frame. */
    record Stack(long off) implements Value {}

    /** What the registers and the frame hold at one place. */
    static final class State {
        final Map<Long, Value> regs = new HashMap<>();
        final Map<Long, Value> frame = new HashMap<>();

        State copy() {
            State s = new State();
            s.regs.putAll(regs);
            s.frame.putAll(frame);
            return s;
        }

        /** Keep what `o` agrees on; whether that changed anything. */
        boolean meet(State o) {
            return meet(regs, o.regs) | meet(frame, o.frame);
        }

        private static boolean meet(Map<Long, Value> held, Map<Long, Value> others) {
            boolean changed = false;
            for (Iterator<Map.Entry<Long, Value>> it = held.entrySet().iterator(); it.hasNext(); ) {
                Map.Entry<Long, Value> e = it.next();
                Value v = either(e.getValue(), others.get(e.getKey()));
                if (e.getValue().equals(v)) continue;
                changed = true;
                if (v == null) it.remove();
                else e.setValue(v);
            }
            return changed;
        }

        private static Value either(Value a, Value b) {
            if (a.equals(b)) return a;
            Set<Long> all = new HashSet<>(numbers(a)), more = numbers(b);
            if (all.isEmpty() || more.isEmpty()) return null;
            all.addAll(more);
            return all.size() > FEW ? null : new OneOf(Set.copyOf(all));
        }
    }

    /** The numbers a value may be; none: it is none, or any. */
    static Set<Long> numbers(Value v) {
        return switch (v) {
            case Const c -> Set.of(c.v);
            case OneOf x -> x.all;
            case null, default -> Set.of();
        };
    }

    /** What a call returns, given what the registers hold there; `target`:
     *  where it goes, when it is through a register or memory and they say.
     *  A place is asked again when a path found later changes them: the last
     *  answer holds. */
    interface Calls {
        Value at(Instruction call, Address target, State there);
    }

    private final Program p;
    private final Metadata md;
    private final int w;
    private final Register sp;
    /** Where a call's arguments go, in order; empty: a processor whose
     *  calls gd doesn't follow. */
    final List<Register> in;
    private final Register result;
    private final Set<Long> kept = new HashSet<>();

    Flow(Program p, Metadata md) {
        this.p = p;
        this.md = md;
        w = p.getDefaultPointerSize();
        sp = p.getCompilerSpec().getStackPointer();
        Language l = p.getLanguage();
        String names = switch (l.getProcessor().toString() + w) {
            case "AARCH648" -> "x0 x1 x2 x3 x4 x5 x6 x7";
            case "x868" -> "RDI RSI RDX RCX R8 R9";
            case "ARM4" -> "r0 r1 r2 r3";
            default -> "";
        };
        in = names.isEmpty() ? List.of() : Arrays.stream(names.split(" ")).map(p::getRegister).toList();
        result = in.isEmpty() ? null : names.startsWith("R") ? p.getRegister("RAX") : in.get(0);
        Varnode[] saved = p.getCompilerSpec().getDefaultCallingConvention().getUnaffectedList();
        for (Varnode v : saved == null ? new Varnode[0] : saved) if (v.isRegister()) kept.add(v.getOffset());
    }

    Value get(State s, Register r) {
        return r == null ? null : s.regs.get((long) r.getOffset());
    }

    /** A call's `n`th argument, from 0. */
    Value argument(State s, int n) {
        return n < in.size() ? get(s, in.get(n)) : null;
    }

    /** One instruction, read once: its operations and where it goes. */
    private static final class Step {
        final Instruction in;
        final PcodeOp[] ops;
        /** It writes on one of its paths only (a conditional select). */
        final boolean branches;
        final List<Integer> to = new ArrayList<>();
        State before; // at a place jumps lead to, what they agree on

        Step(Instruction in) {
            this.in = in;
            ops = in.getPcode();
            boolean b = false;
            for (PcodeOp op : ops) {
                b |= (op.getOpcode() == PcodeOp.CBRANCH || op.getOpcode() == PcodeOp.BRANCH) && op.getInput(0).isConstant();
            }
            branches = b;
        }
    }

    /** Follow `f` from its first instruction, `self` in its register when
     *  it is a method, asking `calls` at every call. */
    void follow(Function f, Obj receiver, Calls calls, TaskMonitor m) throws CancelledException {
        List<Step> steps = new ArrayList<>();
        Map<Address, Integer> index = new HashMap<>();
        for (Instruction in : p.getListing().getInstructions(f.getBody(), true)) {
            m.checkCancelled();
            index.put(in.getMinAddress(), steps.size());
            steps.add(new Step(in));
        }
        boolean[] target = new boolean[steps.size()], seen = new boolean[steps.size()];
        for (Step s : steps) {
            if (s.in.getFlowType().isCall()) continue;
            for (Address to : s.in.getFlows()) {
                Integer i = index.get(to);
                if (i != null) {
                    s.to.add(i);
                    target[i] = true;
                }
            }
        }
        State start = new State();
        if (sp != null) start.regs.put((long) sp.getOffset(), new Stack(0));
        for (int n = 0; n < in.size(); n++) start.regs.put((long) in.get(n).getOffset(), n == 0 && receiver != null ? receiver : new Param(n));
        Deque<Integer> todo = new ArrayDeque<>();
        Integer entry = index.get(f.getEntryPoint());
        if (entry != null) reach(steps, entry, start, todo);
        while (true) {
            while (!todo.isEmpty()) run(steps, index, target, seen, todo, calls, m);
            // code no jump here leads to: a landing pad, a case Ghidra missed
            int next = 0;
            while (next < seen.length && seen[next]) next++;
            if (next == seen.length) return;
            State unknown = new State();
            reach(steps, next, unknown, todo);
        }
    }

    /** Control reaches step `i` with `s`. */
    private static void reach(List<Step> steps, int i, State s, Deque<Integer> todo) {
        Step at = steps.get(i);
        if (at.before == null) at.before = s.copy();
        else if (!at.before.meet(s)) return;
        if (!todo.contains(i)) todo.add(i);
    }

    private void run(List<Step> steps, Map<Address, Integer> index, boolean[] target, boolean[] seen, Deque<Integer> todo,
            Calls calls, TaskMonitor m) throws CancelledException {
        int i = todo.poll();
        State s = steps.get(i).before.copy();
        while (true) {
            m.checkCancelled();
            Step at = steps.get(i);
            seen[i] = true;
            step(at, s, calls);
            for (int to : at.to) reach(steps, to, s, todo);
            Address next = at.in.getFallThrough();
            Integer n = next == null ? null : index.get(next);
            if (n == null) return;
            if (target[n]) {
                reach(steps, n, s, todo);
                return;
            }
            i = n;
        }
    }

    // ── one instruction ────────────────────────────────────────────────────

    private void step(Step at, State s, Calls calls) {
        Value frame = sp == null ? null : s.regs.get((long) sp.getOffset()), target = null;
        Map<Long, Value> temporary = new HashMap<>();
        for (PcodeOp op : at.ops) {
            if (op.getOpcode() == PcodeOp.CALLIND || op.getOpcode() == PcodeOp.BRANCHIND) target = read(op.getInput(0), s, temporary);
            apply(op, s, temporary, at.branches);
        }
        boolean call = at.in.getFlowType().isCall();
        if (!call && !(at.in.getFlowType().isJump() && at.to.isEmpty())) return;
        Value result = calls.at(at.in, target instanceof Const c ? md.address(c.v) : null, s);
        if (!call) return;
        // after a call: a variable it was given the address of may hold
        // anything, and of the registers those its callee saves are left
        for (int n = 0; n < in.size(); n++) {
            if (argument(s, n) instanceof Stack x) s.frame.keySet().removeIf(k -> k > x.off - w && k < x.off + w);
        }
        s.regs.keySet().retainAll(kept);
        if (frame != null) s.regs.put((long) sp.getOffset(), frame);
        if (result != null && this.result != null) s.regs.put((long) this.result.getOffset(), result);
    }

    private void apply(PcodeOp op, State s, Map<Long, Value> temporary, boolean branches) {
        if (op.getOpcode() == PcodeOp.STORE) {
            if (read(op.getInput(1), s, temporary) instanceof Stack x) {
                Varnode v = op.getInput(2);
                for (long k = x.off - w + 1; k < x.off + v.getSize(); k++) s.frame.remove(k);
                Value held = v.getSize() == w && !branches ? read(v, s, temporary) : null;
                if (held != null) s.frame.put(x.off, held);
            }
            return;
        }
        Varnode out = op.getOutput();
        if (out == null) return;
        Value v = branches && out.isRegister() ? null : value(op, s, temporary);
        if (out.isUnique()) {
            if (v == null) temporary.remove(out.getOffset());
            else temporary.put(out.getOffset(), v);
        } else if (out.isRegister()) {
            for (long k = out.getOffset() & -w; k < out.getOffset() + out.getSize(); k += w) s.regs.remove(k);
            if (v != null && out.getSize() == w) s.regs.put(out.getOffset(), v);
        }
    }

    private Value value(PcodeOp op, State s, Map<Long, Value> temporary) {
        Value a = read(op.getInput(0), s, temporary);
        switch (op.getOpcode()) {
            case PcodeOp.COPY, PcodeOp.INT_ZEXT -> {
                return a;
            }
            case PcodeOp.INT_SEXT -> {
                int bits = 64 - 8 * op.getInput(0).getSize();
                return a instanceof Const c ? new Const(c.v << bits >> bits) : null;
            }
            case PcodeOp.INT_ADD, PcodeOp.INT_SUB -> {
                Value b = read(op.getInput(1), s, temporary);
                if (op.getOpcode() == PcodeOp.INT_ADD && a instanceof Const && !(b instanceof Const)) {
                    Value t = a;
                    a = b;
                    b = t;
                }
                if (!(b instanceof Const c)) return null;
                int bits = 64 - 8 * op.getInput(1).getSize();
                long d = c.v << bits >> bits;
                return plus(a, op.getOpcode() == PcodeOp.INT_ADD ? d : -d);
            }
            case PcodeOp.LOAD -> {
                Value at = read(op.getInput(1), s, temporary);
                int size = op.getOutput().getSize();
                if (at instanceof Const c) return loaded(c.v, size);
                if (size != w) return null;
                if (at instanceof Stack x) return s.frame.get(x.off);
                return at instanceof Member x ? held(x) : null;
            }
            default -> {
                return null;
            }
        }
    }

    private static Value plus(Value a, long d) {
        return switch (a) {
            case Const c -> new Const(c.v + d);
            case Stack x -> new Stack(x.off + d);
            case Member x -> new Member(x.of, x.off + d);
            case Obj o when !o.meta -> d == 0 ? o : new Member(o, d);
            case null, default -> null;
        };
    }

    private Value read(Varnode v, State s, Map<Long, Value> temporary) {
        if (v.isConstant()) return new Const(v.getOffset());
        if (v.isUnique()) return temporary.get(v.getOffset());
        if (v.isAddress()) return loaded(v.getOffset(), v.getSize());
        if (!v.isRegister()) return null;
        Value held = s.regs.get(v.getOffset());
        if (v.getSize() == w) return held;
        return held instanceof Const c && v.getSize() < w ? new Const(c.v & (1L << 8 * v.getSize()) - 1) : null;
    }

    /** What the program has at a constant address: a pointer, or an
     *  instance variable's offset, where neither changes as it runs. */
    private Value loaded(long at, int size) {
        Address a = md.address(at);
        if (!md.settled(a)) return null;
        boolean ivar = p.getMemory().getBlock(a).getName().equals("__objc_ivar");
        if (size != w && !ivar) return null;
        try {
            long v = size == 8 ? p.getMemory().getLong(a) : p.getMemory().getInt(a) & 0xffff_ffffL;
            return v == 0 ? null : new Const(v);
        } catch (Exception e) {
            return null;
        }
    }

    /** What an instance variable is declared to hold: `@"NSString"`. */
    private Value held(Member x) {
        Metadata.Ivar i = md.ivar(x.of.cls, x.off);
        String cls = i == null ? null : TypeCode.className(i.type());
        return cls == null ? null : new Obj(cls, false, false);
    }
}
