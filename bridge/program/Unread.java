package bridge.program;

import java.math.BigInteger;
import java.util.ArrayList;
import java.util.List;
import java.util.regex.Pattern;

import ghidra.program.disassemble.Disassembler;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressRange;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.lang.InstructionBlock;
import ghidra.program.model.lang.Register;
import ghidra.program.model.lang.RegisterValue;
import ghidra.program.model.listing.Data;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.MemoryAccessException;
import ghidra.program.model.pcode.PcodeOp;
import ghidra.program.model.pcode.Varnode;
import ghidra.program.model.symbol.FlowType;
import ghidra.program.model.symbol.Reference;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

/** Functions in code nobody disassembled: analysis follows calls and
 *  pointers, so what nothing refers to (a stripped binary's unused
 *  functions, a handler only hardware enters) stays bytes. Each is read
 *  here without changing the program. */
public final class Unread {
    /** Instructions read at once. */
    private static final int BLOCK = 200;
    /** How far behind an instruction the constant it reads can be. */
    private static final int KEPT = 0x1000;

    private final Program p;
    private final TaskMonitor m;
    private final Register sp;
    private final Disassembler reader;
    private final int align;

    /** A function to be: its first and last address, its instructions;
     *  `leaf`: it calls nothing and leaves the stack pointer alone, and is
     *  no part of a function, whose jumps on a condition lead back there;
     *  `hop`: it only jumps, to an import (`jmp [x]`) or a function; `back`:
     *  a jump of any kind leads into a function, past its start; `away`: it
     *  ends in a jump to what a register says; `behind`: what comes after
     *  the constants it keeps behind itself. */
    public record Run(Address start, Address end, int insns, String first, boolean leaf, boolean hop, boolean back, boolean away, Address behind) {}

    private static final Pattern BACK = Pattern.compile("ldr\\S* pc,\\[sp\\],#.*|add\\S* pc,lr,#0x0");

    public Unread(Program p, TaskMonitor m) {
        this.p = p;
        this.m = m;
        sp = p.getCompilerSpec().getStackPointer();
        reader = Disassembler.getDisassembler(p, false, false, false, m, null);
        align = alignment(p);
    }

    /** Where instructions start. Ghidra has 2 for all of PowerPC, for its
     *  variable-length variant. */
    public static int alignment(Program p) {
        boolean ppc = p.getLanguage().getProcessor().toString().equals("PowerPC");
        return ppc && !p.getLanguageID().getIdAsString().contains("VLE") ? 4 : p.getLanguage().getInstructionAlignment();
    }

    /** The modes of a processor in which its instructions are on halves:
     *  Thumb's, MIPS16's; its own are on words. */
    private static final List<String> HALVES = List.of("TMode", "ISA_MODE");

    /** The same for code at `a`, in the mode of the code around it. */
    static int alignment(Program p, Address a) {
        for (String mode : HALVES) if (p.getRegister(mode) != null && !on(p, mode, a)) return 4;
        return alignment(p);
    }

    /** Those in `code`, its undefined bytes alone, in address order. */
    List<Run> in(AddressSetView code) throws CancelledException {
        return over(p.getListing().getUndefinedRanges(code, true, m));
    }

    /** The same, of code that is disassembled too. */
    public List<Run> all(AddressSetView code) throws CancelledException {
        AddressSet out = new AddressSet(code);
        for (Data d : p.getListing().getDefinedData(code, true)) out.delete(d.getMinAddress(), d.getMaxAddress());
        return over(out);
    }

    /** The one that starts at `a`, up to `limit` at most; null if none does. */
    public Run at(Address a, Address limit) {
        Run run = function(a, limit, new AddressSet());
        return run != null && run.start.equals(a) ? run : null;
    }

    private List<Run> over(AddressSetView code) throws CancelledException {
        List<Run> out = new ArrayList<>();
        for (AddressRange range : code) {
            Address at = aligned(range.getMinAddress(), align), end = range.getMaxAddress();
            AddressSet data = new AddressSet(); // what the code before reads: its literals
            while (at != null && at.compareTo(end) <= 0) {
                m.checkCancelled();
                int align = align(mode(at)), constant = constant(p, at);
                if (constant > 0 || data.contains(at) || filler(p, at) || guards(p, one(at, mode(at)))) {
                    at = aligned(step(at, Math.max(constant, align)), align);
                    continue;
                }
                Run f = function(at, end, data);
                if (f != null) out.add(f);
                // Not code: on to where the next could start.
                at = f != null ? aligned(f.end.next(), align) : step(at, align == 1 ? 16 - (int) (at.getOffset() & 15) : Math.max(align, 4));
            }
        }
        return out;
    }

    /** The function from `start` on, if every instruction up to a last one
     *  that goes nowhere reads as code; the jumps before it say how far it
     *  goes at least. */
    private Run function(Address start, Address limit, AddressSet data) {
        Address at = start, far = start;
        String first = null;
        int n = 0;
        boolean leaf = true;
        RegisterValue mode = mode(start);
        AddressSet reads = new AddressSet(), asked = new AddressSet(), out = new AddressSet();
        Instruction jump = null; // the last plain one
        Instruction last = null, call = null; // the last, if it is a call, but for `nop`s
        while (at != null && at.compareTo(limit) <= 0 && !m.isCancelled()) {
            InstructionBlock block = reader.pseudoDisassembleBlock(at, mode, BLOCK);
            boolean none = block == null || block.isEmpty();
            if (none && call == null) return null;
            for (Instruction in : none ? List.<Instruction>of() : block) {
                if (in.isInDelaySlot()) { // the branch before it says how it goes on
                    n++;
                    continue;
                }
                last = in;
                if (in.getFlowType().isCall()) call = in;
                else if (!Gaps.nop(in)) call = null;
                if (first == null && (Gaps.padding(in) || zeros(in))) { // up to the next one's alignment
                    start = far = in.getMaxAddress().next();
                    if (start == null) return null;
                    continue;
                }
                if (first == null) first = in.toString();
                n++;
                FlowType flow = in.getFlowType();
                leaf &= flow.isTerminal() && !flow.isCall() || !flow.isCall() && !List.of(in.getResultObjects()).contains(sp);
                for (Address to : in.getFlows()) {
                    if (!p.getMemory().contains(to)) return null;
                    if (flow.isConditional()) asked.add(to);
                    else if (flow.isJump()) {
                        if (jump != null) out.add(jump.getFlows()[0]);
                        jump = in;
                    }
                    if (!flow.isJump() || to.compareTo(far) <= 0 || to.compareTo(limit) > 0) continue;
                    if (flow.isConditional() || loops(in, to, mode)) far = to;
                }
                literals(in, reads);
                if (neverReturns(in)) break;
            }
            boolean stops = !none && (!last.hasFallthrough() || neverReturns(last));
            if (!stops && (none || block.hasInstructionError())) {
                // A call doesn't come back to zeros that are no instruction.
                Address zeros = last.getMaxAddress().next();
                if (call == null || zeros == null || !filler(p, zeros)) return null;
                stops = true;
                call = null; // not for what comes behind the zeros
            }
            Address end = !none && stops && !last.hasFallthrough() ? block.getMaxAddress() : last.getMaxAddress();
            if (end.compareTo(limit) > 0) return null;
            at = end.next();
            if (stops) while (at != null && at.compareTo(far) < 0 && filler(p, at)) at = step(at, align(mode));
            if (!stops || end.compareTo(far) < 0) continue;
            if (jump != null && jump != last) out.add(jump.getFlows()[0]);
            // Its own `ret`, that one before the last jump goes to.
            if (at != null && out.contains(at) && at.compareTo(limit) <= 0) continue;
            if (jump != null) out.add(jump.getFlows()[0]);
            // One instruction alone is as likely data, unless it returns or
            // loops, and zeros (arm64's `udf #0`) end data, not code.
            boolean hop = n == 1 && hops(last);
            if (n == 0 || zeros(last) || (n == 1 && !hop && !loops(last) && !last.getFlowType().isTerminal())) return null;
            Instruction guard = at == null ? null : one(at, mode);
            Address kept = guard == null || !loops(guard) ? null : guard.getMaxAddress().next();
            if (kept != null && reads.contains(kept)) reads.add(at, guard.getMaxAddress());
            data.add(reads);
            while (at != null && reads.contains(at)) at = reads.getRangeContaining(at).getMaxAddress().next();
            boolean part = inside(asked, start, end);
            return new Run(start, end, n, first, leaf && !part, hop, part || inside(out, start, end), away(last), at);
        }
        return null;
    }

    /** It jumps to what a register says, or what is read by one. */
    public static boolean away(Instruction in) {
        return !by(in).isEmpty();
    }

    /** The registers that say where the computed jump `in` goes; none for
     *  ARM's ways to return that are no `bx lr` (`pop {pc}`, and Go's). */
    public static List<Register> by(Instruction in) {
        if (!in.getFlowType().isJump() || !in.getFlowType().isComputed() || BACK.matcher(in.toString()).matches()) return List.of();
        int n = in.getNumOperands();
        if (n == 0) return registers(in.getInputObjects()); // PowerPC's `bctr`
        List<Register> out = new ArrayList<>(registers(in.getOpObjects(0)));
        boolean loads = in.getOpObjects(0).length == 1 && in.getOpObjects(0)[0] instanceof Register r && r.isProgramCounter();
        for (int i = 1; loads && i < n; i++) out.addAll(registers(in.getOpObjects(i))); // ARM's `ldr pc,[r1,r0,lsl #2]`
        return out;
    }

    private static List<Register> registers(Object[] of) {
        List<Register> out = new ArrayList<>();
        for (Object o : of) if (o instanceof Register r && !r.isProgramCounter()) out.add(r);
        return out;
    }

    /** The instruction at `a`, or null. */
    private Instruction one(Address a, RegisterValue mode) {
        InstructionBlock block = p.getMemory().contains(a) ? reader.pseudoDisassembleBlock(a, mode, 1) : null;
        return block == null ? null : block.getInstructionAt(a);
    }

    /** It jumps to itself. */
    private static boolean loops(Instruction in) {
        return in.getFlows().length == 1 && in.getFlows()[0].equals(in.getMinAddress());
    }

    /** A jump to itself before the constants of the code before it, as Go has
     *  on ARM. */
    public static boolean guards(Program p, Instruction in) {
        Address behind = in == null || !loops(in) ? null : in.getMaxAddress().next();
        return behind != null && constant(p, behind) > 0;
    }

    /** The length of the constant at `a` that an instruction reads, or 0. */
    public static int constant(Program p, Address a) {
        for (Reference r : p.getReferenceManager().getReferencesTo(a)) {
            if (!r.getReferenceType().isRead() || p.getListing().getInstructionAt(r.getFromAddress()) == null) continue;
            Data d = p.getListing().getDefinedDataAt(a);
            return d == null ? 4 : d.getLength();
        }
        return 0;
    }

    /** One of `to`, but for those from `start` to `end`, is in a function,
     *  and not where that starts. */
    private boolean inside(AddressSet to, Address start, Address end) {
        for (Address a : to.subtract(new AddressSet(start, end)).getAddresses(true)) {
            Function f = p.getFunctionManager().getFunctionContaining(a);
            if (f != null && !f.getEntryPoint().equals(a)) return true;
        }
        return false;
    }

    /** `in` jumps to the condition of a loop, whose body is behind it. */
    private boolean loops(Instruction in, Address to, RegisterValue mode) {
        InstructionBlock block = reader.pseudoDisassembleBlock(to, mode, BLOCK);
        if (block == null) return false;
        for (Instruction x : block) {
            if (!x.getFlowType().isJump() || !x.getFlowType().isConditional()) continue;
            for (Address back : x.getFlows()) if (back.compareTo(in.getMaxAddress()) > 0 && back.compareTo(to) < 0) return true;
        }
        return false;
    }

    private boolean hops(Instruction in) {
        FlowType how = in.getFlowType();
        if (!how.isJump() || how.isConditional()) return false;
        if (!how.isComputed()) return in.getFlows().length == 1 && p.getFunctionManager().getFunctionAt(in.getFlows()[0]) != null;
        Address cell = in.getAddress(0);
        for (Reference r : cell == null ? new Reference[0] : p.getReferenceManager().getReferencesFrom(cell)) {
            if (r.isExternalReference()) return true;
        }
        return false;
    }

    /** How `a` is read: as Thumb, where the code around it is. */
    private RegisterValue mode(Address a) {
        Register base = p.getLanguage().getContextBaseRegister();
        if (base == null || base.equals(Register.NO_CONTEXT)) return null;
        RegisterValue v = p.getProgramContext().getRegisterValue(base, a);
        return inThumb(p, a) ? v.assign(p.getRegister("TMode"), new RegisterValue(p.getRegister("TMode"), BigInteger.ONE)) : v;
    }

    /** Where instructions start in that mode: at every fourth byte in 32-bit
     *  ARM code, at every second in Thumb. */
    private int align(RegisterValue mode) {
        Register thumb = p.getRegister("TMode");
        if (thumb == null) return align;
        RegisterValue v = mode.getRegisterValue(thumb);
        return v.hasValue() && v.getUnsignedValue().signum() != 0 ? align : 4;
    }

    /** Words the instruction reads from behind it: ARM's constants. It may
     *  be in data there: Ghidra has typed one that is an address. */
    private void literals(Instruction in, AddressSet reads) {
        if (!in.getFlowType().isFallthrough()) return;
        for (PcodeOp op : in.getPcode()) {
            Varnode v = op.getNumInputs() == 0 || op.getOpcode() == PcodeOp.STORE ? null : op.getInput(op.getOpcode() == PcodeOp.LOAD ? 1 : 0);
            Address a = v == null ? null : v.isAddress() ? v.getAddress()
                : v.isConstant() && op.getOpcode() == PcodeOp.LOAD ? in.getMinAddress().getNewAddress(v.getOffset()) : null;
            if (a == null || !a.hasSameAddressSpace(in.getMinAddress()) || a.compareTo(in.getMaxAddress()) <= 0) continue;
            Address last = step(a, 3);
            if (last != null && a.subtract(in.getMinAddress()) <= KEPT) reads.add(a, last);
        }
    }

    private boolean neverReturns(Instruction in) {
        if (!in.getFlowType().isCall()) return false;
        for (Address to : in.getFlows()) {
            Function f = p.getFunctionManager().getFunctionAt(to);
            if (f != null && f.hasNoReturn()) return true;
        }
        return false;
    }

    /** ARM code around here is Thumb. */
    public static boolean inThumb(Program p, Address a) {
        return p.getRegister("TMode") != null && on(p, "TMode", a);
    }

    /** The code around `a` is in `mode`: what the instruction before says. */
    private static boolean on(Program p, String mode, Address a) {
        Instruction by = p.getListing().getInstructionBefore(a);
        if (by == null) by = p.getListing().getInstructionAfter(a);
        RegisterValue v = by == null ? null : by.getRegisterValue(p.getRegister(mode));
        return v != null && v.hasValue() && v.getUnsignedValue().signum() != 0;
    }

    /** What lies between functions: zeros, x86's `int3` and NOPs. A word
     *  of them: `cmp r0,#0` begins with two. */
    public static boolean filler(Program p, Address at) {
        try {
            if (p.getLanguage().getInstructionAlignment() > 1) return p.getMemory().getInt(at) == 0;
            byte b = p.getMemory().getByte(at);
            return b == 0 || b == (byte) 0xcc || b == (byte) 0x90;
        } catch (MemoryAccessException e) {
            return true;
        }
    }

    private static boolean zeros(Instruction in) {
        try {
            for (byte b : in.getBytes()) if (b != 0) return false;
            return true;
        } catch (MemoryAccessException e) {
            return true;
        }
    }

    private static Address aligned(Address a, int align) {
        return a == null || a.getOffset() % align == 0 ? a : step(a, align - (int) Long.remainderUnsigned(a.getOffset(), align));
    }

    /** `by` bytes on; null: the address space ends there. */
    public static Address step(Address a, int by) {
        try {
            return a.addNoWrap(by);
        } catch (Exception e) {
            return null;
        }
    }
}
