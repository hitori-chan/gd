package bridge.program;

import java.util.HashMap;
import java.util.LinkedHashSet;
import java.util.Map;
import java.util.Set;

import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSpace;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.MemoryAccessException;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.pcode.PcodeOp;
import ghidra.program.model.pcode.Varnode;

/** What the registers hold along a stretch of straight-line code, as far as
 *  constants and the program's own read-only data say: its p-code, run. */
public final class Registers {
    private final Program p;
    private final boolean big;
    private final Map<Varnode, Long> known;

    public Registers(Program p) {
        this(p, new HashMap<>());
    }

    private Registers(Program p, Map<Varnode, Long> known) {
        this.p = p;
        this.known = known;
        big = p.getLanguage().isBigEndian();
    }

    public Registers copy() {
        return new Registers(p, new HashMap<>(known));
    }

    public void set(Varnode register, long value) {
        put(known, register, value & mask(register.getSize()));
    }

    /** Runs `in`. Where it jumps to by a computed address, that; else null. */
    public Long run(Instruction in) {
        Map<Varnode, Long> temps = new HashMap<>();
        Set<Varnode> written = new LinkedHashSet<>();
        boolean either = false; // cmov, csel: one of two values, so neither
        for (PcodeOp op : in.getPcode()) {
            int code = op.getOpcode();
            if (code == PcodeOp.BRANCHIND) return value(op.getInput(0), temps);
            either |= code == PcodeOp.CBRANCH || code == PcodeOp.BRANCH;
            Varnode out = op.getOutput();
            if (out == null) continue;
            Long v = !reads(p, op) ? compute(op, temps) : inCode(op) ? load(value(op.getInput(1), temps), out.getSize()) : null;
            put(out.isUnique() ? temps : known, out, v);
            if (!out.isUnique()) written.add(out);
        }
        if (either) written.forEach(w -> put(known, w, null));
        return null;
    }

    /** Whether `in` jumps on its condition; null where that isn't known. */
    public Boolean taken(Instruction in) {
        Map<Varnode, Long> temps = new HashMap<>();
        for (PcodeOp op : in.getPcode()) {
            if (op.getOpcode() == PcodeOp.CBRANCH) {
                Long v = value(op.getInput(1), temps);
                return v == null ? null : v != 0;
            }
            if (op.getOutput() == null || !op.getOutput().isUnique()) return null;
            put(temps, op.getOutput(), compute(op, temps));
        }
        return null;
    }

    /** The registers whose values `in` needs and nothing says. */
    public Set<Varnode> unknown(Instruction in) {
        Set<Varnode> out = new LinkedHashSet<>(), written = new LinkedHashSet<>();
        for (PcodeOp op : in.getPcode()) {
            for (Varnode v : op.getInputs()) {
                if (v.isRegister() && value(v, Map.of()) == null && written.stream().noneMatch(w -> w.intersects(v))) out.add(v);
            }
            if (op.getOutput() != null && op.getOutput().isRegister()) written.add(op.getOutput());
        }
        return out;
    }

    /** A read of `size` bytes at `at`. */
    public record Load(long at, int size) {}

    /** `op` reads memory. Ghidra writes some masks (PowerPC's `rldic`) as a
     *  load from the space of constants: the number itself. */
    public static boolean reads(Program p, PcodeOp op) {
        return op.getOpcode() == PcodeOp.LOAD && !number(p, op);
    }

    private static boolean number(Program p, PcodeOp op) {
        AddressSpace from = space(p, op);
        return from != null && from.isConstantSpace();
    }

    /** What a LOAD or STORE goes to. */
    private static AddressSpace space(Program p, PcodeOp op) {
        return p.getAddressFactory().getAddressSpace((int) op.getInput(0).getOffset());
    }

    /** `op` loads from the space the program is in or stores there, and
     *  not in one a processor keeps its data apart in (8051, AVR). */
    private boolean inCode(PcodeOp op) {
        return code().equals(space(p, op));
    }

    private AddressSpace code() {
        return p.getAddressFactory().getDefaultAddressSpace();
    }

    /** What `in` loads first, with what is known; null for nothing, or
     *  where that isn't known. */
    public Load loads(Instruction in) {
        Registers r = copy();
        Map<Varnode, Long> temps = new HashMap<>();
        for (PcodeOp op : in.getPcode()) {
            if (reads(p, op)) {
                Long at = inCode(op) ? r.value(op.getInput(1), temps) : null;
                return at == null ? null : new Load(at, op.getOutput().getSize());
            }
            if (op.getOutput() != null) put(op.getOutput().isUnique() ? temps : r.known, op.getOutput(), r.compute(op, temps));
        }
        return null;
    }

    /** Where `in` stores, with what is known; null for nothing, or where
     *  that isn't known. */
    public Long stores(Instruction in) {
        Registers r = copy();
        Map<Varnode, Long> temps = new HashMap<>();
        for (PcodeOp op : in.getPcode()) {
            Varnode out = op.getOutput();
            if (op.getOpcode() == PcodeOp.STORE) return inCode(op) ? r.value(op.getInput(1), temps) : null;
            if (out == null) continue;
            if (out.isAddress()) return out.getAddress().getAddressSpace().equals(code()) ? out.getOffset() : null;
            put(out.isUnique() ? temps : r.known, out, r.compute(op, temps));
        }
        return null;
    }

    private Long load(Long at, int size) {
        if (at == null || size > 8) return null;
        try {
            Address a = p.getAddressFactory().getDefaultAddressSpace().getAddress(at);
            MemoryBlock b = p.getMemory().getBlock(a);
            if (b == null || !b.isInitialized() || b.isWrite() && !b.getName().startsWith(".data.rel.ro")) return null;
            long v = 0;
            for (int i = 0; i < size; i++) v |= (p.getMemory().getByte(a.add(i)) & 0xffL) << 8 * (big ? size - 1 - i : i);
            return v;
        } catch (MemoryAccessException | RuntimeException e) {
            return null; // no such address
        }
    }

    private static void put(Map<Varnode, Long> to, Varnode out, Long v) {
        to.keySet().removeIf(k -> k.intersects(out));
        if (v != null) to.put(out, v);
    }

    /** A constant's value, or what a register or a temporary holds, also as
     *  a part of a wider one (`w8` in `x8`). */
    private Long value(Varnode v, Map<Varnode, Long> temps) {
        if (v.isConstant()) return v.getOffset() & mask(v.getSize());
        for (Map.Entry<Varnode, Long> e : (v.isUnique() ? temps : known).entrySet()) {
            Varnode k = e.getKey();
            if (k.getSpace() != v.getSpace() || v.getOffset() < k.getOffset()
                    || v.getOffset() + v.getSize() > k.getOffset() + k.getSize()) continue;
            long shift = big ? k.getOffset() + k.getSize() - v.getOffset() - v.getSize() : v.getOffset() - k.getOffset();
            return shift >= 8 ? 0 : e.getValue() >>> 8 * shift & mask(v.getSize());
        }
        return null;
    }

    private Long compute(PcodeOp op, Map<Varnode, Long> temps) {
        int n = op.getNumInputs();
        if (n < 1 || n > 2) return null;
        if (op.getOpcode() == PcodeOp.LOAD) return number(p, op) ? value(op.getInput(1), temps) : null;
        if (op.getOpcode() == PcodeOp.INT_XOR && op.getInput(0).equals(op.getInput(1))) return 0L; // x86's `xor eax,eax`
        Long a = value(op.getInput(0), temps), b = n == 2 ? value(op.getInput(1), temps) : Long.valueOf(0);
        return a == null || b == null ? null : compute(op, a, b);
    }

    /** What `op` makes of `a` and `b`, as wide as its output; null when it
     *  isn't arithmetic. */
    public static Long compute(PcodeOp op, long a, long b) {
        int size = op.getInput(0).getSize();
        Long r = switch (op.getOpcode()) {
            case PcodeOp.COPY, PcodeOp.INT_ZEXT -> a;
            case PcodeOp.INT_SEXT -> signed(a, size);
            case PcodeOp.INT_ADD -> a + b;
            case PcodeOp.INT_SUB -> a - b;
            case PcodeOp.INT_MULT -> a * b;
            case PcodeOp.INT_OR -> a | b;
            case PcodeOp.INT_XOR -> a ^ b;
            case PcodeOp.INT_AND -> a & b;
            case PcodeOp.INT_LEFT -> b < 0 || b >= 64 ? 0 : a << b;
            case PcodeOp.INT_RIGHT -> b < 0 || b >= 64 ? 0 : a >>> b;
            case PcodeOp.INT_SRIGHT -> signed(a, size) >> (b < 0 || b >= 64 ? 63 : b);
            case PcodeOp.INT_NEGATE -> ~a;
            case PcodeOp.INT_2COMP -> -a;
            case PcodeOp.SUBPIECE -> b < 0 || b >= 8 ? 0 : a >>> (8 * b);
            case PcodeOp.INT_EQUAL -> a == b ? 1L : 0L;
            case PcodeOp.INT_NOTEQUAL -> a != b ? 1L : 0L;
            case PcodeOp.INT_LESS -> Long.compareUnsigned(a, b) < 0 ? 1L : 0L;
            case PcodeOp.INT_LESSEQUAL -> Long.compareUnsigned(a, b) <= 0 ? 1L : 0L;
            case PcodeOp.INT_SLESS -> signed(a, size) < signed(b, size) ? 1L : 0L;
            case PcodeOp.INT_SLESSEQUAL -> signed(a, size) <= signed(b, size) ? 1L : 0L;
            case PcodeOp.BOOL_NEGATE -> a ^ 1;
            case PcodeOp.BOOL_AND -> a & b;
            case PcodeOp.BOOL_OR -> a | b;
            case PcodeOp.BOOL_XOR -> a ^ b;
            case PcodeOp.PIECE -> (a << (8 * op.getInput(1).getSize())) | b;
            default -> null;
        };
        return r == null ? null : r & mask(op.getOutput().getSize());
    }

    static long mask(int size) {
        return size >= 8 ? -1L : (1L << (8 * size)) - 1;
    }

    public static long signed(long v, int size) {
        return size >= 8 ? v : (v << (64 - 8 * size)) >> (64 - 8 * size);
    }
}
