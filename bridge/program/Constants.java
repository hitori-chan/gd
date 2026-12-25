package bridge.program;

import java.util.*;
import java.util.function.Predicate;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressOutOfBoundsException;
import ghidra.program.model.address.AddressSpace;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.lang.Register;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Program;
import ghidra.program.model.pcode.PcodeOp;
import ghidra.program.model.pcode.Varnode;
import ghidra.program.model.scalar.Scalar;
import ghidra.program.model.symbol.Namespace;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.Symbol;
import ghidra.program.model.symbol.SymbolTable;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

/** Where code uses a constant: an operand equal to it, a register it is
 *  built in over a few instructions (`mov x8,#0x490; movk x8,#0x8482,LSL
 *  #16; …`, `lui` + `addi`, `movw` + `movt`), an address made of it
 *  (`adrp` + `add`, or a load at the sum), a constant added to a value in
 *  two steps (`add x8,x0,#0x12000; ldr w0,[x8,#0x345]`), or compared with
 *  one so (PowerPC's `xoris r4,r3,5; cmplwi r4,0x4321`), a switch's case.
 *  Registers' values are followed through the instructions' p-code along
 *  straight-line code, so any architecture. */
public final class Constants {
    private Constants() {}

    /** A constant `size` bytes wide: code may hold it zero- or sign-extended.
     *  With `more`, any address of a range. */
    public record Want(long value, int size, long more) {
        public Want(long value, int size) {
            this(value, size, 0);
        }

        /** Any from `value` to `more` above it. */
        boolean is(long v) {
            return Long.compareUnsigned(v - value, more) <= 0;
        }

        /** An address; a small number is none worth listing. */
        boolean addressable() {
            return Long.compareUnsigned(value, 0x10000) >= 0;
        }
    }

    /** An instruction using the constant: `kind` `operand`, `displacement`,
     *  `built` or `address` (completing it, in `register` when it stays in
     *  one). `first`: the instruction with the rest of an operand. */
    public record Hit(Instruction in, String kind, String register, Instruction first) {
        Hit(Instruction in, String kind, String register) {
            this(in, kind, register, null);
        }
    }

    /** What is known of a register or a temporary: its value, the index of
     *  the instruction that set it, and whether an address went into it.
     *  With `first`, it is the value plus something unknown, added there;
     *  with `flipped`, something unknown with the value's bits flipped. */
    private record Known(long value, long index, boolean address, Instruction first, boolean flipped) {
        Known(long value, long index, boolean address, Instruction first) {
            this(value, index, address, first, false);
        }

        Known(long value, long index, boolean address) {
            this(value, index, address, null);
        }
    }

    /** Instructions whose constant is an address, which Ghidra may show as
     *  a number. */
    private static final Set<String> ADDRESSES = Set.of("adr", "adrp", "auipc");
    /** Instructions a register's value is kept for after its last write. */
    private static final int HORIZON = 16;

    /** The instructions using `w` as one of `kinds`, in address order. */
    public static void find(Program p, Want w, Set<String> kinds, TaskMonitor m, Predicate<Hit> onHit) throws CancelledException {
        boolean operands = kinds.contains("operand") || kinds.contains("displacement");
        boolean follow = kinds.contains("built") || kinds.contains("address") || operands && Math.abs(w.value) > PIECE;
        if (!follow && !operands) return;
        // Where Ghidra has a reference to it (its own analysis sees further).
        Set<Address> refs = w.addressable() && kinds.contains("address") ? referring(p, w) : Set.of();
        Map<Varnode, Known> known = new HashMap<>();
        Instruction prev = null;
        long index = 0;
        for (Instruction in : p.getListing().getInstructions(true)) {
            m.checkCancelled();
            index++;
            if (!known.isEmpty() && (prev == null || !in.getMinAddress().equals(prev.getFallThrough()) || jumpedTo(p, in))) {
                known.clear();
            }
            prev = in;
            boolean constant = false, address = false;
            for (int i = 0; i < in.getNumOperands(); i++) {
                for (Object o : in.getOpObjects(i)) {
                    if (o instanceof Scalar) {
                        constant = true;
                    } else if (o instanceof Address) {
                        address = true;
                    }
                }
            }
            String is = constant ? operand(in, w) : null;
            Hit hit = is != null ? new Hit(in, is, null) : null;
            boolean flows = in.getFlowType().isCall() || in.getFlowType().isJump();
            if (follow && (constant || address || !known.isEmpty())) {
                Hit made = fold(in, known, index, w, refs, (address && !flows) || ADDRESSES.contains(in.getMnemonicString()));
                // An instruction with no constant of its own only passes it on.
                if (hit == null && (constant || address) && !flows) {
                    hit = made != null ? made : refs.contains(in.getMinAddress()) ? new Hit(in, "address", null) : null;
                }
            }
            if (in.getFlowType().isCall()) known.clear();
            if (hit != null && kinds.contains(hit.kind) && !onHit.test(hit)) return;
        }
    }

    private static boolean equals(Scalar s, Want w) {
        return w.is(s.getSignedValue()) || w.is(s.getUnsignedValue());
    }

    /** What `w` is in the operands of `in`: an immediate, or a displacement
     *  (`[x8,#0x10]`, `0x10(sp)`; not an index's scale); null for none of
     *  them. */
    private static String operand(Instruction in, Want w) {
        String found = null;
        for (int i = 0; i < in.getNumOperands(); i++) {
            List<Object> shown = in.getDefaultOperandRepresentationList(i);
            if (shown == null) {
                for (Object o : in.getOpObjects(i)) if (o instanceof Scalar s && equals(s, w)) return "operand";
                continue;
            }
            Long shifted = shifted(in.getDefaultOperandRepresentation(i));
            if (shifted != null) {
                // movk's is a part of what the register holds
                if (w.is(shifted) && !in.getMnemonicString().equals("movk")) return "operand";
                continue;
            }
            int depth = 0;
            for (int k = 0; k < shown.size(); k++) {
                Object o = shown.get(k);
                if (o instanceof Scalar s) {
                    if (!equals(s, w)) continue;
                    boolean before = k + 1 < shown.size() && shown.get(k + 1).toString().startsWith("(");
                    if (depth == 0 && !before) return "operand";
                    found = "displacement";
                } else {
                    for (char c : o.toString().toCharArray()) {
                        if (c == '[' || c == '(') depth++;
                        else if (c == ']' || c == ')') depth--;
                    }
                }
            }
        }
        return found;
    }

    /** An immediate its operand shifts (arm64's `#0x12, LSL #12`), whole. */
    private static Long shifted(String shown) {
        Matcher m = shown.indexOf("LSL") < 0 ? null : SHIFTED.matcher(shown);
        return m == null || !m.matches() ? null : Long.decode(m.group(1)) << Integer.decode(m.group(2));
    }

    private static final Pattern SHIFTED = Pattern.compile("#(0x[0-9a-f]+|\\d+), ?LSL #(0x[0-9a-f]+|\\d+)");

    /** The instructions Ghidra has a data reference to the address `w` from. */
    private static Set<Address> referring(Program p, Want w) {
        Set<Address> out = new HashSet<>();
        try {
            AddressSpace space = p.getAddressFactory().getDefaultAddressSpace();
            AddressSet of = new AddressSet(space.getAddress(w.value), space.getAddress(w.value + w.more));
            for (Address a : p.getReferenceManager().getReferenceDestinationIterator(of, true)) {
                for (Reference r : p.getReferenceManager().getReferencesTo(a)) {
                    if (!r.getReferenceType().isFlow()) out.add(r.getFromAddress());
                }
            }
        } catch (AddressOutOfBoundsException none) {
            // no address of this program
        }
        return out;
    }

    /** A switch's case: its jump, and the case's code. */
    public record Case(Address jump, Address to) {}

    /** The switches with a case for `w`, by the labels Ghidra's switch
     *  analysis makes (`switchD_00101030::caseD_41`); a table's entry for
     *  the default is no case. */
    public static List<Case> cases(Program p, Want w) {
        List<Case> out = new ArrayList<>();
        if (w.value != (int) w.value && w.value != (w.value & 0xffffffffL)) return out; // the labels are 32 bits
        SymbolTable st = p.getSymbolTable();
        for (Symbol s : st.getSymbols("caseD_" + Integer.toHexString((int) w.value))) {
            Namespace at = s.getParentNamespace();
            if (!at.getName().startsWith("switchD_")) continue;
            Address jump = p.getAddressFactory().getAddress(at.getName().substring("switchD_".length()));
            if (jump == null || p.getListing().getInstructionAt(jump) == null
                    || st.getSymbol("default", s.getAddress(), at) != null) continue;
            out.add(new Case(jump, s.getAddress()));
        }
        return out;
    }

    /** Control reaches `in` by a jump (a loop head, a branch target). */
    public static boolean jumpedTo(Program p, Instruction in) {
        for (Reference r : p.getReferenceManager().getReferencesTo(in.getMinAddress())) {
            if (r.getReferenceType().isFlow()) return true;
        }
        return false;
    }

    /** Runs `in`'s p-code over what is known, updating it; the hit when a
     *  register is left holding `w`, or memory at `w` is read or written.
     *  `refs`: where Ghidra has a reference to `w`; `address`: `in` has an
     *  address of its own. */
    private static Hit fold(Instruction in, Map<Varnode, Known> known, long index, Want w, Set<Address> refs, boolean address) {
        known.values().removeIf(v -> index - v.index > HORIZON);
        boolean big = in.getProgram().getLanguage().isBigEndian();
        Map<Varnode, Known> temps = new HashMap<>();
        Set<Varnode> written = new LinkedHashSet<>();
        boolean branches = false; // csel: one of two values, so neither
        boolean accessed = false;
        Instruction first = null;
        for (PcodeOp op : in.getPcode()) {
            Varnode out = op.getOutput();
            int code = op.getOpcode();
            branches |= code == PcodeOp.CBRANCH || code == PcodeOp.BRANCH;
            if (w.addressable() && !in.getFlowType().isJump()) {
                if (code == PcodeOp.LOAD || code == PcodeOp.STORE) {
                    Known at = valueOf(op.getInput(1), known, temps, big);
                    accessed |= at != null && at.first == null && holds(at.value, op.getInput(1).getSize(), w);
                } else {
                    accessed |= out != null && at(out, w);
                    for (Varnode v : op.getInputs()) accessed |= at(v, w);
                }
            }
            if (out == null) continue;
            Known v = eval(op, known, temps, big, index, address);
            if (code == PcodeOp.INT_XOR) {
                Known half = flip(op, known, temps, big, index, in);
                if (half != null) v = half;
            } else if (code == PcodeOp.INT_EQUAL) {
                Instruction flipped = flipped(op, known, temps, big, w);
                if (flipped != null) first = flipped;
            }
            if (code == PcodeOp.INT_ADD || code == PcodeOp.INT_SUB) {
                Known all = sum(op, known, temps, big, index, in);
                // adding -w is subtracting it, or comparing with it
                if (all != null && all.first != in) {
                    if (holds(all.value, out.getSize(), w)) first = all.first;
                    else if (!loads(in) && holds(-all.value & Registers.mask(out.getSize()), out.getSize(), w)) first = all.first;
                } else if (all != null) {
                    v = all;
                }
            }
            if (out.isUnique()) {
                if (v == null) temps.remove(out);
                else temps.put(out, v);
                continue;
            }
            known.keySet().removeIf(k -> k.intersects(out));
            if (v != null && out.isRegister()) known.put(out, v);
            written.add(out);
        }
        if (branches) {
            written.forEach(known::remove);
            return null;
        }
        // What each register holds once the instruction is done (movk
        // masks, then ors: the value in between is not one).
        Hit hit = null;
        for (Varnode out : written) {
            Known v = known.get(out);
            if (v == null || v.first != null || out.getSize() < 2 || !holds(v.value, out.getSize(), w)) continue;
            Register reg = in.getProgram().getLanguage().getRegister(out.getAddress(), out.getSize());
            if (reg != null && !reg.isProgramCounter()) {
                boolean at = (v.address && w.addressable()) || refs.contains(in.getMinAddress());
                hit = new Hit(in, at ? "address" : "built", named(in, reg));
            }
        }
        if (hit == null && accessed) hit = new Hit(in, "address", null);
        return hit == null && first != null ? new Hit(in, loads(in) ? "displacement" : "operand", null, first) : hit;
    }

    private static boolean loads(Instruction in) {
        for (PcodeOp op : in.getPcode()) {
            if (op.getOpcode() == PcodeOp.LOAD || op.getOpcode() == PcodeOp.STORE) return true;
        }
        return false;
    }

    /** What an instruction can add is smaller than this where a constant
     *  takes two: a multiple of it is the first's. */
    private static final long PIECE = 0x1000;
    /** Where PowerPC's instructions cut one. */
    private static final long HALF = 0x10000;

    /** Something unknown and a constant, added or subtracted by `op`: the
     *  first piece of a larger constant (`first` is `in`), or with the
     *  second, all of it. PowerPC adds the lower half first. Null for any
     *  other sum: a pointer that goes on a little with each load is none of
     *  these. */
    private static Known sum(PcodeOp op, Map<Varnode, Known> known, Map<Varnode, Known> temps, boolean big, long index, Instruction in) {
        Known a = valueOf(op.getInput(0), known, temps, big), b = valueOf(op.getInput(1), known, temps, big);
        boolean minus = op.getOpcode() == PcodeOp.INT_SUB;
        if (minus && (b == null || b.first != null)) return null;
        Known part = a != null && a.first == null ? a : b != null && b.first == null ? b : null;
        Known rest = part == a ? b : a;
        if (part == null || part.address || rest != null && (rest.first == null || rest.flipped)) return null;
        int size = op.getOutput().getSize();
        long add = Registers.signed(part.value, op.getInput(0).getSize());
        if (minus) add = -add;
        if (add == 0) return null;
        if (rest == null) return add % PIECE == 0 || Math.abs(add) < HALF ? new Known(add & Registers.mask(size), index, false, in) : null;
        long had = Registers.signed(rest.value, size);
        boolean little = had % PIECE != 0;
        if (add % HALF == 0 && Math.abs(had) < HALF || !little && Math.abs(add) < Long.lowestOneBit(had)) {
            return new Known((had + add) & Registers.mask(size), index, false, rest.first);
        }
        return little && add % PIECE == 0 ? new Known(add & Registers.mask(size), index, false, in) : null;
    }

    /** The upper half of what something unknown is compared with, flipped by
     *  `op` in it: it is equal if the rest is the lower half. */
    private static Known flip(PcodeOp op, Map<Varnode, Known> known, Map<Varnode, Known> temps, boolean big, long index, Instruction in) {
        Known a = valueOf(op.getInput(0), known, temps, big), b = valueOf(op.getInput(1), known, temps, big);
        Known part = a == null ? b : b == null ? a : null;
        return part == null || part.address || part.first != null || part.value == 0 || part.value % HALF != 0 ? null
            : new Known(part.value, index, false, in, true);
    }

    /** `op` compares something whose upper half was flipped with a lower
     *  half, and both are `w`: where it was. */
    private static Instruction flipped(PcodeOp op, Map<Varnode, Known> known, Map<Varnode, Known> temps, boolean big, Want w) {
        Known a = valueOf(op.getInput(0), known, temps, big), b = valueOf(op.getInput(1), known, temps, big);
        Known half = a != null && a.flipped ? a : b, low = half == a ? b : a;
        return half != null && low != null && half.flipped && low.first == null && Long.compareUnsigned(low.value, HALF) < 0
            && holds(half.value | low.value, op.getInput(0).getSize(), w) ? half.first : null;
    }

    /** The register `in` writes as it names it: `w3`, whose instruction
     *  sets all of `x3`. */
    private static String named(Instruction in, Register reg) {
        for (Object o : in.getOpObjects(0)) {
            if (o instanceof Register r && reg.contains(r)) return r.getName();
        }
        return reg.getName();
    }

    /** `v` is the memory at the address `w`. */
    private static boolean at(Varnode v, Want w) {
        return v.isAddress() && w.is(v.getOffset());
    }

    /** The value `op` computes from constants and known values, masked to
     *  its output's size; null when an input is unknown or the operation
     *  is not arithmetic. */
    private static Known eval(PcodeOp op, Map<Varnode, Known> known, Map<Varnode, Known> temps, boolean big, long index, boolean address) {
        int n = op.getNumInputs();
        if (n < 1 || n > 2) return null;
        Known first = valueOf(op.getInput(0), known, temps, big);
        Known second = n == 2 ? valueOf(op.getInput(1), known, temps, big) : null;
        if (first == null || (n == 2 && second == null)) return null;
        if (first.first != null) {
            // still that and something unknown
            int code = op.getOpcode();
            return n == 1 && (code == PcodeOp.COPY || code == PcodeOp.INT_ZEXT) || code == PcodeOp.SUBPIECE && second.value == 0
                ? new Known(first.value & Registers.mask(op.getOutput().getSize()), index, false, first.first, first.flipped) : null;
        }
        if (second != null && second.first != null) return null;
        Long r = Registers.compute(op, first.value, second == null ? 0 : second.value);
        return r == null ? null : new Known(r, index,
            address || first.address || (second != null && second.address));
    }

    /** A constant's value, a temporary's, or a register's when it lies in
     *  one whose value is known (`w8` in `x8`, `eax` in `rax`). */
    private static Known valueOf(Varnode v, Map<Varnode, Known> known, Map<Varnode, Known> temps, boolean big) {
        if (v.isConstant()) return new Known(v.getOffset() & Registers.mask(v.getSize()), 0, false);
        if (v.isUnique()) return temps.get(v);
        if (!v.isRegister()) return null;
        for (Map.Entry<Varnode, Known> e : known.entrySet()) {
            Varnode k = e.getKey();
            if (k.getSpace() != v.getSpace() || v.getOffset() < k.getOffset()
                    || v.getOffset() + v.getSize() > k.getOffset() + k.getSize()) continue;
            long shift = big ? k.getOffset() + k.getSize() - v.getOffset() - v.getSize() : v.getOffset() - k.getOffset();
            Known in = e.getValue();
            return new Known(shift >= 8 ? 0 : (in.value >>> (8 * shift)) & Registers.mask(v.getSize()), in.index, in.address, shift == 0 ? in.first : null, shift == 0 && in.flipped);
        }
        return null;
    }

    /** `width` bytes holding `v` hold `w`, zero- or sign-extended. */
    private static boolean holds(long v, int width, Want w) {
        if (w.more != 0) return w.is(v);
        long n = w.value & Registers.mask(w.size);
        return v == (n & Registers.mask(width)) || v == (Registers.signed(n, w.size) & Registers.mask(width));
    }
}
