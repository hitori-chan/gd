package bridge.recover;

import java.util.*;

import ghidra.program.model.address.Address;
import ghidra.program.model.lang.Register;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.pcode.PcodeOp;
import ghidra.program.model.scalar.Scalar;
import ghidra.program.model.symbol.Reference;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

/** Jump tables Ghidra cannot read: arm64e's hardened form (`cmp x16,#N;
 *  csel x16,x16,xzr,ls; ldrsw x16,[x17,x16,lsl #2]; adr x17,base; add
 *  x16,x17,x16; br x16`). */
final class JumpTables {
    private JumpTables() {}

    /** Instructions before a `br` that can compute its table entry. */
    private static final int WINDOW = 12;
    /** Entries past this are not a switch. */
    private static final int MAX_CASES = 4096;

    static int run(Program p, Cases of, TaskMonitor m) throws CancelledException {
        Map<Instruction, List<Address>> found = new LinkedHashMap<>();
        Map<Instruction, Function> owner = new HashMap<>();
        for (Function f : p.getFunctionManager().getFunctions(true)) {
            for (Instruction in : of.computed.of(f, m)) {
                List<Address> cases = hardenedTable(p, f, in);
                // Ghidra may have read one case (the first) and no more.
                if (cases == null || Cases.of(in).containsAll(cases)) continue;
                found.put(in, cases);
                owner.put(in, f);
            }
        }
        for (Map.Entry<Instruction, List<Address>> e : found.entrySet()) {
            Instruction br = e.getKey();
            of.give(owner.get(br), br, e.getValue(), m);
        }
        return found.size();
    }

    /** The case addresses of `br`'s table in arm64e's hardened form, or
     *  null when the code before it is not exactly that. */
    private static List<Address> hardenedTable(Program p, Function f, Instruction br) {
        if (!br.getMnemonicString().equalsIgnoreCase("br")) return null;
        Register target = reg(br, 0, 0);
        List<Instruction> before = new ArrayList<>(); // nearest first
        Instruction cur = br;
        for (int i = 0; i < WINDOW; i++) {
            cur = cur.getPrevious();
            if (cur == null || !f.getBody().contains(cur.getMinAddress()) || cur.getFlowType().isCall()) break;
            before.add(cur);
        }
        if (target == null || before.isEmpty()) return null;
        Instruction add = before.get(0);
        if (!add.getMnemonicString().equalsIgnoreCase("add") || !same(reg(add, 0, 0), target)) return null;
        Register x = reg(add, 1, 0), y = reg(add, 2, 0);
        if (x == null || y == null) return null;
        Instruction base = writer(before, 1, x), load = writer(before, 1, y);
        if (base != null && !base.getMnemonicString().equalsIgnoreCase("adr")) {
            Instruction t = base;
            base = writer(before, 1, y);
            load = t;
        }
        if (base == null || load == null || !base.getMnemonicString().equalsIgnoreCase("adr")
                || !load.getMnemonicString().equalsIgnoreCase("ldrsw")) return null;
        Long baseAt = copied(base);
        Address table = dataRef(load);
        Register index = reg(load, 1, 1);
        if (baseAt == null || table == null || index == null) return null;
        Integer last = bound(before, before.indexOf(load) + 1, index);
        if (last == null || last < 0 || last >= MAX_CASES) return null;
        MemoryBlock code = p.getMemory().getBlock(br.getMinAddress());
        List<Address> out = new ArrayList<>();
        try {
            Address b = br.getMinAddress().getNewAddress(baseAt);
            for (int k = 0; k <= last; k++) {
                Address d = b.add(p.getMemory().getInt(table.add(4L * k)));
                if (!code.contains(d)) return null;
                out.add(d);
            }
        } catch (Exception e) {
            return null;
        }
        return out;
    }

    /** The highest index the code lets through: `cmp xI,#N` then `b.hi`
     *  (or a `csel …,ls` clamp), searched from `from` back. */
    private static Integer bound(List<Instruction> before, int from, Register index) {
        for (int i = from; i < before.size(); i++) {
            Instruction in = before.get(i);
            if (!in.getMnemonicString().equalsIgnoreCase("cmp") || !same(reg(in, 0, 0), index)) continue;
            Object[] k = in.getOpObjects(1);
            if (k.length != 1 || !(k[0] instanceof Scalar s)) return null;
            return (int) s.getUnsignedValue();
        }
        return null;
    }

    /** The latest instruction in `before` from `from` on writing `r`. */
    private static Instruction writer(List<Instruction> before, int from, Register r) {
        for (int i = from; i < before.size(); i++) {
            Instruction in = before.get(i);
            for (Object o : in.getResultObjects()) {
                if (o instanceof Register w && same(w, r)) return in;
            }
        }
        return null;
    }

    /** The constant an `adr` puts in its register. */
    private static Long copied(Instruction in) {
        for (PcodeOp op : in.getPcode()) {
            if (op.getOpcode() == PcodeOp.COPY && op.getInput(0).isConstant()) return op.getInput(0).getOffset();
        }
        return null;
    }

    private static Address dataRef(Instruction in) {
        for (Reference r : in.getReferencesFrom()) {
            if (r.getReferenceType().isData() || r.getReferenceType().isRead()) return r.getToAddress();
        }
        return null;
    }

    /** Operand `op`'s `i`-th register. */
    private static Register reg(Instruction in, int op, int i) {
        if (op >= in.getNumOperands()) return null;
        Object[] o = in.getOpObjects(op);
        int n = 0;
        for (Object x : o) {
            if (x instanceof Register r && n++ == i) return r;
        }
        return null;
    }

    private static boolean same(Register a, Register b) {
        return a != null && b != null && a.getBaseRegister().equals(b.getBaseRegister());
    }
}
