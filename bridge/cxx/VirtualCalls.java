package bridge.cxx;

import java.util.*;

import bridge.program.Revision;

import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Listing;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.pcode.PcodeOp;
import ghidra.program.model.pcode.Varnode;
import ghidra.program.model.symbol.Reference;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

/** Virtual call sites: an indirect call or jump through a pointer loaded
 *  from `base + slot` where `base` was itself loaded (the vtable pointer
 *  read from the object): `mov rax,[rdi]; call [rax+0x10]`, or
 *  `ldr x8,[x0]; ldr x8,[x8,#0xa08]; blr x8`. Read from the instructions'
 *  p-code, so any architecture. Virtual calls create no references: this
 *  is how they are found. A call site names a slot, not a class: every
 *  class with a virtual function at that slot (and a C table of function
 *  pointers read the same way) matches, unless the call authenticates the
 *  pointer with a discriminator that names its method (Ptrauth).
 *
 *  A kext's qualified call (`super::free()`, `-fapple-kext`) goes through
 *  the named class's own vtable, whose address the code computes or, for
 *  a class in another image, loads from the GOT: that address is the
 *  vtable's start, two words before its slots. Such a call reaches one
 *  function, that vtable's at the slot. */
public final class VirtualCalls {
    private VirtualCalls() {}

    /** A call site: the indirect call or jump, the slot's offset, the arm64e
     *  discriminator it authenticates the pointer with (null: none), and
     *  for a qualified call the start of the vtable it goes through (null:
     *  none). */
    public record Site(Address at, boolean isCall, long slot, Integer disc, Address vtable) {}

    /** Instructions before an indirect call that can feed it, back to a
     *  call or the function's start: enough for arm64e, whose check of the
     *  authenticated vtable pointer adds seven. */
    private static final int WINDOW = 24;

    /** A program's sites, as of modification `mod`. */
    private record Known(long mod, NavigableMap<Address, Site> sites) {}

    private static final Map<Program, Known> CACHE = Collections.synchronizedMap(new WeakHashMap<>());

    /** Every virtual call site of the program by address, kept while it
     *  doesn't change. */
    public static NavigableMap<Address, Site> of(Program p, Vtables vts, TaskMonitor m) throws CancelledException {
        Known k = CACHE.get(p);
        long mod = Revision.of(p);
        if (k != null && k.mod == mod) return k.sites;
        NavigableMap<Address, Site> out = new TreeMap<>();
        for (Function f : p.getFunctionManager().getFunctions(true)) find(p, vts, f, out, m);
        CACHE.put(p, new Known(mod, out));
        return out;
    }

    /** The virtual call sites of one function. */
    public static Collection<Site> in(Program p, Vtables vts, Function f, TaskMonitor m) throws CancelledException {
        NavigableMap<Address, Site> out = new TreeMap<>();
        find(p, vts, f, out, m);
        return out.values();
    }

    private static void find(Program p, Vtables vts, Function f, Map<Address, Site> out, TaskMonitor m) throws CancelledException {
        for (Instruction in : p.getListing().getInstructions(f.getBody(), true)) {
            m.checkCancelled();
            if (!in.getFlowType().isComputed() || !(in.getFlowType().isCall() || in.getFlowType().isJump())) continue;
            Site s = site(p, vts, f, in);
            if (s != null) out.put(s.at(), s);
        }
    }

    /** `call` as a virtual call, or null. */
    private static Site site(Program p, Vtables vts, Function f, Instruction call) {
        Listing l = p.getListing();
        int w = p.getDefaultPointerSize();
        Deque<Instruction> window = new ArrayDeque<>();
        window.add(call);
        Instruction cur = call;
        for (int i = 0; i < WINDOW; i++) {
            Instruction prev = before(l, f, cur);
            if (prev == null || prev.getFlowType().isCall() || window.contains(prev)) break;
            window.addFirst(prev);
            cur = prev;
        }
        // What each varnode holds: a loaded value (a possible vtable
        // pointer), a loaded value (or a vtable's start) plus a constant, a
        // slot's contents, a constant, or a vtable's start.
        Set<Varnode> loaded = new HashSet<>();
        Map<Varnode, Long> plus = new HashMap<>(), consts = new HashMap<>();
        Map<Varnode, Site> slotOf = new HashMap<>();
        Map<Varnode, Address> tables = new HashMap<>();
        for (Instruction in : window) {
            for (PcodeOp op : in.getPcode()) {
                Varnode out = op.getOutput();
                int oc = op.getOpcode();
                if (oc == PcodeOp.CALLIND || oc == PcodeOp.BRANCHIND) {
                    Site s = slotOf.get(op.getInput(0));
                    if (in == call && s != null) {
                        List<Instruction> before = new ArrayList<>(window);
                        before.remove(before.size() - 1);
                        return new Site(s.at(), s.isCall(), s.slot(), Ptrauth.discriminator(call, before), s.vtable());
                    }
                    continue;
                }
                if (out == null) continue;
                Long off = null, k = null;
                Site slot = null;
                Address table = null;
                boolean isLoaded = false;
                switch (oc) {
                    case PcodeOp.LOAD -> {
                        Varnode a = op.getInput(1);
                        Address t = tables.get(a);
                        long o = plus.getOrDefault(a, 0L);
                        if (t != null && o >= 2L * w) { // a qualified call's vtable
                            if (o % w == 0) slot = through(call, o - 2L * w, t);
                        } else if ((plus.containsKey(a) || loaded.contains(a)) && o >= 0 && o % w == 0) {
                            slot = through(call, o, null);
                        }
                        Long at = constant(a, consts);
                        if (at != null) table = loadedTable(p, vts, at);
                        isLoaded = true;
                    }
                    case PcodeOp.INT_ADD, PcodeOp.INT_SUB -> {
                        Varnode a = op.getInput(0), c = op.getInput(1);
                        // A large slot's offset comes in a register:
                        // `mov x17,#0x750; add x16,x16,x17`.
                        if (oc == PcodeOp.INT_ADD && constant(a, consts) != null && constant(c, consts) == null) {
                            Varnode t = a;
                            a = c;
                            c = t;
                        }
                        Long cv = constant(c, consts);
                        if (cv != null && cv == 0) slot = slotOf.get(a);
                        if (cv != null && (loaded.contains(a) || plus.containsKey(a) || tables.containsKey(a))) {
                            long d = oc == PcodeOp.INT_ADD ? cv : -cv;
                            off = plus.getOrDefault(a, 0L) + signExtend(d, c.getSize());
                            table = tables.get(a);
                        }
                        Long x = constant(a, consts);
                        if (x != null && cv != null && table == null) k = oc == PcodeOp.INT_ADD ? x + cv : x - cv;
                    }
                    case PcodeOp.COPY -> {
                        Varnode a = op.getInput(0);
                        isLoaded = loaded.contains(a);
                        off = plus.get(a);
                        slot = slotOf.get(a);
                        table = tables.get(a);
                        k = constant(a, consts);
                    }
                    case PcodeOp.INT_2COMP -> { // MIPS's mask below, written as -2
                        Long x = constant(op.getInput(0), consts);
                        if (x != null) k = -x;
                    }
                    case PcodeOp.INT_AND -> {
                        // ARM, MIPS and RISC-V clear a target's lowest bit, which picks the instruction set
                        Varnode a = op.getInput(0), c = op.getInput(1);
                        if (constant(a, consts) != null) {
                            Varnode t = a;
                            a = c;
                            c = t;
                        }
                        Long mask = constant(c, consts);
                        if (mask != null && signExtend(mask, c.getSize()) == -2) slot = slotOf.get(a);
                    }
                    default -> {}
                }
                if (k != null && table == null && isTable(p, vts, k)) table = address(p, k);
                loaded.remove(out);
                plus.remove(out);
                slotOf.remove(out);
                consts.remove(out);
                tables.remove(out);
                if (isLoaded) loaded.add(out);
                if (off != null) plus.put(out, off);
                if (slot != null) slotOf.put(out, slot);
                if (k != null) consts.put(out, k);
                if (table != null) tables.put(out, table);
            }
        }
        return null;
    }

    private static Site through(Instruction call, long slot, Address vtable) {
        return new Site(call.getMinAddress(), call.getFlowType().isCall(), slot, null, vtable);
    }

    /** The instruction control reaches `cur` from: the previous one when it
     *  falls through, else the one jump to `cur` (arm64e checks the vtable
     *  pointer it authenticated: `b.eq ok; brk #0xc472; ok:`); null when
     *  there is none or several, or it is outside `f`. */
    private static Instruction before(Listing l, Function f, Instruction cur) {
        Instruction prev = l.getInstructionBefore(cur.getMinAddress());
        if (prev != null && cur.getMinAddress().equals(prev.getFallThrough())) {
            return f.getBody().contains(prev.getMinAddress()) ? prev : null;
        }
        Address from = null;
        for (Reference r : f.getProgram().getReferenceManager().getReferencesTo(cur.getMinAddress())) {
            if (!r.getReferenceType().isFlow() || r.getReferenceType().isCall()) continue;
            if (from != null) return null;
            from = r.getFromAddress();
        }
        Instruction jump = from == null ? null : l.getInstructionAt(from);
        return jump != null && f.getBody().contains(from) ? jump : null;
    }

    private static Long constant(Varnode v, Map<Varnode, Long> consts) {
        return v.isConstant() ? Long.valueOf(v.getOffset()) : consts.get(v);
    }

    private static Address address(Program p, long v) {
        try {
            return p.getAddressFactory().getDefaultAddressSpace().getAddress(v);
        } catch (Exception e) {
            return null;
        }
    }

    /** A vtable starts at `v`: a vtable symbol's address. */
    private static boolean isTable(Program p, Vtables vts, long v) {
        Address a = address(p, v);
        return a != null && (vts.startingAt(a) != null || Mangled.vtableClass(Ptrauth.mangledAt(p, a)) != null);
    }

    /** The word at constant address `at` (the GOT) as a vtable's start: a
     *  vtable symbol's address, or one outside the program; in an object
     *  file, which has no GOT, the imported vtable `at` itself. Not a word
     *  the program leaves unset (an object constructed at run time). */
    private static Address loadedTable(Program p, Vtables vts, long at) {
        Address a = address(p, at);
        MemoryBlock b = a == null ? null : p.getMemory().getBlock(a);
        if (b == null) return null;
        if (!b.isInitialized()) return b.isExternalBlock() && isTable(p, vts, at) ? a : null;
        try {
            long v = p.getDefaultPointerSize() == 8 ? p.getMemory().getLong(a) : p.getMemory().getInt(a) & 0xffffffffL;
            Address t = v == 0 ? null : address(p, v);
            return t != null && (isTable(p, vts, v) || p.getMemory().getBlock(t) == null) ? t : null;
        } catch (Exception e) {
            return null;
        }
    }

    private static long signExtend(long v, int size) {
        return size >= 8 ? v : (v << (64 - 8 * size)) >> (64 - 8 * size);
    }
}
