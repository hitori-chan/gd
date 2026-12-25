package bridge.cxx;

import java.nio.charset.StandardCharsets;
import java.util.*;

import bridge.program.Bytes;
import bridge.program.Names;
import bridge.program.Revision;

import ghidra.app.util.demangler.DemangledObject;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSpace;
import ghidra.program.model.lang.Register;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.Memory;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.pcode.PcodeOp;
import ghidra.program.model.pcode.Varnode;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

/** The class tree of an IOKit image, from its OSMetaClass registrations.
 *  Each libkern class registers its metaclass in a static initializer:
 *  `OSMetaClass::OSMetaClass(&C::gMetaClass, "C", &Base::gMetaClass,
 *  sizeof(C))`, `adrp x0,…; add x0,…; …; mov w3,#size; bl …`. That names
 *  each class's base and its objects' size. A base in another image (a
 *  kernelcache's kext loads its address from the GOT) is named only when
 *  its `gMetaClass` symbol is: an object file's import. The initializers
 *  are the init array's (`__mod_init_func`, `.init_array`), read straight
 *  through with the registers' constants from their p-code. Built on first
 *  use and kept until the program changes. */
public final class Metaclasses {
    /** A class (nested-name components, `11AGXFirmware`), its base's (null:
     *  none, or one in another image the program does not name), the size
     *  of its objects, and whether the base is in another image. */
    public record Registration(String cls, String base, Long size, boolean external) {}

    /** The registrations by class. */
    public final Map<String, Registration> byClass = new HashMap<>();
    private final long mod;

    private static final Map<Program, Metaclasses> CACHE = Collections.synchronizedMap(new WeakHashMap<>());

    /** The program's registrations, read again after any change to it. */
    public static Metaclasses of(Program p, TaskMonitor m) throws CancelledException {
        long mod = Revision.of(p);
        Metaclasses c = CACHE.get(p);
        if (c != null && c.mod == mod) return c;
        c = new Metaclasses(p, m, mod);
        CACHE.put(p, c);
        return c;
    }

    /** The class whose `gMetaClass` `mangled` is, as nested-name components. */
    static String metaclass(String mangled) {
        Mangled.Method m = Mangled.method(mangled);
        return m != null && m.head().equals("_ZN") && m.rest().equals("10gMetaClassE") ? m.cls() : null;
    }

    /** `cls` and its bases, nearest first, up to the first in another image
     *  (when named) or with none. */
    List<String> ancestors(String cls) {
        List<String> out = new ArrayList<>(List.of(cls));
        for (Registration r; (r = byClass.get(out.get(out.size() - 1))) != null && r.base() != null && !out.contains(r.base()); ) {
            out.add(r.base());
        }
        return out;
    }

    /** Nested-name components as C++ (`11AGXFirmware` → `AGXFirmware`). */
    public static String name(Program p, String cls) {
        try {
            DemangledObject d = Names.demangle(p, "_ZN" + cls + "10gMetaClassE");
            if (d != null) {
                String q = Names.qualified(d);
                if (q.endsWith("::gMetaClass")) return q.substring(0, q.length() - "::gMetaClass".length());
            }
        } catch (Exception ignored) {}
        return cls;
    }

    private Metaclasses(Program p, TaskMonitor m, long mod) throws CancelledException {
        this.mod = mod;
        for (Function f : initializers(p)) {
            m.checkCancelled();
            sweep(p, f);
        }
    }

    /** The functions an init array lists. */
    private static Set<Function> initializers(Program p) {
        Set<Function> out = new LinkedHashSet<>();
        Memory mem = p.getMemory();
        int w = p.getDefaultPointerSize();
        AddressSpace space = p.getAddressFactory().getDefaultAddressSpace();
        for (MemoryBlock b : mem.getBlocks()) {
            String n = b.getName();
            if (!b.isInitialized() || !(n.endsWith("__mod_init_func") || n.equals(".init_array"))) continue;
            for (long off = 0; off + w <= b.getSize(); off += w) {
                try {
                    long v = w == 8 ? mem.getLong(b.getStart().add(off)) : mem.getInt(b.getStart().add(off)) & 0xffffffffL;
                    Function f = p.getFunctionManager().getFunctionAt(space.getAddress(v));
                    if (f != null) out.add(f);
                } catch (Exception ignored) {}
            }
        }
        return out;
    }

    /** The word at an address the program leaves unset: an import's (an
     *  object file loads it from the symbol itself). */
    private record Unset(Address at) {}

    /** Instructions an initializer runs straight through, at most. */
    private static final int SWEEP = 8192;

    /** `f`'s instructions from its entry while they fall through (not its
     *  body: Ghidra may end it at a call outside the program), the
     *  registers' values kept across them; at each call, a registration
     *  when its arguments are one. */
    private void sweep(Program p, Function f) {
        Map<Varnode, Object> v = new HashMap<>();
        Instruction in = p.getListing().getInstructionAt(f.getEntryPoint());
        for (int n = 0; in != null && n < SWEEP; n++) {
            if (in.getFlowType().isCall()) {
                registration(p, v);
                v.keySet().removeIf(k -> !kept(p, k)); // a call leaves only the callee-saved registers
            } else {
                for (PcodeOp op : in.getPcode()) step(p, op, v);
            }
            Address next = in.getFallThrough();
            in = next == null ? null : p.getListing().getInstructionAt(next);
        }
    }

    private static boolean kept(Program p, Varnode k) {
        Register r = k.isRegister() ? p.getRegister(k) : null;
        String n = r == null ? "" : r.getBaseRegister().getName();
        return n.matches("x(19|2[0-8])|sp");
    }

    private void registration(Program p, Map<Varnode, Object> v) {
        Address meta = address(p, reg(p, v, "x0"));
        String cls = meta == null ? null : metaclass(Ptrauth.mangledAt(p, meta));
        if (cls == null || byClass.containsKey(cls)) return;
        Address s = address(p, reg(p, v, "x1"));
        String full = name(p, cls), named = s == null ? null : string(p, s);
        if (named == null || !(named.equals(full) || full.endsWith("::" + named))) return;
        String base = null;
        boolean external = false;
        Object b = reg(p, v, "x2");
        Address at = b instanceof Unset u ? u.at() : address(p, b);
        if (at != null) {
            MemoryBlock blk = p.getMemory().getBlock(at);
            base = metaclass(Ptrauth.mangledAt(p, at));
            external = blk == null || blk.isExternalBlock();
        }
        Long size = reg(p, v, "x3") instanceof Long z ? z : null;
        byClass.put(cls, new Registration(cls, base, size, external));
    }

    private static Address address(Program p, Object v) {
        try {
            return v instanceof Long l ? p.getAddressFactory().getDefaultAddressSpace().getAddress(l) : null;
        } catch (Exception e) {
            return null;
        }
    }

    private static Object reg(Program p, Map<Varnode, Object> v, String name) {
        Register r = p.getRegister(name);
        return r == null ? null : value(v, new Varnode(r.getAddress(), r.getMinimumByteSize()));
    }

    private static String string(Program p, Address a) {
        byte[] b = new byte[256];
        try {
            int n = p.getMemory().getBytes(a, b);
            for (int i = 0; i < n; i++) if (b[i] == 0) return new String(b, 0, i, StandardCharsets.UTF_8);
        } catch (Exception ignored) {}
        return null;
    }

    /** A varnode's value: a constant, a register's (a narrower view of a
     *  wider one: `w3` of `x3`), or what the map holds. */
    private static Object value(Map<Varnode, Object> v, Varnode n) {
        if (n.isConstant()) return n.getOffset();
        Object o = v.get(n);
        if (o == null && n.isRegister() && n.getSize() < 8) {
            Object wide = v.get(new Varnode(n.getAddress(), 8));
            if (wide instanceof Long l) o = l & mask(n.getSize());
        }
        return o;
    }

    private static long mask(int size) {
        return size >= 8 ? -1L : (1L << (8 * size)) - 1;
    }

    /** What `op` leaves in its output: a constant from constants, the word
     *  a constant address holds, or nothing known. */
    private static void step(Program p, PcodeOp op, Map<Varnode, Object> v) {
        Varnode out = op.getOutput();
        if (out == null) return;
        Object a = op.getNumInputs() > 0 ? value(v, op.getInput(0)) : null;
        Object b = op.getNumInputs() > 1 ? value(v, op.getInput(1)) : null;
        Object r = null;
        switch (op.getOpcode()) {
            case PcodeOp.COPY, PcodeOp.INT_ZEXT -> r = a;
            case PcodeOp.INT_ADD -> r = a instanceof Long x && b instanceof Long y ? x + y : null;
            case PcodeOp.INT_SUB -> r = a instanceof Long x && b instanceof Long y ? x - y : null;
            case PcodeOp.INT_OR -> r = a instanceof Long x && b instanceof Long y ? x | y : null;
            case PcodeOp.INT_AND -> r = a instanceof Long x && b instanceof Long y ? x & y : null;
            case PcodeOp.INT_LEFT -> r = a instanceof Long x && b instanceof Long y ? x << y : null;
            case PcodeOp.SUBPIECE -> r = a instanceof Long x && b instanceof Long y ? x >>> (8 * y) : null;
            case PcodeOp.LOAD -> {
                Address at = address(p, b);
                if (at != null) r = load(p, at, out.getSize());
            }
            default -> {}
        }
        if (r instanceof Long l) r = l & mask(out.getSize());
        if (r == null) v.remove(out);
        else v.put(out, r);
    }

    private static Object load(Program p, Address at, int size) {
        MemoryBlock blk = p.getMemory().getBlock(at);
        if (blk == null) return null;
        if (!blk.isInitialized()) return new Unset(at);
        byte[] b = new byte[size];
        try {
            return p.getMemory().getBytes(at, b) == size ? Bytes.rd(b, 0, size, p.getLanguage().isBigEndian()) : null;
        } catch (Exception e) {
            return null;
        }
    }
}
