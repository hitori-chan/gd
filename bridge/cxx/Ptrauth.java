package bridge.cxx;

import java.nio.charset.StandardCharsets;
import java.util.*;

import bridge.program.Bytes;
import bridge.program.Names;

import ghidra.app.util.demangler.DemangledObject;
import ghidra.program.model.address.Address;
import ghidra.program.model.lang.Register;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Program;
import ghidra.program.model.pcode.PcodeOp;
import ghidra.program.model.symbol.Symbol;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

/** arm64e's authenticated virtual calls (Apple's C++ ABI, and LLVM's
 *  PAuth ABI): a vtable slot's function pointer is signed with a
 *  discriminator, the hash of the mangled name of the method as first
 *  declared, blended into the slot's address, and the call authenticates
 *  with the same: `movk x17,#0xb2c6,LSL #48; blraa x9,x17` calls
 *  `AGXFirmware::bootFirmware` (`_ZN11AGXFirmware12bootFirmwareEv`) or an
 *  override of it, whatever the class. A slot matches every class with a
 *  method there; the discriminator names the method. */
public final class Ptrauth {
    private Ptrauth() {}

    /** The discriminator `call` (`blraa`, `braa`, `blrab`, `brab`)
     *  authenticates with: the `movk …, LSL #48` that last set its modifier
     *  register among `before` (the instructions leading to it), or null. */
    static Integer discriminator(Instruction call, List<Instruction> before) {
        if (!call.getMnemonicString().toLowerCase(Locale.ROOT).matches("b(lr|r)a[ab]")) return null;
        Object[] mod = call.getNumOperands() == 2 ? call.getOpObjects(1) : new Object[0];
        if (mod.length != 1 || !(mod[0] instanceof Register reg)) return null;
        for (int i = before.size() - 1; i >= 0; i--) {
            Instruction in = before.get(i);
            if (!writes(in, reg)) continue;
            if (!in.getMnemonicString().equalsIgnoreCase("movk")) return null;
            for (PcodeOp op : in.getPcode()) { // x17 &= 0xffffffffffff; x17 |= d << 48
                if (op.getOpcode() != PcodeOp.INT_OR || !op.getInput(1).isConstant()) continue;
                long c = op.getInput(1).getOffset();
                if ((c & 0xffff_ffff_ffffL) == 0) return (int) (c >>> 48);
            }
            return null;
        }
        return null;
    }

    private static boolean writes(Instruction in, Register reg) {
        for (Object o : in.getResultObjects()) {
            if (o instanceof Register r && r.getBaseRegister().equals(reg.getBaseRegister())) return true;
        }
        return false;
    }

    /** Where a method may have been first declared: its name there, the
     *  class (nested-name components; null: another image's), and how many
     *  of that class's slots agree with the class holding the method in
     *  functions of this program (Lineage: the evidence; 0 for a class in
     *  another image, CERTAIN for a registered base without a vtable). */
    record Declaration(String method, String cls, int evidence) {}

    /** A registered base's evidence: its registration says so. */
    static final int CERTAIN = Integer.MAX_VALUE;

    /** The methods `f` may have been first declared as at each of `slots`,
     *  by discriminator (declared). Empty when `f` has no mangled name. */
    static Map<Long, Map<Integer, Declaration>> declarations(Program p, Vtables vts, Function f, Set<Long> slots, TaskMonitor mon)
            throws CancelledException {
        return declarations(p, new Lineage(p, vts, mon), f, slots);
    }

    /** The same, by a lineage made once: it reads every class. */
    static Map<Long, Map<Integer, Declaration>> declarations(Program p, Lineage lin, Function f, Set<Long> slots) {
        Map<Long, Map<Integer, Declaration>> out = new HashMap<>();
        Mangled.Method m = Mangled.method(mangledAt(p, f.getEntryPoint()));
        if (m == null) return out;
        int w = p.getDefaultPointerSize();
        for (long slot : slots) {
            if (slot < 0 || slot % w != 0) continue;
            int i = (int) (slot / w);
            List<Vtables.Vtable> holding = new ArrayList<>();
            for (Vtables.Vtable vt : lin.vtables()) {
                if (i < vt.entries().size() && f.getEntryPoint().equals(vt.entries().get(i).target())) holding.add(vt);
            }
            out.put(slot, declared(lin, m, f.getName(), i, holding));
        }
        return out;
    }

    /** The method `Cls::member` names where no function has that name (pure
     *  virtual in Cls, inherited by it, or in a registered class whose
     *  vtable the compiler left out), as `declarations` gives them: at each
     *  slot where Cls's vtable (without one, a class deriving from it)
     *  holds a method of that name, or a class deriving from Cls holds one
     *  where Cls's slot is open. Every method of that name: an overload's
     *  slot too. Only Cls's declarations and its bases': not a class
     *  deriving from it. Null when Cls is no class here or has no such
     *  method. */
    static Map<Long, Map<Integer, Declaration>> declarations(Program p, Vtables vts, String qualified, TaskMonitor mon)
            throws CancelledException {
        int sep = qualified.lastIndexOf("::");
        if (sep <= 0 || sep + 2 >= qualified.length() || qualified.indexOf('(') >= 0) return null;
        String name = qualified.substring(0, sep), member = qualified.substring(sep + 2);
        Lineage lin = new Lineage(p, vts, mon);
        Vtables.Vtable own = null;
        for (Vtables.Cls c : vts.classes) {
            if (!c.name().equals(name)) continue;
            for (Vtables.Vtable vt : c.vtables()) if (own == null && vt.offset() == 0) own = vt;
        }
        String cls = own != null ? lin.classOf(own) : null;
        for (String r : own != null ? List.<String>of() : lin.regs.byClass.keySet()) {
            if (Metaclasses.name(p, r).equals(name)) cls = r;
        }
        if (cls == null) return null;
        List<String> above = lin.ancestors(cls);
        List<Vtables.Vtable> derived = new ArrayList<>();
        for (Vtables.Vtable vt : lin.vtables()) {
            boolean below = own != null ? lin.evidence(vt, own) >= 0 : lin.ancestors(lin.classOf(vt)).contains(cls);
            if (vt != own && below) derived.add(vt);
        }
        int w = p.getDefaultPointerSize();
        int n = own != null ? own.entries().size() : derived.stream().mapToInt(d -> d.entries().size()).max().orElse(0);
        Map<Long, Map<Integer, Declaration>> out = new TreeMap<>();
        for (int i = 0; i < n; i++) {
            Map<String, List<Vtables.Vtable>> found = new LinkedHashMap<>(); // the method in Cls, by mangled name: who holds it
            Vtables.Entry e = own == null ? null : own.entries().get(i);
            Mangled.Method held = e == null ? null : lin.method(e);
            if (held != null) {
                String m = named(held, member) ? held.renamed(cls) : null;
                if (m != null) found.put(m, List.of(own));
            } else if (e == null || lin.open(e)) {
                for (Vtables.Vtable d : derived) {
                    Mangled.Method dm = i < d.entries().size() ? lin.method(d.entries().get(i)) : null;
                    String m = dm != null && named(dm, member) ? dm.renamed(cls) : null;
                    if (m != null) found.computeIfAbsent(m, k -> new ArrayList<>()).add(own != null ? own : d);
                }
            }
            Map<Integer, Declaration> decl = new HashMap<>();
            for (Map.Entry<String, List<Vtables.Vtable>> f : found.entrySet()) {
                Mangled.Method m = Mangled.method(f.getKey());
                if (m == null) continue;
                for (Map.Entry<Integer, Declaration> d : declared(lin, m, member, i, List.copyOf(new LinkedHashSet<>(f.getValue()))).entrySet()) {
                    Declaration had = decl.get(d.getKey());
                    boolean ours = own != null || d.getValue().cls() == null || above.contains(d.getValue().cls());
                    if (ours && (had == null || had.evidence() < d.getValue().evidence())) decl.put(d.getKey(), d.getValue());
                }
            }
            if (!decl.isEmpty()) out.put((long) i * w, decl);
        }
        return out.isEmpty() ? null : out;
    }

    /** At slot index `i`, the methods `m` (`member` in its class) may have
     *  been first declared as, by discriminator: in each class that could
     *  be a base of one of `holding` (Lineage), its own implementation's
     *  name, or the method's name in that class when its slot is open (an
     *  abstract base); in a registered base whose vtable the compiler left
     *  out; and in another image (Lineage.foreign). */
    private static Map<Integer, Declaration> declared(Lineage lin, Mangled.Method m, String member, int i, List<Vtables.Vtable> holding) {
        Program p = lin.p;
        Map<Integer, Declaration> decl = new HashMap<>();
        for (Vtables.Vtable vt : lin.vtables()) {
            if (i >= vt.entries().size()) continue;
            int evidence = holding.stream().mapToInt(h -> lin.evidence(h, vt)).max().orElse(-1);
            if (evidence < 0) continue;
            Vtables.Entry e = vt.entries().get(i);
            Mangled.Method own = lin.method(e);
            if (own != null && Lineage.sameMethod(p, m, own)) {
                String name = e.target() != null ? Names.qn(p.getFunctionManager().getFunctionAt(e.target())) : e.imported();
                put(decl, own.name(), new Declaration(name, own.cls(), evidence));
            } else if (lin.open(e)) {
                String cls = lin.classOf(vt), mangled = cls == null ? null : m.renamed(cls);
                if (mangled != null) put(decl, mangled, new Declaration(vt.cls() + "::" + memberName(member, vt.cls()), cls, evidence));
            }
        }
        for (Vtables.Vtable vt : holding) {
            for (String b : lin.untabled(lin.classOf(vt))) {
                String n = m.renamed(b);
                if (n != null) put(decl, n, new Declaration(display(p, n), b, CERTAIN));
            }
            for (String n : lin.foreign(m, lin.classOf(vt))) decl.putIfAbsent(hash(n), new Declaration(display(p, n), null, 0));
        }
        return decl;
    }

    /** `d` for `mangled`'s discriminator, unless one there is better attested. */
    private static void put(Map<Integer, Declaration> decl, String mangled, Declaration d) {
        Declaration had = decl.get(hash(mangled));
        if (had == null || had.evidence() < d.evidence()) decl.put(hash(mangled), d);
    }

    /** `m`'s own name is `member` (`bootFirmware`; `~Foo`: a destructor). */
    private static boolean named(Mangled.Method m, String member) {
        String own = m.own();
        if (member.startsWith("~")) return own.matches("D[0-2]");
        int i = 0;
        while (i < own.length() && Character.isDigit(own.charAt(i))) i++;
        return i > 0 && own.substring(i).equals(member);
    }

    /** A mangled name as names print (`IOService::start`). */
    private static String display(Program p, String mangled) {
        try {
            DemangledObject d = Names.demangle(p, mangled);
            if (d != null) return Names.qualified(d);
        } catch (Exception ignored) {}
        return mangled;
    }

    /** A method's name as a member of `cls`: a destructor takes the class's. */
    private static String memberName(String name, String cls) {
        if (!name.startsWith("~")) return name;
        int i = cls.lastIndexOf("::");
        return "~" + (i < 0 ? cls : cls.substring(i + 2));
    }

    /** Of `sites`, those that may call `target`, whose declarations `decl`
     *  gives. At a slot where some site's discriminator names one of them,
     *  the best attested one named (several: a class shaped like a base
     *  that is not one) is the method's, and a site with another
     *  discriminator calls another method (the same slot of an unrelated
     *  class). At a slot where none does, the method may have been
     *  declared in another image, and every site stays. What was left out
     *  or kept so goes to `notes`. */
    static List<VirtualCalls.Site> calling(List<VirtualCalls.Site> sites, Map<Long, Map<Integer, Declaration>> decl, String target, List<String> notes) {
        Map<Long, Integer> best = new HashMap<>(), unnamed = new TreeMap<>();
        for (VirtualCalls.Site s : sites) {
            Declaration d = s.disc() == null ? null : decl.getOrDefault(s.slot(), Map.of()).get(s.disc());
            if (d != null) best.merge(s.slot(), d.evidence(), Math::max);
            else if (s.disc() != null) unnamed.merge(s.slot(), 1, Integer::sum);
        }
        List<VirtualCalls.Site> out = new ArrayList<>();
        for (VirtualCalls.Site s : sites) {
            Declaration d = s.disc() == null ? null : decl.getOrDefault(s.slot(), Map.of()).get(s.disc());
            if (s.disc() == null || !best.containsKey(s.slot()) || (d != null && d.evidence() == best.get(s.slot()))) out.add(s);
        }
        if (out.size() < sites.size()) {
            int n = sites.size() - out.size();
            notes.add(n == 1 ? "1 call through the same slot left out: its PAC discriminator names another method"
                : n + " calls through the same slot left out: their PAC discriminator names another method");
        }
        for (Map.Entry<Long, Integer> u : unnamed.entrySet()) {
            Set<Integer> d = decl.getOrDefault(u.getKey(), Map.of()).keySet();
            if (best.containsKey(u.getKey()) || d.isEmpty()) continue;
            notes.add("no call through slot " + Bytes.hex(u.getKey()) + " has a discriminator of " + target + " ("
                + String.join(", ", d.stream().sorted().limit(3).map(Bytes::hex).toList()) + (d.size() > 3 ? ", …" : "")
                + "): " + (u.getValue() == 1 ? "the call there goes" : "the " + u.getValue() + " calls there go")
                + " to other methods, unless it was first declared in another image");
        }
        return out;
    }

    /** The mangled name at `a`: the primary symbol's when it was not
     *  demangled, else the original kept beside it; null if none. */
    public static String mangledAt(Program p, Address a) {
        Symbol s = p.getSymbolTable().getPrimarySymbol(a);
        if (s != null && Names.looksMangled(s.getName())) return s.getName();
        return Names.mangledAlias(p, a);
    }

    /** `ptrauth_string_discriminator(name)`: SipHash-2-4 of the name under
     *  LLVM's fixed key, reduced to 1…0xffff. */
    public static int hash(String name) {
        byte[] b = name.getBytes(StandardCharsets.UTF_8);
        long k0 = 0x794a1079ebc9d4b5L, k1 = 0xd48187421b8bec6fL;
        long[] v = {k0 ^ 0x736f6d6570736575L, k1 ^ 0x646f72616e646f6dL, k0 ^ 0x6c7967656e657261L, k1 ^ 0x7465646279746573L};
        int end = b.length - b.length % 8;
        for (int i = 0; i < end; i += 8) {
            long m = 0;
            for (int j = 7; j >= 0; j--) m = (m << 8) | (b[i + j] & 0xff);
            v[3] ^= m;
            round(v);
            round(v);
            v[0] ^= m;
        }
        long last = (long) (b.length & 0xff) << 56;
        for (int j = 0; j < b.length - end; j++) last |= (long) (b[end + j] & 0xff) << (8 * j);
        v[3] ^= last;
        round(v);
        round(v);
        v[0] ^= last;
        v[2] ^= 0xff;
        for (int i = 0; i < 4; i++) round(v);
        return (int) Long.remainderUnsigned(v[0] ^ v[1] ^ v[2] ^ v[3], 0xffff) + 1;
    }

    private static void round(long[] v) {
        v[0] += v[1]; v[1] = Long.rotateLeft(v[1], 13); v[1] ^= v[0]; v[0] = Long.rotateLeft(v[0], 32);
        v[2] += v[3]; v[3] = Long.rotateLeft(v[3], 16); v[3] ^= v[2];
        v[0] += v[3]; v[3] = Long.rotateLeft(v[3], 21); v[3] ^= v[0];
        v[2] += v[1]; v[1] = Long.rotateLeft(v[1], 17); v[1] ^= v[2]; v[2] = Long.rotateLeft(v[2], 32);
    }
}
