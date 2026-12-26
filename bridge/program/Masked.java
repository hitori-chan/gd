package bridge.program;

import java.util.*;

import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressOutOfBoundsException;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.address.AddressSpace;
import ghidra.program.model.lang.InstructionPrototype;
import ghidra.program.model.lang.Register;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.MemoryAccessException;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.scalar.Scalar;
import ghidra.program.model.symbol.Reference;

/** Instructions as another build of the same code has them: each one hashed
 *  with what a link places masked. An address in an operand is; so is a
 *  number that is an address (`push 0x8049000`), and the half of one built
 *  over two instructions (`adrp x8,…; ldr x0,[x8,#0x18]`: the 0x18), found
 *  by following the register the first half is in through the code as it
 *  lies, so that the same code gives the same hashes whatever analysis made
 *  of it, or by the reference analysis put there. 32-bit x86 code that runs
 *  anywhere has them from the GOT (`call; pop ebx; add ebx,…; lea
 *  eax,[ebx-0x12c0]`), found the same way. */
public final class Masked {
    /** An instruction's hashes: `exact`, all of it but addresses; `loose`,
     *  without the number it moves into a register or memory either;
     *  `shape`, its mnemonic and its operands' kinds. */
    public record Code(int exact, int loose, int shape) {}

    /** What one encoding is: its hashes, the same with its number taken for
     *  the low half of an address (`low`), the numbers that could be
     *  (`lows`) and the registers holding the high half then (`bases`), the
     *  registers it writes, and whether it makes a high half itself. */
    private record Form(Code code, Code low, long[] lows, Register[] bases, Register[] writes, boolean high) {}

    private record Key(InstructionPrototype proto, long a, long b, boolean relocated) {}

    /** Mnemonics putting the high half of an address in a register: its
     *  distance from the code; or the half itself, that many bits up, as
     *  they do a plain number's. */
    private static final Set<String> HIGH = Set.of("adrp", "auipc", "pcalau12i");
    private static final Map<String, Integer> HALF = Map.of("lui", 16, "lis", 16, "sethi", 10);
    /** A number from beside the code is used within so many instructions. */
    private static final int USED = 16;

    private final Program p;
    private final AddressSpace space;
    /** Numbers in the code can be addresses: not in a 64-bit binary that
     *  loads anywhere, but for one linked high. */
    private final boolean absolute;
    /** The processor builds addresses in halves. */
    private final boolean halves;
    private final boolean arm, riscv;
    /** 32-bit x86, whose code that runs anywhere asks a call where it is. */
    private final boolean got;
    /** What relocations write, where the code alone can't tell: a number
     *  there that is an address of the program was written by one. */
    private final AddressSet relocated;
    private final Map<Key, Form> forms = new HashMap<>();
    /** The registers holding a high half, or the GOT's address, in the
     *  function being read. */
    private final Set<Register> highs = new HashSet<>();
    /** Those holding the address of the code itself (x86). */
    private final Set<Register> heres = new HashSet<>();
    /** The instruction before calls this address (x86). */
    private Address called;

    public Masked(Program p) {
        this.p = p;
        space = p.getAddressFactory().getDefaultAddressSpace();
        absolute = p.getDefaultPointerSize() < 8 || Elf.isExec(p, p.getLanguage().isBigEndian());
        String cpu = p.getLanguage().getProcessor().toString();
        boolean x86 = cpu.equalsIgnoreCase("x86");
        got = x86 && p.getDefaultPointerSize() == 4;
        // 32-bit ARM's come whole, from beside the code
        arm = cpu.equalsIgnoreCase("ARM");
        halves = !x86 && !arm;
        riscv = cpu.equalsIgnoreCase("RISCV");
        relocated = x86 && !absolute ? Patches.relocated(p.getRelocationTable().getRelocations()) : new AddressSet();
    }

    /** Another function starts. */
    public void start() {
        highs.clear();
        heres.clear();
        called = null;
    }

    /** `in`, the next instruction of the function; `refs`: its references
     *  (null: none). */
    public Code next(Instruction in, byte[] bytes, Reference[] refs) {
        boolean moved = !relocated.isEmpty() && relocated.intersects(in.getMinAddress(), in.getMaxAddress());
        Form f = forms.computeIfAbsent(key(in, bytes, moved), k -> form(in, moved));
        if (got) return got(in, f);
        if (arm) return literal(in, f.code);
        boolean low = false;
        for (Register b : f.bases) low |= highs.contains(b);
        for (int i = 0; !low && halves && f.bases.length > 0 && refs != null && i < refs.length; i++) {
            if (refs[i].getToAddress().isMemoryAddress()) low = completes(refs[i].getToAddress().getOffset(), f.lows);
        }
        for (Register w : f.writes) {
            highs.remove(w);
            if (f.high) highs.add(w);
        }
        return low ? f.low : f.code;
    }

    /** `code` of an ARM instruction, with the number it loads from beside
     *  the code (`ldr r0,=0x12345678`). An address there is none, nor what
     *  makes one with the `pc` or another register. */
    private Code literal(Instruction in, Code code) {
        Register r = in.getMnemonicString().startsWith("ldr") && in.getNumOperands() == 2 ? in.getRegister(0) : null;
        Address at = r == null ? null : in.getAddress(1);
        MemoryBlock b = at == null ? null : p.getMemory().getBlock(at);
        if (b == null || !b.isExecute() || p.getReferenceManager().hasReferencesFrom(at) || p.getRelocationTable().hasRelocation(at)) return code;
        Instruction next = in.getNext();
        for (int i = 0; i < USED && next != null; i++, next = next.getNext()) {
            boolean uses = Arrays.asList(next.getInputObjects()).contains(r), sets = Arrays.asList(next.getResultObjects()).contains(r);
            if (uses) {
                for (int o = 0; o < next.getNumOperands(); o++) {
                    List<Object> parts = Arrays.asList(next.getOpObjects(o));
                    if (parts.contains(r) && parts.stream().filter(x -> x instanceof Register).count() > 1) return code;
                    if (parts.stream().anyMatch(x -> x instanceof Register y && y.getName().equals("pc"))) return code;
                }
            }
            if (sets) break;
        }
        try {
            int v = p.getMemory().getInt(at);
            if (isAddress(new Scalar(32, v, false), false)) return code;
            return new Code(code.exact * 31 + v, code.loose, code.shape);
        } catch (MemoryAccessException e) {
            return code;
        }
    }

    /** `next` of 32-bit x86: a number added to the address of the code
     *  (which gives the GOT's), or to the GOT's, is a part of an address. */
    private Code got(Instruction in, Form f) {
        String mnemonic = in.getMnemonicString();
        Register r = in.getNumOperands() > 0 ? in.getRegister(0) : null;
        boolean add = mnemonic.equals("ADD") && r != null && heres.contains(r), low = add;
        for (Register b : f.bases) low |= highs.contains(b);
        if (mnemonic.equals("CALL")) { // to the next instruction, it is a jump for Ghidra
            called = in.getFlows().length == 1 ? in.getFlows()[0] : null;
            for (String s : List.of("EAX", "ECX", "EDX")) {
                highs.remove(p.getRegister(s));
                heres.remove(p.getRegister(s));
            }
            Register here = thunk(called);
            if (here != null) heres.add(here);
        } else if (mnemonic.equals("POP")) {
            // the caller's register back: what follows is reached from before it
            if (r != null && in.getMinAddress().equals(called)) heres.add(r);
        } else {
            Register from = mnemonic.equals("MOV") && in.getNumOperands() == 2 ? in.getRegister(1) : null;
            boolean copy = from != null && highs.contains(from);
            for (Register w : f.writes) {
                highs.remove(w);
                heres.remove(w);
            }
            if (add || copy && r != null) highs.add(r);
        }
        return low ? f.low : f.code;
    }

    /** The register `to` gives its caller's address in (`mov ebx,[esp]; ret`). */
    private Register thunk(Address to) {
        Instruction in = to == null ? null : p.getListing().getInstructionAt(to), ret = in == null ? null : in.getNext();
        if (ret == null || !in.getMnemonicString().equals("MOV") || !ret.getMnemonicString().equals("RET")) return null;
        List<Object> from = in.getDefaultOperandRepresentationList(1);
        long regs = from.stream().filter(o -> o instanceof Register).count(), numbers = from.stream().filter(o -> o instanceof Scalar).count();
        return regs == 1 && numbers == 0 && from.contains(p.getRegister("ESP")) ? in.getRegister(0) : null;
    }

    /** One of `lows` is the low half of `to`: the rest is a whole page. A
     *  0 says nothing: a pointer read elsewhere may be a page's start. */
    private static boolean completes(long to, long[] lows) {
        for (long l : lows) if (l != 0 && ((to - l) & 0xfff) == 0) return true;
        return false;
    }

    private static Key key(Instruction in, byte[] b, boolean relocated) {
        long lo = 0, hi = 0;
        for (int i = 0; i < b.length; i++) {
            if (i < 8) lo |= (b[i] & 0xffL) << (8 * i);
            else hi = hi * 257 + (b[i] & 0xff) + 1;
        }
        return new Key(in.getPrototype(), lo, hi, relocated);
    }

    private Form form(Instruction in, boolean relocated) {
        String mnemonic = in.getMnemonicString().toLowerCase(Locale.ROOT);
        int n = in.getNumOperands();
        StringBuilder exact = new StringBuilder(mnemonic), loose = new StringBuilder(mnemonic), shape = new StringBuilder(mnemonic),
            low = new StringBuilder(mnemonic).append('~'), lowShape = new StringBuilder(low);
        // RISC-V's short form, and one in MIPS's delay slot (`c.li`, `_li`), do the same
        String does = mnemonic.replaceFirst("^(_|c\\.)", "");
        // a discriminator (`movk x17,#0xb2c6,LSL #48`) names the method called: no mere number
        // (x86 moves a number into memory with no register between)
        boolean moves = (does.startsWith("mov") || does.equals("li") || HALF.containsKey(does)) && !(does.equals("movk") && holds(in, 48));
        // x86-64's `lea rax,[rip+…]` has the address as a number, with no register beside it
        boolean lea = does.equals("lea");
        boolean high = HIGH.contains(does) || (HALF.containsKey(does) && half(in, HALF.get(does)));
        boolean placed = high || does.equals("adr"), sums = does.startsWith("add") || does.startsWith("daddi") || does.equals("ori")
            || (riscv && does.equals("jalr"));
        List<Register> bases = new ArrayList<>();
        List<Long> lows = new ArrayList<>();
        for (int i = 0; i < n; i++) {
            List<Object> parts = in.getDefaultOperandRepresentationList(i);
            if (parts == null) parts = List.of(in.getOpObjects(i));
            boolean memory = false, number = false;
            List<Register> regs = new ArrayList<>();
            List<Long> numbers = new ArrayList<>();
            for (Object o : parts) {
                if (o instanceof Register r) regs.add(r.getBaseRegister());
                else if (o instanceof Scalar s) numbers.add(s.getSignedValue());
                else if (!(o instanceof Address)) memory |= o.toString().indexOf('[') >= 0 || o.toString().indexOf('(') >= 0;
            }
            boolean moved = moves && i > 0 && !memory && regs.isEmpty();
            // the operand whose number may be a part of an address
            boolean part = memory ? got ? !regs.isEmpty() && !numbers.isEmpty() : regs.size() == 1 && numbers.size() <= 1 : sums && i > 0;
            // RISC-V's `ld a1,0x290(a1)` is `ld a1,0x290,a1` here, and `jr 0x40(t1)` is `jr 0x40,t1`
            Register base = riscv && i == n - 2 && regs.isEmpty() ? in.getRegister(i + 1) : null;
            part |= base != null;
            boolean scale = false; // `ecx*0x4`
            for (StringBuilder b : List.of(exact, loose, shape, low, lowShape)) b.append('|');
            for (Object o : parts) {
                if (o instanceof Register r) {
                    exact.append(r.getName()).append(' ');
                    loose.append(r.getName()).append(' ');
                    low.append(r.getName()).append(' ');
                    shape.append('r').append(r.getBitLength());
                    lowShape.append('r').append(r.getBitLength());
                } else if (o instanceof Address || (o instanceof Scalar s && (placed || (lea && regs.isEmpty()) || isAddress(s, relocated)))) {
                    for (StringBuilder b : List.of(exact, loose, shape)) b.append('@');
                } else if (o instanceof Scalar s) {
                    number = true;
                    String v = Long.toHexString(s.getSignedValue());
                    exact.append('#').append(v);
                    if (!part || scale) low.append('#').append(v);
                    loose.append('#').append(moved ? "" : v);
                    shape.append('#');
                } else {
                    exact.append(o);
                    loose.append(o);
                    shape.append(o);
                }
                scale = o.toString().endsWith("*");
            }
            if (part) {
                if (got && !memory && in.getRegister(0) != null) base = in.getRegister(0);
                bases.addAll(base != null ? List.of(base.getBaseRegister()) : regs);
                if (number || memory) lows.addAll(numbers.isEmpty() ? List.of(0L) : numbers);
            }
        }
        boolean lowable = (halves || got) && !lows.isEmpty() && !bases.isEmpty();
        Code code = new Code(hash(exact), hash(loose), hash(shape));
        return new Form(code, lowable ? new Code(hash(low), hash(low), hash(lowShape)) : code,
            lows.stream().mapToLong(Long::longValue).toArray(), lowable ? bases.toArray(Register[]::new) : new Register[0],
            halves || got ? writes(in) : new Register[0], high);
    }

    /** The number `in` moves up by `bits` is an address's: the program has
     *  something there, as far as the low half reaches. */
    private boolean half(Instruction in, int bits) {
        Object[] from = in.getOpObjects(1);
        Register to = in.getRegister(0);
        // MIPS code that runs anywhere makes `gp` of its distance
        if (from.length != 1 || !(from[0] instanceof Scalar s) || (to != null && to.getName().equals("gp"))) return true;
        long v = (int) (s.getUnsignedValue() << (riscv ? 12 : bits));
        if (p.getDefaultPointerSize() < 8) v &= 0xffffffffL;
        try {
            Address at = space.getAddress(v);
            for (MemoryBlock b : p.getMemory().getBlocks()) {
                if (b.getStart().getAddressSpace() == space && b.getStart().subtract(at) <= 0xffff && at.subtract(b.getEnd()) <= 0x8000) return true;
            }
        } catch (AddressOutOfBoundsException e) {
            return false;
        }
        return false;
    }

    private static boolean holds(Instruction in, long number) {
        for (int i = 0; i < in.getNumOperands(); i++) {
            for (Object o : in.getOpObjects(i)) if (o instanceof Scalar s && s.getUnsignedValue() == number) return true;
        }
        return false;
    }

    private static Register[] writes(Instruction in) {
        if (in.getFlowType().isCall() || in.getFlowType().isJump()) return new Register[0];
        Set<Register> out = new LinkedHashSet<>();
        for (Object o : in.getResultObjects()) if (o instanceof Register r) out.add(r.getBaseRegister());
        return out.toArray(Register[]::new);
    }

    /** `s` is an address of the program, as an immediate or an absolute
     *  operand has it. `relocated`: a relocation writes there. */
    private boolean isAddress(Scalar s, boolean relocated) {
        long v = s.getUnsignedValue();
        if (Long.compareUnsigned(v, 0x10000) < 0 || !(absolute || relocated || v >>> 32 != 0)) return false;
        try {
            return p.getMemory().contains(space.getAddress(v));
        } catch (Exception e) {
            return false;
        }
    }

    public static int hash(CharSequence s) {
        long h = 0xcbf29ce484222325L;
        for (int i = 0; i < s.length(); i++) h = (h ^ s.charAt(i)) * 0x100000001b3L;
        h ^= h >>> 32;
        return (int) h;
    }
}
