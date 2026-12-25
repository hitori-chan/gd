package bridge.program;

import java.util.*;

import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSpace;
import ghidra.program.model.lang.InstructionPrototype;
import ghidra.program.model.lang.Register;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Program;
import ghidra.program.model.scalar.Scalar;
import ghidra.program.model.symbol.Reference;

/** Instructions as another build of the same code has them: each one hashed
 *  with what a link places masked. An address in an operand is; so is a
 *  number that is an address (`push 0x8049000`), and the half of one built
 *  over two instructions (`adrp x8,…; ldr x0,[x8,#0x18]`: the 0x18), found
 *  by following the register the first half is in through the code as it
 *  lies, so that the same code gives the same hashes whatever analysis made
 *  of it, or by the reference analysis put there. */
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

    private record Key(InstructionPrototype proto, long a, long b) {}

    /** Mnemonics putting the high half of an address in a register, and
     *  those whose number is an address whatever it looks like. */
    private static final Set<String> HIGH = Set.of("adrp", "auipc", "lui", "c.lui", "lis", "sethi", "pcalau12i"),
        PLACED = Set.of("adr", "adrp", "auipc", "lui", "c.lui", "lis", "sethi", "pcalau12i");

    private final Program p;
    private final AddressSpace space;
    /** Numbers in the code can be addresses: not in a 64-bit binary that
     *  loads anywhere, but for one linked high. */
    private final boolean absolute;
    /** The processor builds addresses in halves. */
    private final boolean halves;
    private final Map<Key, Form> forms = new HashMap<>();
    /** The registers holding a high half, in the function being read. */
    private final Set<Register> highs = new HashSet<>();

    public Masked(Program p) {
        this.p = p;
        space = p.getAddressFactory().getDefaultAddressSpace();
        absolute = p.getDefaultPointerSize() < 8 || Elf.isExec(p, p.getLanguage().isBigEndian());
        halves = !p.getLanguage().getProcessor().toString().equalsIgnoreCase("x86");
    }

    /** Another function starts. */
    public void start() {
        highs.clear();
    }

    /** `in`, the next instruction of the function; `refs`: its references
     *  (null: none). */
    public Code next(Instruction in, byte[] bytes, Reference[] refs) {
        Form f = forms.computeIfAbsent(key(in, bytes), k -> form(in));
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

    /** One of `lows` is the low half of `to`: the rest is a whole page. */
    private static boolean completes(long to, long[] lows) {
        for (long l : lows) if (((to - l) & 0xfff) == 0) return true;
        return false;
    }

    private static Key key(Instruction in, byte[] b) {
        long lo = 0, hi = 0;
        for (int i = 0; i < b.length; i++) {
            if (i < 8) lo |= (b[i] & 0xffL) << (8 * i);
            else hi = hi * 257 + (b[i] & 0xff) + 1;
        }
        return new Key(in.getPrototype(), lo, hi);
    }

    private Form form(Instruction in) {
        String mnemonic = in.getMnemonicString().toLowerCase(Locale.ROOT);
        int n = in.getNumOperands();
        StringBuilder exact = new StringBuilder(mnemonic), loose = new StringBuilder(mnemonic), shape = new StringBuilder(mnemonic),
            low = new StringBuilder(mnemonic).append('~'), lowShape = new StringBuilder(low);
        // a discriminator (`movk x17,#0xb2c6,LSL #48`) names the method called: no mere number
        // (x86 moves a number into memory with no register between)
        boolean moves = (mnemonic.startsWith("mov") || mnemonic.equals("li")) && !(mnemonic.equals("movk") && holds(in, 48));
        // x86-64's `lea rax,[rip+…]` has the address as a number, with no register beside it
        boolean lea = mnemonic.equals("lea");
        boolean placed = PLACED.contains(mnemonic), sums = mnemonic.startsWith("add") || mnemonic.startsWith("c.add")
            || mnemonic.startsWith("daddi") || mnemonic.equals("ori");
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
            for (StringBuilder b : List.of(exact, loose, shape, low, lowShape)) b.append('|');
            for (Object o : parts) {
                if (o instanceof Register r) {
                    exact.append(r.getName()).append(' ');
                    loose.append(r.getName()).append(' ');
                    low.append(r.getName()).append(' ');
                    shape.append('r').append(r.getBitLength());
                    lowShape.append('r').append(r.getBitLength());
                } else if (o instanceof Address || (o instanceof Scalar s && (placed || (lea && regs.isEmpty()) || isAddress(s)))) {
                    for (StringBuilder b : List.of(exact, loose, shape)) b.append('@');
                } else if (o instanceof Scalar s) {
                    number = true;
                    String v = Long.toHexString(s.getSignedValue());
                    exact.append('#').append(v);
                    loose.append('#').append(moved ? "" : v);
                    shape.append('#');
                } else {
                    exact.append(o);
                    loose.append(o);
                    shape.append(o);
                }
            }
            if (memory ? regs.size() == 1 && numbers.size() <= 1 : sums && i > 0) {
                bases.addAll(regs);
                if (number || memory) lows.addAll(numbers.isEmpty() ? List.of(0L) : numbers);
            }
        }
        boolean lowable = halves && !lows.isEmpty() && !bases.isEmpty();
        Code code = new Code(hash(exact), hash(loose), hash(shape));
        return new Form(code, lowable ? new Code(hash(low), hash(low), hash(lowShape)) : code,
            lows.stream().mapToLong(Long::longValue).toArray(), lowable ? bases.toArray(Register[]::new) : new Register[0],
            halves ? writes(in) : new Register[0], HIGH.contains(mnemonic));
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
     *  operand has it. */
    private boolean isAddress(Scalar s) {
        long v = s.getUnsignedValue();
        if (Long.compareUnsigned(v, 0x10000) < 0 || !(absolute || v >>> 32 != 0)) return false;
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
