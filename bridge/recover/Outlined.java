package bridge.recover;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.regex.Pattern;

import bridge.program.Handlers;
import bridge.program.Names;
import bridge.program.Prog;

import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionManager;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.MemoryAccessException;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.SourceType;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

/** Code a compiler outlined, on AArch64. LLVM (`-Oz`, Apple's `-Os`) moves
 *  instructions that several functions have alike into one of its own
 *  (`OUTLINED_FUNCTION_12`), which works on their registers and their stack:
 *  it leaves a value in `x9`, or saves their `x19`. Marked inline, it is in
 *  its place in the C of those that call it ({@link InPlace}: where that
 *  isn't enough); without, that lacks what the part does, or has registers
 *  nothing sets.
 *
 *  A part is known by what no whole function does ({@link #proved},
 *  {@link #lends}), or stands among those that are ({@link #among}): a
 *  compiler puts them behind a file's functions. */
public final class Outlined {
    private static final Pattern NAME = Pattern.compile("_?OUTLINED_FUNCTION_(?:\\d|PROLOG_|EPILOG_).*");
    /** Bytes of a part: they are short. */
    private static final int LONGEST = 256;
    /** `bti c`, `bti jc`: something may point here. */
    private static final Set<Integer> BTI = Set.of(0xD503245F, 0xD50324DF);
    /** The check of the return address that arm64e has before a last jump:
     *  `eor x16, x30, x30, lsl #1; tbz x16, #62, #8; brk #0xc471`. */
    private static final List<Integer> CHECK = List.of(0xCA1E07D0, 0xB6F00050, 0xD4388E20);
    /** What a function gives back as it was; where no argument comes, but in
     *  x15 it may; and where one may be left: a stub does in x16 and x17. */
    private static final long KEPT = A64.range(19, 30), SCRATCH = A64.range(9, 15), LEFT = A64.range(0, 16);
    /** Where a function is told to put the structure it returns. */
    private static final long X8 = A64.bits(8);
    /** What Swift hands its functions: an object, an asynchronous one's frame. */
    private static final long SWIFT = A64.bits(20, 22);
    /** Of how many functions {@link #carried} looks at the first
     *  instructions, at how many, and what share is enough. */
    private static final int SAMPLE = 4000, FIRST = 16, SHARE = 20;

    private final Program p;
    private final FunctionManager fm;
    /** The registers in which this program's functions get or return
     *  something no other's do: Swift's `self`, error and context, and what
     *  {@link #carried} finds. */
    private long own;

    /** What was found of a function: it does what no whole function does, or
     *  what few do; neither; or it can't be a part, and has none on both
     *  sides of it. */
    private enum Is { PROVED, HINTED, SWIFTS, PLAIN, NO }

    private Outlined(Program p) {
        this.p = p;
        fm = p.getFunctionManager();
        for (MemoryBlock b : p.getMemory().getBlocks()) if (b.getName().contains("swift5_")) own = A64.range(20, 23);
    }

    /** Mark them; how many there are that weren't. */
    public static int run(Program p, TaskMonitor m) throws CancelledException {
        return p.getLanguage().getProcessor().toString().equals("AARCH64") && p.getDefaultPointerSize() == 8 && !Handlers.go(p)
            ? new Outlined(p).mark(m) : 0;
    }

    /** What the C of such a part alone doesn't say; null: `f` is none. */
    public static String note(Function f) {
        if (!f.isInline() && !InPlace.has(f)) return null;
        String name = Names.qn(f);
        return name + " is code the compiler outlined, on the registers and the stack of the functions that call it: "
            + "their C has it in place, this has little of it, and `gd dis " + name + "` all";
    }

    private int mark(TaskMonitor m) throws CancelledException {
        Map<Function, int[]> code = new HashMap<>(); // of those that may be one
        List<Function> all = new ArrayList<>();
        for (Function f : fm.getFunctions(true)) {
            m.checkCancelled();
            all.add(f);
            int[] words = named(f) ? null : shape(f);
            if (words != null) code.put(f, words);
        }
        own |= carried(all.stream().filter(f -> !named(f) && !code.containsKey(f)).toList());
        Map<Function, Is> held = new HashMap<>();
        for (Function f : all) {
            m.checkCancelled();
            int[] words = code.get(f);
            held.put(f, named(f) ? Is.PROVED : words == null ? Is.NO
                : sign(words, code.containsKey(next(f, words))));
        }
        Set<Function> found = among(all, held);
        for (Function f : all) { // a thunk is taken for what it jumps to: in place, too
            if (f.isThunk() && found.contains(f.getThunkedFunction(false))) f.setThunkedFunction(null);
        }
        Map<Function, String> fixups = new LinkedHashMap<>();
        int n = 0;
        for (Function f : found) {
            m.checkCancelled();
            if (f.isInline() || f.getCallFixup() != null) continue;
            boolean only = through(f); // inline, the C of its callers would be wrong
            String does = only || again(f, found) ? InPlace.of(f) : null;
            if (does != null) fixups.put(f, does);
            else if (!only) f.setInline(true);
            else continue;
            n++;
        }
        if (!fixups.isEmpty()) InPlace.set(p, fixups, m);
        return n;
    }

    /** It ends with a jump to what a register says: the decompiler takes that
     *  for the end of the function it is in place in. */
    private boolean through(Function f) {
        Address last = f.getBody().getMaxAddress().subtract(3);
        Integer w = word(last);
        return w == null || target(w, last) == null && (w >>> 21 & 7) != 2;
    }

    /** The decompiler would have it in place once, where it is called twice:
     *  it does so with code that calls or jumps on to another function. */
    private boolean again(Function f, Set<Function> found) {
        boolean on = false;
        for (Instruction in : p.getListing().getInstructions(f.getBody(), true)) {
            on |= !in.getFlowType().isFallthrough() && !in.getFlowType().isTerminal() || in.getFlows().length > 0;
        }
        Set<Function> callers = new HashSet<>();
        for (Reference r : p.getReferenceManager().getReferencesTo(f.getEntryPoint())) {
            Function c = on ? fm.getFunctionContaining(r.getFromAddress()) : null;
            if (c != null && (!callers.add(c) || found.contains(c))) return true; // a part may be there twice itself
        }
        return false;
    }

    /** It is no instruction of a part, but its last. */
    private static boolean odd(int w) {
        return A64.leaves(w) || A64.branches(w) || A64.uses(w) == null && !A64.calls(w);
    }

    /** The compiler's name for one. */
    private static boolean named(Function f) {
        return f.getSymbol().getSource() != SourceType.DEFAULT && NAME.matcher(f.getName()).matches();
    }

    /** The instructions of `f`, if it may be a part: code without a jump in
     *  it, that has no name, and that others call or jump to, but nothing
     *  points at. One may be enough: a linker drops the others that nothing
     *  uses. But a call of what comes next is a place in a function
     *  (`bl .+4`). They are without {@link #CHECK}. */
    private int[] shape(Function f) {
        Address at = f.getEntryPoint();
        long size = f.getBody().getNumAddresses();
        if (size < 8 || size > LONGEST || size % 4 != 0 || f.isThunk() || f.isExternal() || f.getSymbol().getSource() != SourceType.DEFAULT
            || f.getSignatureSource() == SourceType.USER_DEFINED || f.getBody().getNumAddressRanges() != 1
            || !f.getBody().getMinAddress().equals(at) || p.getSymbolTable().isExternalEntryPoint(at)) return null;
        List<Integer> code = new ArrayList<>();
        for (int i = 0; i < size; i += 4) {
            Integer one = word(at.add(i));
            if (one == null) return null;
            code.add(one);
        }
        int last = code.size() - 1;
        if (last >= CHECK.size() && code.subList(last - CHECK.size(), last).equals(CHECK)) {
            code.subList(last - CHECK.size(), last).clear();
            last = code.size() - 1;
        }
        if (!A64.leaves(code.get(last)) || code.subList(0, last).stream().anyMatch(Outlined::odd)) return null;
        int[] w = code.stream().mapToInt(Integer::intValue).toArray();
        if (BTI.contains(w[0])) return null;
        int callers = 0;
        for (Reference r : p.getReferenceManager().getReferencesTo(at)) {
            if (Prog.meta(p, r.getFromAddress())) continue; // the unwind table names each
            Integer from = r.getFromAddress().isMemoryAddress() ? word(r.getFromAddress()) : null;
            if (from == null || !at.equals(target(from, r.getFromAddress())) || A64.calls(from) && at.equals(r.getFromAddress().addWrap(4))) return null;
            callers++;
        }
        return callers > 0 ? w : null;
    }

    /** What `f` goes on to with its last instruction; null: nothing known. */
    private Function next(Function f, int[] words) {
        Address to = target(words[words.length - 1], f.getBody().getMaxAddress().subtract(3));
        return to == null ? null : fm.getFunctionAt(to);
    }

    private Integer word(Address a) {
        try {
            return p.getMemory().getInt(a, false);
        } catch (MemoryAccessException e) {
            return null;
        }
    }

    /** Whether the code does what no whole function does, what few do, or
     *  what Swift's do (some in a program of C are too few for `carried`). */
    private Is sign(int[] code, boolean on) {
        if (lends(code) || proved(code, on, KEPT & ~SWIFT)) return Is.PROVED;
        return hinted(code) ? Is.HINTED : proved(code, on, KEPT) ? Is.SWIFTS : Is.PLAIN;
    }

    /** The code does what no whole function does: it reads a register or the
     *  flags that no caller sets for one, changes a register that isn't its
     *  own, returns with the stack moved, or leaves a value where no caller
     *  looks. `on`: it goes on in what may be a part itself, which may look
     *  there. */
    private boolean proved(int[] code, boolean on, long all) {
        long kept = all & ~own, scratch = SCRATCH & ~own;
        long there = 0, left = 0; // set or saved here; set, and not read since
        long sp = 0;
        boolean set = false, compared = false, called = false, stored = false, asked = false;
        for (int w : code) {
            if (A64.calls(w)) { // one that saves registers for its caller, maybe
                called = true;
                compared = false;
                left = 0;
                continue;
            }
            A64.Uses u = A64.uses(w);
            Long by = A64.moves(w);
            if (u == null || by == null) return false;
            boolean memory = A64.memory(w), load = A64.loads(w);
            int base = w >>> 5 & 31;
            long fresh = u.reads() & ~there;
            if (memory && !load) { // `setjmp` keeps them all; a function saves those it changes
                stored = true;
                long saved = A64.bits(w & 31) | ((w >>> 28 & 3) == 2 ? A64.bits(w >>> 10 & 31) : 0);
                fresh &= ~(saved & ~A64.bits(base));
                if (base == A64.SP && (sp < 0 || by != 0)) there |= saved;
                else if (base == A64.SP && !called && (saved & ~there & (kept | scratch | (own != 0 ? 0 : X8))) != 0) {
                    return true; // where its caller keeps them, or passes them on
                }
            }
            if (!called) {
                if ((fresh & (kept | scratch)) != 0 || u.readsFlags() && !set) return true;
                asked |= memory && load && base == 8 && (fresh & A64.bits(8)) != 0;
                if ((!load || base == A64.SP) && (u.writes() & ~there & kept) != 0) return true;
            }
            there |= u.writes();
            left &= ~u.reads();
            // without optimization, a compare is a `subs` whose result nothing reads
            left = load || A64.zeroes(w) || u.setsFlags() ? left & ~u.writes() : left | u.writes();
            if (u.readsFlags()) compared = false;
            if (u.setsFlags()) {
                set = true;
                compared = u.writes() == 0;
            }
            sp += by;
        }
        // what lies at x8 is a structure to return: read, for its bit fields, only to be stored
        if (asked && !stored || sp > 0 && !called) return true;
        if (on) return sp < 0 && !called;
        // a function it goes on in takes nothing more: only assembly leaves it that
        return returns(code) && (sp < 0 && !called || compared || (left & LEFT & ~own & ~A64.range(0, own != 0 ? 4 : 2)) != 0);
    }

    private static boolean returns(int[] code) {
        int last = code[code.length - 1];
        return last >>> 26 != 0b000101 && (last >>> 21 & 7) == 2;
    }

    /** Without a frame, it passes on an address in the stack, or returns
     *  having put something there: it is its caller's. */
    private static boolean lends(int[] code) {
        long lent = 0;
        boolean put = false, got = false;
        for (int w : code) {
            A64.Uses u = frameless(w);
            if (u == null) return false;
            lent &= ~(u.reads() | u.writes());
            // add xN, sp, #n; `mov x0, sp` asks where the stack is
            if ((w & 0xFF8003E0) == 0x910003E0 && (w >> 10 & 0xFFF) != 0 && (w & 31) < 8) lent |= A64.bits(w & 31);
            if (onStack(w)) {
                put |= !A64.loads(w);
                got |= A64.loads(w);
            }
        }
        return lent != 0 || put && !got && returns(code);
    }

    /** Without a frame, it uses the stack, where few functions get an
     *  argument, or returns with something in `x2` to `x15`, as few do. */
    private boolean hinted(int[] code) {
        long left = 0;
        boolean stack = false;
        for (int w : code) {
            A64.Uses u = frameless(w);
            if (u == null) return false;
            // what an atomic access gives is often of no use: `ldadd w8, w8, [x0]`
            boolean atomic = (w & 0x3B200C00) == 0x38200000;
            left = atomic ? left & ~(u.reads() | u.writes()) : left & ~u.reads() | u.writes();
            stack |= onStack(w);
        }
        return stack || returns(code) && (left & LEFT & ~own & ~A64.range(0, own != 0 ? 4 : 2)) != 0;
    }

    /** What the instruction uses; null: it calls, or moves the stack. */
    private static A64.Uses frameless(int w) {
        Long by = A64.calls(w) ? null : A64.moves(w);
        return by == null || by != 0 ? null : A64.uses(w);
    }

    private static boolean onStack(int w) {
        return A64.memory(w) && (w >>> 5 & 31) == A64.SP;
    }

    /** The registers that prove nothing here: all of `KEPT` and `SCRATCH`,
     *  where functions get something in one, as Dart's, OCaml's and Haskell's
     *  do: one in 20 of those that are no parts reads it, by its first
     *  instructions, without setting it. */
    private long carried(List<Function> whole) {
        int[] found = new int[A64.SP];
        int each = whole.size() / SAMPLE + 1, looked = 0;
        for (int at = 0; at < whole.size(); at += each) {
            // nothing refers to what handles an exception, which may be a function here: it goes on in another's registers
            if (callers(whole.get(at)).isEmpty()) continue;
            looked++;
            Address start = whole.get(at).getEntryPoint();
            long there = 0, got = 0;
            for (int i = 0; i < FIRST; i++) {
                Integer w = word(start.addWrap(4L * i));
                if (w == null || A64.calls(w) || A64.leaves(w) || A64.branches(w)) break;
                A64.Uses u = A64.uses(w);
                if (u == null) break;
                long reads = u.reads();
                if (A64.memory(w) && !A64.loads(w)) reads &= A64.bits(w >>> 5 & 31); // the others: saved
                got |= reads & ~there;
                there |= u.writes();
            }
            got &= KEPT | SCRATCH;
            for (int r = 0; r < found.length; r++) found[r] += (int) (got >>> r & 1);
        }
        for (int n : found) if (n > 2 && n * SHARE > looked) return KEPT | SCRATCH;
        return 0;
    }

    /** The parts. A compiler puts them one after another, behind the
     *  functions of a file. So they are those proved, those hinted at with
     *  one, and all between two of them, with nothing else there; and those
     *  like Swift's right beside them. What calls one says little: a linker
     *  makes one of several files' alike. */
    private static Set<Function> among(List<Function> all, Map<Function, Is> held) {
        Set<Function> out = new LinkedHashSet<>();
        List<Function> group = new ArrayList<>();
        for (int i = 0; i <= all.size(); i++) {
            Function here = i < all.size() ? all.get(i) : null;
            if (here != null && held.get(here) != Is.NO) {
                group.add(here);
                continue;
            }
            if (group.stream().anyMatch(f -> held.get(f) == Is.PROVED)) {
                int from = 0, to = group.size();
                while (held.get(group.get(from)).compareTo(Is.HINTED) > 0) from++;
                while (held.get(group.get(to - 1)).compareTo(Is.HINTED) > 0) to--;
                while (from > 0 && held.get(group.get(from - 1)) != Is.PLAIN) from--;
                while (to < group.size() && held.get(group.get(to)) != Is.PLAIN) to++;
                out.addAll(group.subList(from, to));
            }
            group.clear();
        }
        return out;
    }

    /** Where it is called or jumped to. */
    private List<Address> callers(Function f) {
        List<Address> out = new ArrayList<>();
        for (Reference r : p.getReferenceManager().getReferencesTo(f.getEntryPoint())) {
            if (!Prog.meta(p, r.getFromAddress()) && r.getFromAddress().isMemoryAddress()) out.add(r.getFromAddress());
        }
        return out;
    }

    /** Where a `b` or `bl` at `at` goes. */
    private static Address target(int w, Address at) {
        return (w >>> 26 & 0b11111) == 0b00101 ? at.addWrap(A64.signed(w, 0, 26) * 4) : null;
    }
}
