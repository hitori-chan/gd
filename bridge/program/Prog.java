package bridge.program;

import java.util.*;

import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.address.AddressSpace;
import ghidra.program.model.address.GenericAddressSpace;
import ghidra.program.model.data.Category;
import ghidra.program.model.listing.Data;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.ReferenceManager;
import ghidra.program.model.symbol.SourceType;
import ghidra.util.SystemUtilities;
import ghidra.util.task.TaskMonitor;

/** Helpers over a program's memory, functions and data. */
public final class Prog {
    private Prog() {}

    @FunctionalInterface
    public interface Check {
        boolean test() throws Exception;
    }

    /** `c.test()`, with any exception meaning false (broken item). */
    public static boolean ok(Check c) {
        try {
            return c.test();
        } catch (Exception e) {
            return false;
        }
    }

    /** An address without its space's name is in the default one, where a
     *  language has several (RISC-V's `ram` beside `csreg`) as where it has
     *  one. Ghidra keeps this per language and turns it on again with each
     *  program it loads and each time it follows constants: so for every
     *  request, and after what may do that, as a name without one of its own
     *  is made of its address. A GUI's display isn't gd's to change. */
    public static void plainAddresses(Program p) {
        if (!SystemUtilities.isInHeadlessMode()) return;
        for (AddressSpace s : new AddressSpace[] {p.getAddressFactory().getDefaultAddressSpace(), p.getLanguage().getDefaultSpace()}) {
            if (s instanceof GenericAddressSpace named) named.setShowSpaceName(false);
        }
    }

    public static int count(Iterable<?> it) {
        int n = 0;
        for (Object ignored : it) n++;
        return n;
    }

    public static <T> Iterator<T> concat(Iterator<T> a, Iterator<T> b) {
        return new Iterator<>() {
            public boolean hasNext() { return a.hasNext() || b.hasNext(); }
            public T next() { return a.hasNext() ? a.next() : b.next(); }
        };
    }

    /** `a + 1`, or null past the end of its space. */
    public static Address next(Address a) {
        try {
            return a.add(1);
        } catch (Exception e) {
            return null;
        }
    }

    public static Function containing(Program p, Address a) {
        return p.getFunctionManager().getFunctionContaining(a);
    }

    /** The function a thunk stands for (itself when not a thunk). */
    public static Function thunkBase(Function f) {
        Function base = f.isThunk() ? f.getThunkedFunction(true) : null;
        return base == null ? f : base;
    }

    /** Delete the function at `a`, and it alone: Ghidra deletes the thunks
     *  of one with it, which are functions of their own. */
    public static void remove(Program p, Address a) {
        Function f = p.getFunctionManager().getFunctionAt(a);
        if (f == null) return;
        Address[] thunks = f.getFunctionThunkAddresses(false);
        for (Address t : thunks == null ? new Address[0] : thunks) p.getFunctionManager().getFunctionAt(t).setThunkedFunction(null);
        p.getFunctionManager().removeFunction(a);
    }

    /** What a call of `f` reaches: past a stub, the function it leads to
     *  here; an import's stub is all there is of it. */
    public static Function past(Function f) {
        Function base = f == null ? null : thunkBase(f);
        return base == null || base.isExternal() ? f : base;
    }

    /** Where calls to `f` land: the entry of the function it stands for and
     *  of every thunk of it (an import is called through its PLT/GOT
     *  thunks, rarely at its EXTERNAL address). One in another image has an
     *  address too, where its stubs jump and calls go without one. */
    public static List<Address> callTargets(Function f) {
        Program p = f.getProgram();
        Function base = thunkBase(f);
        Set<Address> out = new LinkedHashSet<>(entries(base));
        if (outside(base)) {
            for (Reference ref : p.getReferenceManager().getReferencesTo(base.getEntryPoint())) {
                Function stub = ref.getReferenceType().isJump() ? containing(p, ref.getFromAddress()) : null;
                if (stub != null && stub.isThunk()) out.addAll(entries(thunkBase(stub)));
            }
        } else if (base.isExternal()) {
            for (Address at : List.copyOf(out)) {
                Function stub = p.getFunctionManager().getFunctionAt(at);
                if (stub == null || !stub.isThunk()) continue;
                for (Address from : p.getReferenceManager().getReferenceSourceIterator(stub.getBody(), true)) {
                    for (Reference ref : p.getReferenceManager().getReferencesFrom(from)) {
                        Address to = ref.getToAddress();
                        if (ref.getReferenceType().isJump() && to.isMemoryAddress() && !p.getMemory().contains(to)) out.add(to);
                    }
                }
            }
        }
        return new ArrayList<>(out);
    }

    /** `base` and its thunks. */
    private static List<Address> entries(Function base) {
        List<Address> out = new ArrayList<>(List.of(base.getEntryPoint()));
        Address[] thunks = base.getFunctionThunkAddresses(true);
        if (thunks != null) out.addAll(Arrays.asList(thunks));
        return out;
    }

    /** References to `f` as its callers make them: to each call target,
     *  less the jumps along its thunk chain (a PLT stub's own jump), but for
     *  one with a name of its own: `int start(…) { return f(…); }`. */
    public static List<Reference> refsTo(Program p, Function f) {
        return refsTo(p, f, false);
    }

    /** The same, `meta`: also those from file metadata. */
    public static List<Reference> refsTo(Program p, Function f, boolean meta) {
        List<Address> targets = callTargets(f);
        Function base = thunkBase(f);
        Set<Address> chain = new HashSet<>(targets);
        List<Reference> out = new ArrayList<>();
        for (Address t : targets) {
            for (Reference ref : p.getReferenceManager().getReferencesTo(t)) {
                if (fromMetadata(p, ref)) {
                    if (meta) out.add(ref);
                    continue;
                }
                Function from = containing(p, ref.getFromAddress());
                if (from == null || !from.isThunk() || !chain.contains(from.getEntryPoint()) || named(from, base)) out.add(ref);
            }
        }
        return out;
    }

    /** The thunk `f` of `base`, here too, is a function the source has. */
    private static boolean named(Function f, Function base) {
        return !base.isExternal() && f.getSymbol().getSource() != SourceType.DEFAULT && !f.getName().equals(base.getName());
    }

    /** A reference from file metadata (meta): unwind tables name every
     *  function, the dynamic section its init/fini. `xref to --all`
     *  has them. */
    public static boolean fromMetadata(Program p, Reference ref) {
        // Ghidra's "Entry Point" references come from no memory address.
        return !ref.getFromAddress().isMemoryAddress() || meta(p, ref.getFromAddress());
    }

    /** `a` is in file metadata: a metaBlock, or an ELF header structure the
     *  loader laid out in a loaded segment (Elf64_Phdr…, category /ELF). */
    public static boolean meta(Program p, Address a) {
        if (metaBlock(p.getMemory().getBlock(a))) return true;
        Data d = p.getListing().getDefinedDataContaining(a);
        return d != null && d.getDataType().getCategoryPath().getPath().startsWith("/ELF");
    }

    /** `a` carries the loader's notes: file metadata, or the block it makes
     *  for imports (`printf@GLIBC_2.2.5`). */
    public static boolean loaderNote(Program p, Address a) {
        MemoryBlock b = p.getMemory().getBlock(a);
        return (b != null && b.isExternalBlock()) || meta(p, a);
    }

    private static final Set<String> META_BLOCKS = Set.of(".interp", ".dynstr", ".dynsym", ".dynamic", ".hash",
        ".gnu.hash", ".eh_frame", ".eh_frame_hdr", ".sframe", ".symtab", ".strtab", ".shstrtab", ".comment",
        "__LINKEDIT", "__eh_frame", "__unwind_info", "__compact_unwind");

    /** A block of file structure rather than program code or data: not
     *  loaded (section headers, .comment), or the tables of the dynamic
     *  linker and the unwinder (.dynstr, .eh_frame, .note.*, …; a Mach-O's
     *  __LINKEDIT, which has its symbols too). */
    public static boolean metaBlock(MemoryBlock b) {
        if (b == null) return false;
        String n = b.getName();
        return !b.isLoaded() || META_BLOCKS.contains(n) || n.startsWith(".note") || n.startsWith(".gnu.version")
            || n.startsWith(".rela.") || n.startsWith(".rel.") || n.startsWith(".debug");
    }

    /** Where an import's calls go in memory: its lowest thunk outside the
     *  EXTERNAL block (the PLT stub), else its EXTERNAL-block thunk; null
     *  for a function with code. */
    public static Address stub(Function f) {
        Function base = thunkBase(f);
        if (!base.isExternal()) return null;
        Address[] thunks = base.getFunctionThunkAddresses(true);
        Address best = null, ext = null;
        for (Address a : thunks == null ? new Address[0] : thunks) {
            MemoryBlock b = base.getProgram().getMemory().getBlock(a);
            if (b == null) continue;
            if (!b.isExternalBlock() && (best == null || a.compareTo(best) < 0)) best = a;
            if (b.isExternalBlock() && (ext == null || a.compareTo(ext) < 0)) ext = a;
        }
        return best != null ? best : ext;
    }

    /** Ghidra's stand-in for an import in the EXTERNAL block (a thunk the
     *  PLT stub jumps through): no code to read, listed by its stub. Or a
     *  `helper`. */
    public static boolean inExternalBlock(Function f) {
        MemoryBlock b = f.getProgram().getMemory().getBlock(f.getEntryPoint());
        return b != null && b.isExternalBlock() || helper(f);
    }

    /** One of the kernel's that an eBPF program calls by number. */
    public static boolean helper(Function f) {
        return helpers(f.getProgram()).contains(f.getEntryPoint());
    }

    /** The address space eBPF's have of their own; empty for others. */
    public static AddressSetView helpers(Program p) {
        AddressSpace calls = p.getLanguage().getProcessor().toString().equals("eBPF") ? p.getAddressFactory().getAddressSpace("syscall") : null;
        return calls == null ? new AddressSet() : new AddressSet(calls.getMinAddress(), calls.getMaxAddress());
    }

    /** `f` is a name for code in another image (`sym copy`), not in this
     *  program's memory. */
    public static boolean outside(Function f) {
        Address a = f.getEntryPoint();
        return a.isMemoryAddress() && !f.getProgram().getMemory().contains(a);
    }

    /** Memory the program has nothing in: what `outside` functions are in. */
    public static AddressSetView outside(Program p) {
        return p.getAddressFactory().getAddressSet().subtract(p.getMemory());
    }

    /** Why `f` has no code to decompile (an import), or null. */
    public static String noCode(Function f) {
        if (outside(f)) return Names.qn(f) + " at " + f.getEntryPoint() + " is in another image: no code in this program";
        if (helper(f)) return Names.qn(f) + " is a helper of the kernel's: no code in this program";
        if (!thunkBase(f).isExternal() || (f.isThunk() && !inExternalBlock(f))) return null;
        Address at = stub(f);
        return Names.qn(f) + " is an import: no code in this program"
            + (at == null ? "" : " (calls go through its stub at " + at + ")");
    }

    /** Qualified name of the function containing `a`, or null. */
    public static String fnName(Program p, Address a) {
        Function f = containing(p, a);
        return f == null ? null : Names.qn(f);
    }

    public static long memorySize(Program p) {
        long n = 0;
        for (MemoryBlock b : p.getMemory().getBlocks()) n += b.getSize();
        return n;
    }

    /** Bytes in a body: its addresses, not the span (a function's .cold
     *  chunk can sit megabytes away). */
    public static long bodySize(AddressSetView v) {
        return v.getNumAddresses();
    }

    /** The first address of the image base's space that is in memory. */
    public static Address ramMin(Program p) { return lowest(p, p.getImageBase().getAddressSpace()); }

    public static Address lowest(Program p, AddressSpace in) { return bound(p, in, false); }

    public static Address highest(Program p, AddressSpace in) { return bound(p, in, true); }

    private static Address bound(Program p, AddressSpace in, boolean max) {
        Address best = null;
        for (MemoryBlock b : p.getMemory().getBlocks()) {
            if (!b.getStart().getAddressSpace().equals(in)) continue;
            Address x = max ? b.getEnd() : b.getStart();
            if (best == null || (max ? x.compareTo(best) > 0 : x.compareTo(best) < 0)) best = x;
        }
        return best == null ? in.getMinAddress() : best;
    }

    /** Hex of the first `max` bytes of [at, at+len), "…" when longer. */
    public static String preview(Program p, Address at, int len, int max) {
        byte[] b = new byte[Math.max(0, Math.min(len, max))];
        try {
            int got = p.getMemory().getBytes(at, b, 0, b.length);
            return Bytes.toHex(Arrays.copyOf(b, Math.max(0, got))) + (len > max ? "…" : "");
        } catch (Exception e) {
            return null;
        }
    }

    /** What `f` refers to: references from its body, less those to its own
     *  stack or registers and the flow that stays inside it. */
    public static List<Reference> refsOut(Program p, Function f, TaskMonitor m) throws Exception {
        List<Reference> out = new ArrayList<>();
        AddressSetView body = f.getBody();
        for (Reference ref : refsFromBody(p, f, m)) {
            Address to = ref.getToAddress();
            if (to.isStackAddress() || to.isRegisterAddress()) continue;
            if (ref.getReferenceType().isFlow() && !ref.getReferenceType().isCall() && body.contains(to)) continue;
            out.add(ref);
        }
        return out;
    }

    /** References from a function's body (the reference index, not a walk
     *  over every instruction). */
    public static List<Reference> refsFromBody(Program p, Function f, TaskMonitor m) throws Exception {
        List<Reference> out = new ArrayList<>();
        ReferenceManager rm = p.getReferenceManager();
        for (Address from : rm.getReferenceSourceIterator(f.getBody(), true)) {
            m.checkCancelled();
            out.addAll(Arrays.asList(rm.getReferencesFrom(from)));
        }
        return out;
    }

    public static String stringDataValue(Data d) {
        if (!d.hasStringValue()) return null;
        try {
            Object v = d.getValue();
            return v == null ? null : v.toString();
        } catch (Exception e) {
            return null;
        }
    }

    public static List<Category> listCategories(Category root) {
        List<Category> out = new ArrayList<>();
        Deque<Category> stack = new ArrayDeque<>(List.of(root));
        while (!stack.isEmpty()) {
            Category c = stack.pop();
            out.add(c);
            for (Category sub : c.getCategories()) stack.push(sub);
        }
        return out;
    }
}
