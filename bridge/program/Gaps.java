package bridge.program;

import java.util.ArrayList;
import java.util.Iterator;
import java.util.List;
import java.util.Locale;
import java.util.Set;

import com.google.gson.JsonObject;

import bridge.Json;
import bridge.Page;
import bridge.Req;

import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressIterator;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.symbol.RefType;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.ReferenceManager;
import ghidra.util.exception.CancelledException;

/** Code no function holds, a run of it for each function it may be: what
 *  analysis may have missed. */
public final class Gaps {
    private Gaps() {}

    /** Mnemonics that fill the space between functions: those that do
     *  nothing, and those that stop. */
    private static final Set<String> NOPS = Set.of("nop", "c.nop", "nop.w"),
        TRAPS = Set.of("brk", "bkpt", "udf", "int3", "hlt", "ud0", "ud1", "ud2", "break", "ebreak", "unimp", "trap");
    /** Instructions of a run that is still only padding. */
    private static final int MAX_PADDING = 64;
    /** How far past a run's instruction a jump back to it may be. */
    private static final int NEAR = 0x10000;

    /** Runs in executable blocks: `address`, `end`, `size`, `insns`, `first`
     *  (its first instruction), `padding`, `undefined` (bytes, not yet
     *  disassembled), `handler`, `refs_to`, `loc`. An exception's handler
     *  is code of the function around it, which only the exception tables
     *  reach: with `handlers` alone. */
    public static JsonObject list(Req r) throws Exception {
        Program p = r.p;
        AddressSet code = new AddressSet();
        for (MemoryBlock b : p.getMemory().getBlocks()) {
            // Not the halves of import stubs that find the import, which no
            // function has.
            if (b.getName().startsWith(".plt")) continue;
            if (b.isExecute() && b.isInitialized() && !b.isExternalBlock()) code.add(b.getStart(), b.getEnd());
        }
        for (Function f : p.getFunctionManager().getFunctions(true)) {
            r.checkCancelled();
            code.delete(f.getBody());
        }
        Handlers handlers = Handlers.of(p, r.m);
        if (!r.bool("handlers", false) && handlers.pads() > 0) {
            code.delete(handlers.code());
            r.notes.add(handlers.pads() + (handlers.pads() == 1 ? " exception handler is" : " exception handlers are")
                + " left out, code of the function around each: --handlers has them");
        }
        Page pg = r.page(1000);
        Iterator<Unread.Run> unread = new Unread(p, r.m).in(code).iterator();
        Unread.Run next = unread.hasNext() ? unread.next() : null;
        Instruction first = null, last = null;
        boolean padding = false, named = false; // the run so far is only padding; something refers to it
        int n = 0;
        for (Instruction in : p.getListing().getInstructions(code, true)) {
            r.checkCancelled();
            boolean fills = padding(in);
            if (first != null && (!in.getMinAddress().equals(last.getMaxAddress().next())
                    || (padding && !fills && !named) || starts(p, last, in, first))) {
                if (!add(p, pg, first, last, n, padding, handlers)) return pg.done();
                first = null;
            }
            // In address order with those nobody disassembled.
            for (; first == null && next != null && next.start().compareTo(in.getMinAddress()) < 0; next = unread.hasNext() ? unread.next() : null) {
                if (!add(p, pg, next)) return pg.done();
            }
            if (first == null) {
                first = in;
                n = 0;
                padding = true;
                named = false;
            }
            last = in;
            n++;
            padding &= fills && n <= MAX_PADDING;
            named |= padding && p.getReferenceManager().hasReferencesTo(in.getMinAddress());
        }
        if (first != null && !add(p, pg, first, last, n, padding, handlers)) return pg.done();
        for (; next != null; next = unread.hasNext() ? unread.next() : null) if (!add(p, pg, next)) break;
        return pg.done();
    }

    private static boolean add(Program p, Page pg, Unread.Run f) {
        if (!pg.matches(f.first())) return true;
        int refs = p.getReferenceManager().getReferenceCountTo(f.start());
        return pg.add(() -> Json.obj("address", f.start(), "end", f.end(), "size", f.end().subtract(f.start()) + 1,
            "insns", f.insns(), "first", f.first(), "undefined", true, "refs_to", refs > 0 ? refs : null, "loc", Names.locOf(p, f.start())));
    }

    private static boolean add(Program p, Page pg, Instruction first, Instruction last, int n, boolean padding, Handlers handlers) {
        Address a = first.getMinAddress();
        if (!pg.matches(first.toString())) return true;
        int refs = p.getReferenceManager().getReferenceCountTo(a);
        return pg.add(() -> Json.obj("address", a, "end", last.getMaxAddress(), "size", last.getMaxAddress().subtract(a) + 1,
            "insns", n, "first", first.toString(), "padding", padding ? true : null, "handler", handlers.code().contains(a) ? true : null,
            "refs_to", refs > 0 ? refs : null,
            "loc", Names.locOf(p, a)));
    }

    public static boolean padding(Instruction in) {
        return nop(in) || TRAPS.contains(mnemonic(in));
    }

    public static boolean nop(Instruction in) {
        String s = mnemonic(in);
        return NOPS.contains(s) || s.equals("ori") && in.toString().equals("ori r0,r0,0x0"); // PowerPC's
    }

    private static String mnemonic(Instruction in) {
        return in.getMnemonicString().toLowerCase(Locale.ROOT).replaceFirst("^_", "");
    }

    /** `in` starts a function, not the run from `first` it follows: a
     *  call's target, or code `prev` doesn't go on to that no jump in the
     *  run reaches (a loop's head under a branch back). */
    private static boolean starts(Program p, Instruction prev, Instruction in, Instruction first) {
        Address at = in.getMinAddress();
        if (called(p, at)) return true;
        if (at.equals(prev.getFallThrough()) || in.isInDelaySlot()) return false;
        for (Reference ref : p.getReferenceManager().getReferencesTo(at)) {
            Address from = ref.getFromAddress();
            if (ref.getReferenceType().isJump() && from.getAddressSpace().equals(at.getAddressSpace())
                    && from.compareTo(first.getMinAddress()) >= 0 && from.subtract(at) < NEAR
                    && p.getFunctionManager().getFunctionContaining(from) == null) return false;
        }
        return true;
    }

    /** A call reaches `at`, but one of the next instruction: x86's way to
     *  read the PC. */
    private static boolean called(Program p, Address at) {
        ReferenceManager refs = p.getReferenceManager();
        if (!refs.hasReferencesTo(at)) return false;
        for (Reference ref : refs.getReferencesTo(at)) {
            RefType t = ref.getReferenceType();
            if (!t.isCall()) continue;
            Instruction from = p.getListing().getInstructionAt(ref.getFromAddress());
            if (from == null || !at.equals(from.getMaxAddress().next())) return true;
        }
        return false;
    }

    /** Other functions' entry points in `f`'s body: what a call or the
     *  file's exports reach past its entry. */
    public static List<Address> inside(Function f, Req r) throws CancelledException {
        Program p = f.getProgram();
        List<Address> out = new ArrayList<>();
        for (AddressIterator it = p.getReferenceManager().getReferenceDestinationIterator(f.getBody(), true); it.hasNext(); ) {
            r.checkCancelled();
            Address a = it.next();
            if (!a.equals(f.getEntryPoint()) && called(p, a)) out.add(a);
        }
        for (AddressIterator it = p.getSymbolTable().getExternalEntryPointIterator(); it.hasNext(); ) {
            r.checkCancelled();
            Address a = it.next();
            if (!a.equals(f.getEntryPoint()) && f.getBody().contains(a) && !out.contains(a)) out.add(a);
        }
        out.sort(null);
        return out;
    }
}
