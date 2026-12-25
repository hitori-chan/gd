package bridge.recover;

import java.util.*;

import bridge.program.Gaps;
import bridge.program.Handlers;
import bridge.program.Prog;
import bridge.work.ByHand;

import ghidra.app.cmd.disassemble.DisassembleCommand;
import ghidra.app.cmd.function.CreateFunctionCmd;
import ghidra.app.plugin.core.analysis.AutoAnalysisManager;
import ghidra.program.database.function.OverlappingFunctionException;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionIterator;
import ghidra.program.model.listing.FunctionManager;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.symbol.RefType;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.SourceType;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

/** Functions analysis made where there is none, or cut in two. */
final class Splits {
    private Splits() {}

    /** One made where an exception's handler is, or a Go function goes on
     *  that has recovered from a panic: it is code of the function before. */
    static int handlers(Program p, TaskMonitor m) throws CancelledException {
        int n = 0;
        for (Address a : Handlers.landings(p, m)) {
            m.checkCancelled();
            if (p.getListing().getUndefinedDataAt(a) != null) new DisassembleCommand(a, null, true).applyTo(p, m);
            Instruction in = p.getListing().getInstructionAt(a);
            Function f = p.getFunctionManager().getFunctionAt(a);
            if (f == null && in != null && Gaps.nop(in)) f = p.getFunctionManager().getFunctionAt(in.getMaxAddress().next());
            if (f == null || !Unwind.unnamed(f) && !Handlers.labelled(f.getSymbol()) || Unwind.jumps(p, f.getEntryPoint()) == null) continue;
            Prog.remove(p, f.getEntryPoint());
            n++;
        }
        return n;
    }

    // ── data symbols made functions ─────────────────────────────────────────

    /** A data symbol made a function (`__kalloc_type` views): no
     *  instruction, in a block that does not execute. */
    static int data(Program p, TaskMonitor m) throws CancelledException {
        if (!anyExecutable(p)) return 0; // no permissions to go by (a raw image)
        FunctionManager fm = p.getFunctionManager();
        List<Address> bad = new ArrayList<>();
        for (Function f : fm.getFunctions(true)) {
            m.checkCancelled();
            Address a = f.getEntryPoint();
            MemoryBlock b = p.getMemory().getBlock(a);
            if (b == null || b.isExecute() || b.isExternalBlock()) continue;
            if (Prog.helper(f)) continue;
            if (p.getListing().getInstructionAt(a) != null) continue;
            bad.add(a);
        }
        for (Address a : bad) Prog.remove(p, a);
        return bad.size();
    }

    private static boolean anyExecutable(Program p) {
        for (MemoryBlock b : p.getMemory().getBlocks()) {
            if (b.isExecute()) return true;
        }
        return false;
    }

    /** A function of nothing but what fills the space before the next:
     *  Ghidra goes by the first bytes of that one, and the `nop` before. */
    static int fill(Program p, TaskMonitor m) throws CancelledException {
        FunctionManager fm = p.getFunctionManager();
        List<Address> bad = new ArrayList<>();
        for (Function f : fm.getFunctions(true)) {
            m.checkCancelled();
            Address a = f.getEntryPoint();
            Instruction in = p.getListing().getInstructionAt(a);
            if (in == null || !Gaps.nop(in) || f.getSymbol().getSource() != SourceType.DEFAULT || ByHand.has(f)) continue;
            while (in != null && Gaps.nop(in) && in.getFallThrough() != null && fm.getFunctionAt(in.getFallThrough()) == null) in = p.getListing().getInstructionAt(in.getFallThrough());
            if (in != null && Gaps.nop(in) && in.getFallThrough() != null && !p.getReferenceManager().hasReferencesTo(a)) bad.add(a);
        }
        for (Address a : bad) Prog.remove(p, a);
        return bad.size();
    }

    // ── functions split at their first instruction ──────────────────────────

    private static final Set<String> PROLOGUE_HINTS = Set.of("pacibsp", "paciasp", "bti");

    /** A function that stops after its first instruction, and a `FUN_`
     *  right behind it: `pacibsp` alone, and an entry at +4 nothing calls;
     *  or 32-bit x86's way to read the PC, `call next; pop eax`, which
     *  Ghidra takes for a stub that jumps to the pop, as it does a trap that
     *  Linux goes on from. */
    static int join(Program p, TaskMonitor m) throws CancelledException {
        FunctionManager fm = p.getFunctionManager();
        SequencedMap<Function, Address> heads = new LinkedHashMap<>();
        for (Function f : fm.getFunctions(true)) {
            m.checkCancelled();
            Instruction in = p.getListing().getInstructionAt(f.getEntryPoint());
            if (in != null && in.getMnemonicString().equals("ENDBR64")) in = in.getNext();
            if (in == null || !in.getMaxAddress().equals(f.getBody().getMaxAddress()) || f.getBody().getNumAddressRanges() != 1) continue;
            boolean hint = PROLOGUE_HINTS.contains(in.getMnemonicString().toLowerCase(Locale.ROOT));
            Address next = in.getMaxAddress().next();
            boolean warns = next != null && next.equals(Linux.goesOn(in));
            if (next == null || !(hint ? next.equals(in.getFallThrough()) : warns || goesOn(in, next))) continue;
            Function g = fm.getFunctionAt(next);
            if (g != null && g.getSymbol().getSource() == SourceType.DEFAULT && !ByHand.has(g) && !reached(p, next, in)) heads.put(f, next);
        }
        // last first: one taken in may have taken the next in
        for (Map.Entry<Function, Address> e : heads.reversed().entrySet()) takeIn(p, e.getKey(), e.getValue(), m);
        return heads.size();
    }

    /** The function at `next` is a part of `f`. */
    private static void takeIn(Program p, Function f, Address next, TaskMonitor m) throws CancelledException {
        if (f.isThunk()) f.setThunkedFunction(null);
        Prog.remove(p, next);
        // Not fixupFunctionBody: it makes the stub again.
        try {
            f.setBody(CreateFunctionCmd.getFunctionBody(p, f.getEntryPoint(), m));
            // read as two, it has no references by what it computes
            AutoAnalysisManager.getAnalysisManager(p).codeDefined(f.getBody());
        } catch (OverlappingFunctionException e) {
            // another function has some of it: `f` stays as short as it was
        }
    }

    // ── functions split at a `push` that isn't the first instruction ────────

    /** A `FUN_` that only the code before it reaches, by running into it or
     *  by a condition, or that is a case of its switch. Ghidra looks for
     *  functions by their first bytes, and takes the `push` after `it lt;
     *  bx.lt lr` for one, or that of a case with a call in it. A call before
     *  it may not return, and what fills the space between functions runs
     *  nowhere.
     *  `starts`: where the unwind tables say a function starts. */
    static int inside(Program p, Set<Address> starts, TaskMonitor m) throws CancelledException {
        FunctionManager fm = p.getFunctionManager();
        Map<Address, Function> parts = new TreeMap<>(); // where one starts → the function before it
        for (Function g : fm.getFunctions(true)) {
            m.checkCancelled();
            Address a = g.getEntryPoint();
            if (g.getSymbol().getSource() != SourceType.DEFAULT || ByHand.has(g) || starts.contains(a)) continue;
            if (p.getSymbolTable().isExternalEntryPoint(a)) continue;
            Function f = !p.getReferenceManager().hasReferencesTo(a) ? before(p, a) : past(p, a);
            if (f == null) f = switchOf(p, a);
            if (f != null && !f.equals(g)) parts.put(a, f);
        }
        // the last first: one may itself be a part of the one before
        for (Address a : new TreeMap<>(parts).descendingKeySet()) takeIn(p, parts.get(a), a, m);
        return parts.size();
    }

    /** The function that runs into `a`, or null. */
    private static Function before(Program p, Address a) {
        Instruction prev = p.getListing().getInstructionBefore(a);
        if (prev == null || !a.equals(prev.getFallThrough()) || prev.getFlowType().isCall() || Gaps.padding(prev)) return null;
        return p.getFunctionManager().getFunctionContaining(prev.getMinAddress());
    }

    /** The function right before `a`, if all that leads there is its own
     *  jumps on a condition: over a call that gets it more stack, in Go. */
    private static Function past(Program p, Address a) {
        Function f = null;
        for (Reference r : p.getReferenceManager().getReferencesTo(a)) {
            Function by = p.getFunctionManager().getFunctionContaining(r.getFromAddress());
            if (!r.getReferenceType().isJump() || !r.getReferenceType().isConditional() || by == null || f != null && !f.equals(by)) return null;
            f = by;
        }
        FunctionIterator it = p.getFunctionManager().getFunctions(a.previous(), false);
        return f != null && it.hasNext() && it.next().equals(f) ? f : null;
    }

    /** The function whose switch has a case at `a`, which nothing else goes
     *  to, or null. Its other cases are in it, and between them and `a` is
     *  no function: a table of functions to go on in has some elsewhere. */
    private static Function switchOf(Program p, Address a) {
        Instruction jump = null;
        for (Reference r : p.getReferenceManager().getReferencesTo(a)) {
            Instruction from = p.getListing().getInstructionAt(r.getFromAddress());
            if (from == null) continue; // the table's word
            if (!r.getReferenceType().isJump() || !r.getReferenceType().isComputed() || jump != null) return null;
            jump = from;
        }
        FunctionManager fm = p.getFunctionManager();
        Function f = jump == null ? null : fm.getFunctionContaining(jump.getMinAddress());
        if (f == null || a.compareTo(f.getEntryPoint()) < 0) return null;
        Set<Address> cases = Cases.of(jump);
        if (cases.stream().noneMatch(c -> f.getBody().contains(c))) return null;
        for (Function g : fm.getFunctions(new AddressSet(f.getEntryPoint().next(), a), true)) {
            if (!cases.contains(g.getEntryPoint())) return null;
        }
        return f;
    }

    /** `in` is a call of `next`, right behind it, which to Ghidra is a jump.
     *  A real jump there is a function that ends in a call of the one behind. */
    private static boolean goesOn(Instruction in, Address next) {
        Address[] flows = in.getFlows();
        return in.getMnemonicString().equals("CALL") && in.getFlowType().isJump() && flows.length == 1 && flows[0].equals(next);
    }

    /** Code other than `but` calls or jumps to `a`. */
    private static boolean reached(Program p, Address a, Instruction but) {
        for (Reference r : p.getReferenceManager().getReferencesTo(a)) {
            RefType t = r.getReferenceType();
            if ((t.isCall() || t.isJump()) && !r.getFromAddress().equals(but.getMinAddress())) return true;
        }
        return false;
    }
}
