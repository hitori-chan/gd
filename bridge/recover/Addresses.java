package bridge.recover;

import java.util.*;

import bridge.program.Constants;
import bridge.program.Prog;

import ghidra.app.util.PseudoDisassembler;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressOutOfBoundsException;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.lang.Register;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.pcode.PcodeOp;
import ghidra.program.model.pcode.Varnode;
import ghidra.program.model.reloc.Relocation;
import ghidra.program.model.symbol.RefType;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.ReferenceManager;
import ghidra.program.model.symbol.SourceType;
import ghidra.program.util.ContextEvaluatorAdapter;
import ghidra.program.util.SymbolicPropogator;
import ghidra.program.util.VarnodeContext;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

/** Addresses code makes in a register, over two instructions or by the
 *  program counter (`movw` + `movt`, `lui` + `addi`, `adrp` + `add`, `adr`).
 *  Ghidra refers to memory where one is read or written: of a table read by
 *  an index, or a string a function is given, `xref to` has nothing
 *  without this. Each gets a reference at the instruction that has it whole. None where all it
 *  is for is to read and write at a constant from there, which Ghidra has:
 *  a compiler goes by one address to the variables near it. x86's are
 *  whole in an instruction, and Ghidra's own. */
final class Addresses {
    private Addresses() {}

    /** `at` leaves `to` in the register `in`. */
    private static final class Made {
        final Address at, to;
        /** Something else is done with it, or nothing seen. */
        boolean itself, explained;

        Made(Address at, Address to) {
            this.at = at;
            this.to = to;
        }
    }

    /** The references added. */
    static int run(Program p, Cases cases, TaskMonitor m) throws CancelledException {
        if (p.getLanguage().getProcessor().toString().equals("x86")) return 0;
        halves(p, m);
        Map<Function, AddressSetView> code = new LinkedHashMap<>();
        for (Function f : p.getFunctionManager().getFunctions(true)) if (!f.isThunk()) code.put(f, cases.once(f, m));
        List<List<Made>> made;
        try {
            made = code.entrySet().parallelStream().map(e -> {
                try {
                    return of(p, e.getKey(), e.getValue(), m);
                } catch (CancelledException x) {
                    throw new java.util.concurrent.CancellationException();
                }
            }).toList();
        } catch (java.util.concurrent.CancellationException e) {
            throw new CancelledException();
        }
        int n = 0;
        for (List<Made> of : made) {
            for (Made a : of) {
                p.getReferenceManager().addMemoryReference(a.at, a.to, RefType.DATA, SourceType.ANALYSIS, 0);
                n++;
            }
        }
        return n;
    }

    /** The relocations of an instruction that makes the high half of an
     *  address: R_AARCH64_ADR_PREL_PG_HI21, _HI21_NC and ADR_GOT_PAGE;
     *  R_MIPS_HI16; R_PPC_ADDR16_HA; R_RISCV_GOT_HI20, PCREL_HI20, HI20. */
    private static final Map<String, Set<Integer>> HALF = Map.of(
        "AARCH64", Set.of(275, 276, 311), "MIPS", Set.of(5), "PowerPC", Set.of(6), "RISCV", Set.of(20, 23, 26));

    /** An object file's code has a half of an address in a register, and
     *  Ghidra a reference to the function that starts there: the first. */
    private static void halves(Program p, TaskMonitor m) throws CancelledException {
        Set<Integer> types = HALF.get(p.getLanguage().getProcessor().toString());
        if (types == null || !p.getRelocationTable().isRelocatable()) return;
        ReferenceManager refs = p.getReferenceManager();
        for (Iterator<Relocation> it = p.getRelocationTable().getRelocations(); it.hasNext(); ) {
            m.checkCancelled();
            Relocation r = it.next();
            Instruction in = types.contains(r.getType()) ? p.getListing().getInstructionContaining(r.getAddress()) : null;
            if (in == null) continue;
            for (Reference to : refs.getReferencesFrom(in.getMinAddress())) {
                if (to.isMemoryReference() && to.getReferenceType().isData() && to.getSource() == SourceType.ANALYSIS) refs.delete(to);
            }
        }
    }

    /** Those of `f` that it has no reference to. */
    private static List<Made> of(Program p, Function f, AddressSetView once, TaskMonitor m) throws CancelledException {
        Map<Address, Map<Register, Long>> values = new HashMap<>();
        new SymbolicPropogator(p, false).flowConstants(f.getEntryPoint(), once, new ContextEvaluatorAdapter() {
            @Override
            public boolean evaluateContext(VarnodeContext context, Instruction in) {
                for (Register r : completes(p, in)) {
                    Varnode v = context.getRegisterVarnodeValue(r);
                    if (v != null && context.isConstant(v)) values.computeIfAbsent(in.getMinAddress(), k -> new HashMap<>()).putIfAbsent(r, v.getOffset());
                }
                return false;
            }
        }, false, m);
        if (values.isEmpty()) return List.of();
        ReferenceManager refs = p.getReferenceManager();
        Set<Address> had = new HashSet<>(), marked = new HashSet<>();
        for (Address from : refs.getReferenceSourceIterator(f.getBody(), true)) {
            for (Reference r : refs.getReferencesFrom(from)) {
                if (!r.isMemoryReference() || r.getReferenceType().isFlow()) continue;
                had.add(r.getToAddress());
                marked.add(from);
            }
        }
        List<Made> all = new ArrayList<>();
        Map<Register, Made> live = new HashMap<>();
        Set<Made> behind = new HashSet<>(); // a place jumped to: in a loop, maybe
        for (Instruction in : p.getListing().getInstructions(f.getBody(), true)) {
            m.checkCancelled();
            if (Constants.jumpedTo(p, in)) behind.addAll(live.values());
            Map<Register, Long> here = values.getOrDefault(in.getMinAddress(), Map.of());
            Set<Register> written = registers(in.getResultObjects()), read = registers(in.getInputObjects());
            Map<Register, Address> whole = new HashMap<>();
            here.forEach((r, v) -> {
                Address to = at(p, in, v);
                // one that goes on from itself in a loop is no other's address
                if (to != null && !(read.contains(r.getBaseRegister()) && behind.contains(live.get(r.getBaseRegister())))) whole.put(r.getBaseRegister(), to);
            });
            boolean known = marked.contains(in.getMinAddress()) && !otherwise(in, live.keySet()) || !whole.isEmpty();
            for (Register r : read) {
                Made of = live.get(r);
                if (of == null) continue;
                if (known) of.explained = true;
                else of.itself = true;
            }
            written.forEach(live::remove);
            whole.forEach((r, to) -> {
                Made one = new Made(in.getMinAddress(), to);
                live.put(r, one);
                if (!marked.contains(one.at)) all.add(one);
            });
        }
        List<Made> out = new ArrayList<>();
        for (Made a : all) if ((a.itself || !a.explained) && had.add(a.to)) out.add(a);
        return out;
    }

    /** The registers `in` may leave a whole address in: it adds to what
     *  another instruction made, or to the program counter. With a second
     *  register it is an index's sum, though a loop's first is known. */
    private static List<Register> completes(Program p, Instruction in) {
        if (in.getFlowType().isCall() || in.getFlowType().isJump() || in.getFlowType().isTerminal()) return List.of();
        List<Register> out = new ArrayList<>();
        for (Object o : in.getResultObjects()) {
            if (!(o instanceof Register r) || r.isProgramCounter()) continue;
            // PowerPC's are 8 bytes in a 32-bit program
            int size = r.getMinimumByteSize(), word = p.getDefaultPointerSize();
            if (size == word || size == 8 && word == 4 && r.isBaseRegister()) out.add(r);
        }
        if (out.isEmpty()) return out;
        int from = 0;
        for (Object o : in.getInputObjects()) if (o instanceof Register r && !r.isProgramCounter()) from++;
        if (from > 1) return List.of();
        boolean adds = in.getMnemonicString().equals("adr"), reads = adds;
        for (PcodeOp op : in.getPcode()) {
            switch (op.getOpcode()) {
                case PcodeOp.LOAD, PcodeOp.STORE, PcodeOp.CBRANCH -> {
                    return List.of();
                }
                case PcodeOp.INT_ADD, PcodeOp.INT_SUB, PcodeOp.INT_OR -> adds = true;
                default -> {}
            }
            for (Varnode v : op.getInputs()) reads |= v.isRegister();
        }
        return adds && reads ? out : List.of();
    }

    private static Set<Register> registers(Object[] of) {
        Set<Register> out = new HashSet<>();
        for (Object o : of) if (o instanceof Register r) out.add(r.getBaseRegister());
        return out;
    }

    /** `in` writes one of `of` to memory, or goes by the sum of two
     *  registers: an index, of which Ghidra has a loop's first. */
    private static boolean otherwise(Instruction in, Set<Register> of) {
        Map<Varnode, Set<Varnode>> by = new HashMap<>(); // a temporary: the registers in it
        for (PcodeOp op : in.getPcode()) {
            Varnode out = op.getOutput();
            boolean stores = op.getOpcode() == PcodeOp.STORE;
            if (stores || op.getOpcode() == PcodeOp.LOAD) {
                if (in(by, op.getInput(1)).size() > 1) return true;
            } else if (out != null) {
                Set<Varnode> all = new HashSet<>();
                for (Varnode v : op.getInputs()) all.addAll(in(by, v));
                if (out.isRegister() && all.size() > 1) return true;
                by.put(out, all);
            }
            if (!stores && (out == null || !out.isAddress())) continue;
            for (Varnode v : in(by, stores ? op.getInput(2) : op.getInput(0))) {
                Register r = in.getProgram().getLanguage().getRegister(v.getAddress(), v.getSize());
                if (r != null && of.contains(r.getBaseRegister())) return true;
            }
        }
        return false;
    }

    private static Set<Varnode> in(Map<Varnode, Set<Varnode>> by, Varnode v) {
        return v.isRegister() ? Set.of(v) : by.getOrDefault(v, Set.of());
    }

    /** The place `v` is, which `in` made; null when it is none, or more
     *  likely a number: in the middle of code, or where nothing starts in a
     *  program that can be anywhere, whose addresses go by its own. */
    private static Address at(Program p, Instruction in, long v) {
        Address to;
        try {
            int size = p.getDefaultPointerSize();
            to = p.getAddressFactory().getDefaultAddressSpace().getAddress(size == 4 ? v & 0xffffffffL : v);
        } catch (AddressOutOfBoundsException e) {
            return null;
        }
        MemoryBlock b = p.getMemory().getBlock(to);
        if (b == null || !b.isLoaded() || Prog.metaBlock(b)) return null;
        Address code = PseudoDisassembler.getNormalizedDisassemblyAddress(p, to); // Thumb's low bit
        if (p.getFunctionManager().getFunctionAt(code) != null) return code;
        if (p.getListing().getInstructionContaining(to) != null) return null;
        return byItself(p, in) || !p.getRelocationTable().isRelocatable() || starts(p, to) ? to : null;
    }

    /** `in` makes nothing but addresses: it has one, goes by the program
     *  counter, or adds to `adrp`'s. */
    private static boolean byItself(Program p, Instruction in) {
        if (p.getLanguage().getProcessor().toString().equals("AARCH64")) return in.getMnemonicString().startsWith("ad");
        for (Object o : in.getInputObjects()) if (o instanceof Register r && r.isProgramCounter()) return true;
        for (int i = 0; i < in.getNumOperands(); i++) for (Object o : in.getOpObjects(i)) if (o instanceof Address) return true;
        return false;
    }

    private static boolean starts(Program p, Address a) {
        return p.getSymbolTable().hasSymbol(a) || p.getListing().getDefinedDataAt(a) != null;
    }
}
