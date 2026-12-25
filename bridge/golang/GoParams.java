package bridge.golang;

import java.util.*;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import ghidra.app.util.bin.format.golang.GoFunctionFixup;
import ghidra.app.util.bin.format.golang.rtti.GoFuncData;
import ghidra.app.util.bin.format.golang.rtti.GoRttiMapper;
import ghidra.program.model.address.Address;
import ghidra.program.model.data.AbstractIntegerDataType;
import ghidra.program.model.data.DataType;
import ghidra.program.model.data.DoubleDataType;
import ghidra.program.model.data.FloatDataType;
import ghidra.program.model.data.FunctionDefinitionDataType;
import ghidra.program.model.data.ParameterDefinition;
import ghidra.program.model.data.ParameterDefinitionImpl;
import ghidra.program.model.data.Undefined;
import ghidra.program.model.lang.Register;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Parameter;
import ghidra.program.model.listing.Program;
import ghidra.program.model.pcode.PcodeOp;
import ghidra.program.model.pcode.Varnode;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.SourceType;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

/** Every parameter of a Go function. Go's tables type a method an interface
 *  could call, and Ghidra knows the standard library of the Go versions it
 *  supports; of the program's own functions it has the receiver at most,
 *  and of a newer Go's an old signature. But a Go function says how many
 *  words it takes, twice: before it calls runtime.morestack it stores the
 *  registers that hold its arguments, each to its slot, in order; and for a
 *  stack trace the program keeps each argument's size. */
final class GoParams {
    private GoParams() {}

    /** One argument register's use: the `index`th of its kind, `size` bytes
     *  of it, kept at `slot` above the stack pointer. */
    record Word(long slot, int size, boolean real, int index) {}

    private static final Set<String> CHECKS = Set.of("runtime.morestack", "runtime.morestack_noctxt");
    private static final Pattern SIZE = Pattern.compile("\\d+");
    /** Instructions before the stack check's call that can store registers. */
    private static final int WINDOW = 48;

    /** Set the parameters of each function whose own are others; how many. */
    static int all(Program p, GoRttiMapper go, TaskMonitor m) throws Exception {
        GoParams.Registers regs = new Registers(go.getRegInfo().getIntRegisters(), go.getRegInfo().getFloatRegisters(),
            p.getCompilerSpec().getStackPointer());
        if (regs.ints.isEmpty() || go.getGoVer().getMinor() < 18) return 0; // all on the stack; another record
        List<GoFuncData> funcs = go.getAllFunctions();
        Map<Address, Address> checks = checks(p, funcs, m);
        int n = 0;
        for (GoFuncData fd : funcs) {
            m.checkCancelled();
            if (!fd.getFlags().isEmpty()) continue; // assembly
            Function f = p.getFunctionManager().getFunctionAt(fd.getFuncAddress());
            if (f == null || f.isThunk() || f.getSignatureSource().isHigherPriorityThan(SourceType.IMPORTED)
                || GoRttiMapper.isAbi0Func(f.getEntryPoint(), p)) continue;
            List<Word> words = words(p, fd, f, checks.get(f.getEntryPoint()), regs);
            if (words != null && set(go, f, words, regs)) n++;
        }
        return n;
    }

    /** Each function's call of the stack check. */
    private static Map<Address, Address> checks(Program p, List<GoFuncData> funcs, TaskMonitor m) throws CancelledException {
        Map<Address, Address> out = new HashMap<>();
        for (GoFuncData fd : funcs) {
            if (!CHECKS.contains(fd.getName())) continue;
            for (Reference r : p.getReferenceManager().getReferencesTo(fd.getFuncAddress())) {
                m.checkCancelled();
                if (!r.getReferenceType().isCall()) continue;
                Function f = p.getFunctionManager().getFunctionContaining(r.getFromAddress());
                if (f != null) out.putIfAbsent(f.getEntryPoint(), r.getFromAddress());
            }
        }
        return out;
    }

    /** The words `f` takes, all in registers; null when that isn't known. */
    private static List<Word> words(Program p, GoFuncData fd, Function f, Address check, Registers regs) throws Exception {
        List<Word> words = check == null ? null : spills(p, check, regs);
        if (words == null) words = traced(fd, f, regs);
        if (words == null) return null;
        // The bytes of the slots, and of arguments and results on the stack:
        // with one of those, more than the words'.
        int args = p.getMemory().getInt(fd.getStructureContext().getStructureAddress().add(8));
        int w = p.getDefaultPointerSize();
        long end = 0;
        for (Word x : words) end = Math.max(end, x.slot + x.size);
        return args == (end + w - 1) / w * w ? words : null;
    }

    /** What the block that calls the stack check stores first, as offsets
     *  from the first slot; null when that isn't all it does. */
    static List<Word> spills(Program p, Address call, Registers regs) {
        List<Word> words = new ArrayList<>();
        Instruction in = p.getListing().getInstructionAt(call);
        for (int i = 0; in != null && !jumpedTo(p, in.getAddress()); i++) {
            Address from = in.getAddress();
            in = in.getPrevious();
            if (i == WINDOW || in == null || !from.equals(in.getFallThrough()) || !regs.stores(in, words)) return null;
        }
        if (in == null) return null;
        words.sort(Comparator.comparingLong(Word::slot));
        int ints = 0, reals = 0;
        for (Word x : words) {
            if (x.index != (x.real ? reals++ : ints++)) return null;
        }
        return words;
    }

    /** The prologue's check jumps there. */
    private static boolean jumpedTo(Program p, Address a) {
        for (Reference r : p.getReferenceManager().getReferencesTo(a)) {
            if (r.getReferenceType().isJump() && r.getReferenceType().isConditional()) return true;
        }
        return false;
    }

    /** What a stack trace would print, for a function without a stack check:
     *  it says no word's kind, so only where the code has no float
     *  register; null when it leaves some out. */
    private static List<Word> traced(GoFuncData fd, Function f, Registers regs) throws Exception {
        String s = fd.recoverFunctionSignature();
        String head = "func " + fd.getName() + "(";
        if (!s.startsWith(head) || s.contains("...") || s.contains("???,") || s.contains("???}")) return null;
        String list = s.substring(head.length(), s.lastIndexOf(')'));
        if (list.contains("???")) return null;
        List<Word> words = new ArrayList<>();
        long at = 0;
        for (Matcher x = SIZE.matcher(list); x.find();) {
            int size = Integer.parseInt(x.group());
            if (size == 0 || size > 8 || words.size() == regs.ints.size()) return null;
            at = (at + size - 1) / size * size;
            words.add(new Word(at, size, false, words.size()));
            at += size;
        }
        return regs.usesReals(f) ? null : words;
    }

    /** Give `f` these words, the parameters it has kept as far as they are
     *  the first of them; whether that changes it. */
    private static boolean set(GoRttiMapper go, Function f, List<Word> words, Registers regs) throws Exception {
        List<ParameterDefinition> all = new ArrayList<>();
        int at = 0;
        Parameter[] old = f.getParameters();
        for (Parameter x : old) {
            boolean context = GoFunctionFixup.isClosureContext(x);
            int n = context ? 0 : regs.count(x.getVariableStorage().getVarnodes(), words.subList(at, words.size()));
            if (n < 0) break;
            at += n;
            all.add(new ParameterDefinitionImpl(x.getName(), x.getFormalDataType(), x.getComment()));
        }
        boolean known = f.getSignatureSource() != SourceType.DEFAULT;
        if (known && at == words.size() && all.size() == old.length) return false;
        int kept = all.size();
        List<Word> rest = words.subList(at, words.size());
        for (Word x : rest) {
            // Integers first: Ghidra passes one of no known type on the stack.
            DataType t = !x.real ? AbstractIntegerDataType.getUnsignedDataType(x.size, null)
                : x.size == 8 ? DoubleDataType.dataType : FloatDataType.dataType;
            all.add(new ParameterDefinitionImpl(null, t, null));
        }
        FunctionDefinitionDataType sig = new FunctionDefinitionDataType(f, true);
        sig.setArguments(all.toArray(ParameterDefinition[]::new));
        new GoFunctionFixup(f, sig, go.getDefaultCallingConventionName(), go.newStorageAllocator()).apply();
        for (int i = 0; i < rest.size(); i++) {
            if (rest.get(i).real) continue;
            Parameter x = f.getParameter(kept + i);
            x.setDataType(Undefined.getUndefinedDataType(rest.get(i).size), x.getVariableStorage(), true, SourceType.IMPORTED);
        }
        return true;
    }

    /** The registers Go passes arguments in, in order. */
    record Registers(List<Register> ints, List<Register> reals, Register sp) {
        /** The argument register `v` is the low bytes of: its index among
         *  its kind, a float one's as ~index; null for another. */
        private Integer index(Varnode v) {
            if (!v.isRegister()) return null;
            for (int i = 0; i < ints.size(); i++) {
                if (ints.get(i).getAddress().equals(v.getAddress())) return i;
            }
            for (int i = 0; i < reals.size(); i++) {
                if (reals.get(i).getAddress().equals(v.getAddress())) return ~i;
            }
            return null;
        }

        /** Add the argument registers `in` stores above the stack pointer;
         *  false when it does more than that or a move. */
        boolean stores(Instruction in, List<Word> words) {
            Map<Varnode, Long> at = new HashMap<>(); // offsets from the stack pointer
            Map<Address, Varnode> copies = new HashMap<>(); // by address: `strb` stores the copy's low byte
            Varnode stack = new Varnode(sp.getAddress(), sp.getMinimumByteSize());
            at.put(stack, 0L);
            for (PcodeOp op : in.getPcode()) {
                Varnode a = op.getNumInputs() == 0 ? null : op.getInput(0), out = op.getOutput();
                if (stack.equals(out)) return false;
                switch (op.getOpcode()) {
                    case PcodeOp.COPY, PcodeOp.SUBPIECE, PcodeOp.INT_ZEXT -> {
                        if (at.containsKey(a)) at.put(out, at.get(a));
                        copies.put(out.getAddress(), copies.getOrDefault(a.getAddress(), a));
                    }
                    case PcodeOp.INT_ADD -> {
                        Varnode b = op.getInput(1);
                        if (at.containsKey(a) && b.isConstant()) at.put(out, at.get(a) + b.getOffset());
                        else if (at.containsKey(b) && a.isConstant()) at.put(out, at.get(b) + a.getOffset());
                    }
                    case PcodeOp.STORE -> {
                        Long to = at.get(op.getInput(1));
                        Varnode v = op.getInput(2);
                        Integer i = index(copies.getOrDefault(v.getAddress(), v));
                        if (to == null || i == null) return false;
                        words.add(new Word(to - sp.getMinimumByteSize(), v.getSize(), i < 0, i < 0 ? ~i : i));
                    }
                    default -> {
                        return false;
                    }
                }
            }
            return true;
        }

        /** How many of `words`' first a parameter kept in `storage` takes;
         *  -1 when it takes others. */
        int count(Varnode[] storage, List<Word> words) {
            if (storage.length > words.size()) return -1;
            Set<Integer> has = new HashSet<>(), wants = new HashSet<>();
            for (Varnode v : storage) {
                Integer i = index(v);
                if (i == null) return -1;
                has.add(i);
            }
            for (Word x : words.subList(0, storage.length)) wants.add(x.real ? ~x.index : x.index);
            return has.equals(wants) ? storage.length : -1;
        }

        /** Whether `f`'s code names a float register. */
        boolean usesReals(Function f) {
            for (Instruction in : f.getProgram().getListing().getInstructions(f.getBody(), true)) {
                for (int i = 0; i < in.getNumOperands(); i++) {
                    for (Object o : in.getOpObjects(i)) {
                        if (o instanceof Register r && reals.stream().anyMatch(x -> x.contains(r))) return true;
                    }
                }
            }
            return false;
        }
    }
}
