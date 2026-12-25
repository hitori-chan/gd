package bridge.btf;

import java.io.File;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import bridge.Err;
import bridge.Req;
import bridge.work.Baseline;

import ghidra.program.database.function.OverlappingFunctionException;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.lang.CompilerSpec;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Function.FunctionUpdateType;
import ghidra.program.model.listing.FunctionManager;
import ghidra.program.model.listing.ParameterImpl;
import ghidra.program.model.listing.Program;
import ghidra.program.model.listing.ReturnParameterImpl;
import ghidra.program.model.listing.Variable;
import ghidra.program.model.mem.MemoryAccessException;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.symbol.SourceType;
import ghidra.program.model.symbol.Symbol;
import ghidra.util.exception.CancelledException;
import ghidra.util.exception.DuplicateNameException;
import ghidra.util.exception.InvalidInputException;
import ghidra.util.task.TaskMonitor;

/** After analysis: the prototypes and types of a Linux kernel, one of its
 *  modules or an eBPF program, by its BTF, which Ghidra (12.2) doesn't read.
 *  A module's functions, and those it calls of its kernel, need the
 *  kernel's. The analysis has no use for them, and would take several times
 *  as long: the decompiler reads each type that a function's lead to,
 *  thousands of structures in most of a module's. */
public final class Kernel {
    private Kernel() {}

    /** Whose BTF a module was read with, for the next import of it. */
    private static final String FROM = "Kernel BTF";

    /** The kernel a program that is imported again was read with, or null. */
    public static String of(Map<String, String> metadata) {
        return metadata.get(FROM);
    }

    /** What it added, by count: with the kernel of the request, else with
     *  the one it had `before`, if that is still there, else by itself. */
    public static Map<String, Integer> read(Req r, Program p, String before) throws Exception {
        String given = r.opt("btf");
        if (given != null || before == null) return with(r, p, given);
        try {
            return with(r, p, before);
        } catch (Err | IOException e) {
            r.notes.add(e.getMessage() + ": it has none of its types now; --fresh --btf VMLINUX names the kernel");
            Req.tx(p, "gd BTF", () -> remember(p, before)); // it may be back
            return Map.of();
        }
    }

    private static Void remember(Program p, String kernel) {
        p.getOptions(Program.PROGRAM_INFO).setString(FROM, kernel);
        return null;
    }

    private static Map<String, Integer> with(Req r, Program p, String kernel) throws Exception {
        byte[] own = bytes(p, ".BTF"), near = bytes(p, ".BTF.base");
        String name = p.getName(), of = own == null ? release(p) : null;
        if (own == null) {
            if (kernel == null) return Map.of();
            if (of == null) throw Err.badArgs(name + " has no BTF for --btf to complete, and is no module").hint("`gd open FILE` without --btf");
        }
        if (p.getMemory().getBlock(".debug_info") != null) {
            if (kernel != null) r.notes.add(name + " has debug information, which says more: its BTF isn't read");
            return Map.of();
        }
        Btf all;
        if (kernel == null) {
            try {
                all = new Btf(own, near == null ? null : new Btf(near, null));
                if (near != null && !all.base().whole()) throw Err.badArgs("cannot read the BTF: its .BTF.base is broken");
                if (near != null && all.whole()) all.base().sound();
                if (all.whole()) all.sound();
            } catch (Err e) {
                r.notes.add(e.getMessage() + ": no types are from it");
                return Map.of();
            }
            if (!all.whole() || near != null) {
                r.notes.add(name + " has types and prototypes (BTF) that go with its kernel's: `gd open " + name
                    + " --fresh --btf VMLINUX` reads them, with /sys/kernel/btf/vmlinux for a module of the running kernel");
                if (!all.whole()) return Map.of();
            }
        } else {
            all = of(r, name, kernel, own, near, of);
        }
        Baseline.Before before = Baseline.now(p);
        Map<String, Integer> found;
        try {
            found = Req.tx(p, "gd BTF", () -> {
                if (kernel != null) remember(p, kernel);
                Map<String, Integer> read = new Reading(p, all, r.m).run(own != null);
                Baseline.add(p, before, read);
                return read;
            });
        } catch (CancelledException e) {
            throw e;
        } catch (RuntimeException | StackOverflowError e) {
            // Ghidra refuses a type no compiler makes: a structure in itself.
            Err why = e instanceof Err x ? x : Err.badArgs(e instanceof StackOverflowError ? Btf.TOO_DEEP
                : "cannot read the BTF: " + String.valueOf(e.getMessage()).replaceFirst("\\.$", ""));
            if (kernel != null) throw why;
            r.notes.add(why.getMessage() + ": no types are from it");
            return Map.of();
        }
        p.clearUndo(); // as after the analysis: they are no one's edits
        return found;
    }

    /** A module's, on its kernel's; a module without any, of the release
     *  `of`, has its kernel's alone. */
    private static Btf of(Req r, String name, String kernel, byte[] own, byte[] near, String of) throws Exception {
        File f = new File(kernel);
        if (!f.isFile()) throw Err.badArgs("the kernel's file isn't there: " + kernel).hint("--btf VMLINUX names another");
        Btf base = Btf.kernel(f);
        if (own == null) {
            String its = Btf.release(f);
            if (its == null) r.notes.add(kernel + " doesn't say its release: the prototypes are right if it is " + of + ", as " + name + " is");
            else if (!its.equals(of)) throw Err.badArgs(name + " is of Linux " + of + ", and " + kernel + " is " + its).hint("--btf takes the very build it was made with");
            return base;
        }
        Btf all = near == null ? new Btf(own, base) : Btf.outside(own, near, base);
        if (!all.whole()) throw Err.badArgs(name + " is not a module of the kernel in " + kernel).hint("--btf takes the very build it was made with");
        all.sound();
        if (all.unknown() > 0) r.notes.add(all.unknown() + " of the kernel's types " + name + " was built with are not in " + kernel
            + ", or have another size there: they have no members");
        return all;
    }

    private static byte[] bytes(Program p, String block) throws MemoryAccessException {
        MemoryBlock in = p.getMemory().getBlock(block);
        if (in == null || !in.isInitialized()) return null;
        byte[] b = new byte[(int) in.getSize()];
        in.getBytes(in.getStart(), b);
        return b;
    }

    /** The release a module says it is for, or null. */
    private static String release(Program p) throws MemoryAccessException {
        byte[] info = bytes(p, ".modinfo");
        if (info == null) return null;
        for (String s : new String(info, StandardCharsets.UTF_8).split("\0")) {
            if (s.startsWith("vermagic=")) return s.substring("vermagic=".length()).split(" ")[0];
        }
        return null;
    }

    private static final class Reading {
        private final Program p;
        private final Btf b;
        private final BtfTypes types;
        private final TaskMonitor m;
        private final Silent silent;
        private int prototypes;

        Reading(Program p, Btf b, TaskMonitor m) {
            this.p = p;
            this.b = b;
            this.m = m;
            types = new BtfTypes(b, p.getDataTypeManager(), m);
            silent = new Silent(p, m);
        }

        /** `module`: it has BTF of its own, and not its kernel's alone. */
        Map<String, Integer> run(boolean module) throws CancelledException {
            Map<String, Integer> own = module ? b.functions() : Map.of();
            List<Runnable> set = new ArrayList<>();
            for (Function f : p.getFunctionManager().getFunctions(true)) {
                m.checkCancelled();
                if (f.isThunk() || f.isExternal() || outside(f.getEntryPoint())) continue;
                for (Symbol s : p.getSymbolTable().getSymbols(f.getEntryPoint())) {
                    Integer id = own.get(s.getName());
                    if (id == null) continue;
                    if (says(f, b.to(id), true)) set.add(prototype(f, b.to(id)));
                    break;
                }
            }
            imports(set, b.base() == null ? b.functions() : b.base().functions());
            // A kernel has too many that nothing here leads to; a module's or
            // an eBPF program's own may be what its code is about.
            boolean few = b.base() != null || p.getLanguage().getProcessor().toString().equals("eBPF");
            types.finish();
            if (module && few) types.own();
            for (Runnable one : set) {
                m.checkCancelled();
                one.run();
            }
            Map<String, Integer> out = new LinkedHashMap<>();
            out.put("btf_types", types.count());
            out.put("btf_prototypes", prototypes);
            return out;
        }

        private boolean outside(Address a) {
            MemoryBlock in = p.getMemory().getBlock(a);
            return in != null && in.isExternalBlock();
        }

        /** What a module calls of its kernel, or an eBPF program: only the
         *  `known` say that they are functions. */
        private void imports(List<Runnable> set, Map<String, Integer> known) throws CancelledException {
            FunctionManager fm = p.getFunctionManager();
            for (MemoryBlock in : p.getMemory().getBlocks()) {
                if (!in.isExternalBlock()) continue;
                for (Symbol s : p.getSymbolTable().getPrimarySymbolIterator(new AddressSet(in.getStart(), in.getEnd()), true)) {
                    m.checkCancelled();
                    Integer id = known.get(s.getName());
                    if (id == null) continue;
                    Address a = s.getAddress();
                    Function f = fm.getFunctionAt(a);
                    try {
                        // the loader takes some for data
                        if (f == null) p.getListing().clearCodeUnits(a, a, false);
                        if (f == null) f = fm.createFunction(s.getName(), a, new AddressSet(a), SourceType.IMPORTED);
                    } catch (InvalidInputException | OverlappingFunctionException e) {
                        continue;
                    }
                    if (says(f, b.to(id), false)) set.add(prototype(f, b.to(id)));
                }
            }
        }

        /** Not so for one in assembly: its `void f(void)` says nothing. */
        private boolean says(Function f, int proto, boolean here) throws CancelledException {
            return b.count(proto) > 0 || b.to(proto) != Btf.VOID || !silent.takes(f, here);
        }

        private Runnable prototype(Function f, int proto) {
            String of = f.getName();
            var result = types.value(b.to(proto), of + "_result");
            var args = types.parameters(proto).stream().map(a -> Map.entry(a, types.value(a.type(), of + "_" + a.name()))).toList();
            return () -> {
                try {
                    List<Variable> all = new ArrayList<>();
                    for (var a : args) all.add(new ParameterImpl(a.getKey().name(), a.getValue(), p));
                    boolean more = types.variadic(proto);
                    f.updateFunction(convention(more), new ReturnParameterImpl(result, p), all, FunctionUpdateType.DYNAMIC_STORAGE_FORMAL_PARAMS,
                        true, SourceType.IMPORTED);
                    f.setVarArgs(more);
                    prototypes++;
                } catch (DuplicateNameException | InvalidInputException e) {
                    // it keeps the one Ghidra finds
                }
            };
        }

        /** A 32-bit x86 kernel passes three in registers. */
        private String convention(boolean variadic) {
            String regparm = "__regparm3";
            boolean has = !variadic && p.getCompilerSpec().getCallingConvention(regparm) != null;
            return has ? regparm : CompilerSpec.CALLING_CONVENTION_default;
        }
    }
}
