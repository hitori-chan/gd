package bridge.xnu;

import java.util.*;

import bridge.code.Ranges;
import bridge.cxx.Mangled;
import bridge.cxx.Ptrauth;
import bridge.program.Bytes;
import bridge.program.Calls;
import bridge.program.Names;

import ghidra.app.cmd.disassemble.DisassembleCommand;
import ghidra.app.cmd.function.CreateFunctionCmd;
import ghidra.app.util.NamespaceUtils;
import ghidra.app.util.demangler.DemangledObject;
import ghidra.app.util.opinion.MachoLoader;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.data.DataType;
import ghidra.program.model.data.FunctionDefinitionDataType;
import ghidra.program.model.data.ParameterDefinition;
import ghidra.program.model.data.ParameterDefinitionImpl;
import ghidra.program.model.lang.CompilerSpec;
import ghidra.program.model.listing.CommentType;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Function.FunctionUpdateType;
import ghidra.program.model.listing.FunctionManager;
import ghidra.program.model.listing.GhidraClass;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Parameter;
import ghidra.program.model.listing.ParameterImpl;
import ghidra.program.model.listing.Program;
import ghidra.program.model.listing.ReturnParameterImpl;
import ghidra.program.model.listing.VariableUtilities;
import ghidra.program.model.symbol.Namespace;
import ghidra.program.model.symbol.RefType;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.SourceType;
import ghidra.program.model.symbol.Symbol;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

/** The recovery pass that reads dispatch tables: what they say, put in the
 *  program. An external method's handler with no name gets one from its
 *  selector (`AGXDeviceUserClient::externalMethod_263`), one with no
 *  prototype IOKit's, and one with no comment what its entry checks. A
 *  system call's or a mach trap's gets the name the kernel keeps, a MIG
 *  routine a comment with its message ID. The tables get their structures'
 *  types. All of it is analysis's (SourceType.ANALYSIS), and what has a
 *  name, a comment or a type keeps it. */
public final class Dispatch {
    private final Program p;
    private final TaskMonitor m;
    private final DispatchTypes types;

    private Dispatch(Program p, TaskMonitor m) {
        this.p = p;
        this.m = m;
        types = new DispatchTypes(p);
    }

    /** Run the pass (in a transaction), adding what it did to `counts`. */
    public static void run(Program p, TaskMonitor m, Map<String, Integer> counts) throws CancelledException {
        Dispatch d = new Dispatch(p, m);
        d.dispatchers();
        Map<Function, Map<Address, ExternalMethods.Kind>> calls = ExternalMethods.calls(p, m);
        d.passedOn(calls);
        for (ExternalMethods.Table t : ExternalMethods.of(p, calls, m)) {
            m.checkCancelled();
            d.table(t, counts);
        }
        d.system(counts);
    }

    /** The two methods tables are handed to, as XNU declares them: the
     *  demangler leaves out their `this`, which shifts every argument of
     *  their calls in the C. */
    private void dispatchers() {
        for (Symbol s : ExternalMethods.members(p, "IOUserClient2022", "dispatchExternalMethod")) {
            method(s, "selector", "arguments", "dispatchArray", "dispatchArrayCount", "target", "reference");
        }
        for (Symbol s : ExternalMethods.members(p, "IOUserClient", "externalMethod")) method(s, OLDER);
    }

    private static final String[] OLDER = {"selector", "arguments", "dispatch", "target", "reference"};

    private void method(Symbol s, String... names) {
        Function f = p.getFunctionManager().getFunctionAt(s.getAddress());
        while (f != null && f.isThunk()) f = f.getThunkedFunction(false);
        if (f == null || f.getSignatureSource() == SourceType.USER_DEFINED) return;
        try {
            if (!(f.getParentNamespace() instanceof GhidraClass)) NamespaceUtils.convertNamespaceToClass(f.getParentNamespace());
            prototype(f, CompilerSpec.CALLING_CONVENTION_thiscall, takes(), names);
        } catch (Exception e) {
            // it stays as it is
        }
    }

    /** What the two methods and the handlers take, by name. */
    private Map<String, DataType> takes() {
        DataType any = types.to(DispatchTypes.VOID);
        return Map.of("this", any, "selector", DispatchTypes.U32, "arguments", types.to(types.arguments()),
            "dispatchArray", types.to(types.entry(ExternalMethods.Kind.NEW)), "dispatchArrayCount", DispatchTypes.U64,
            "dispatch", types.to(types.entry(ExternalMethods.Kind.OLD)), "target", any, "reference", any);
    }

    /** The prototype of a base's `externalMethod` at its virtual calls: a
     *  client hands most of its arguments on as it got them, and of an
     *  indirect call with no prototype the decompiler drops those, and with
     *  them the dispatch. */
    private void passedOn(Map<Function, Map<Address, ExternalMethods.Kind>> calls) throws CancelledException {
        for (Map.Entry<Function, Map<Address, ExternalMethods.Kind>> c : calls.entrySet()) {
            for (Map.Entry<Address, ExternalMethods.Kind> at : c.getValue().entrySet()) {
                m.checkCancelled();
                Instruction in = p.getListing().getInstructionAt(at.getKey());
                if (at.getValue() != ExternalMethods.Kind.OLD || in == null || !in.getFlowType().isComputed() || Calls.typed(p, at.getKey())) continue;
                Map<String, DataType> of = takes();
                List<ParameterDefinition> all = new ArrayList<>(List.of(new ParameterDefinitionImpl("this", of.get("this"), null)));
                for (String n : OLDER) all.add(new ParameterDefinitionImpl(n, of.get(n), null));
                FunctionDefinitionDataType f = new FunctionDefinitionDataType("externalMethod", p.getDataTypeManager());
                f.setReturnType(DispatchTypes.INT);
                f.setArguments(all.toArray(ParameterDefinition[]::new));
                try {
                    Calls.type(c.getKey(), at.getKey(), f);
                } catch (Exception e) {
                    // it stays as it is
                }
            }
        }
    }

    /** `f` returns an int and takes `names` (`__thiscall`: and `this`). */
    private void prototype(Function f, String convention, Map<String, DataType> of, String... names) {
        try {
            List<Parameter> all = new ArrayList<>();
            for (String n : names) all.add(new ParameterImpl(n, of.get(n), p, SourceType.ANALYSIS));
            f.updateFunction(convention, new ReturnParameterImpl(DispatchTypes.INT, p), all,
                FunctionUpdateType.DYNAMIC_STORAGE_FORMAL_PARAMS, true, SourceType.ANALYSIS);
        } catch (Exception e) {
            // it stays as it is
        }
    }

    private void table(ExternalMethods.Table t, Map<String, Integer> counts) throws CancelledException {
        Map<Address, List<ExternalMethods.Entry>> by = new LinkedHashMap<>();
        for (ExternalMethods.Entry e : t.entries()) if (e.handler() != null) by.computeIfAbsent(e.handler(), k -> new ArrayList<>()).add(e);
        make(by.keySet());
        boolean found = types.apply(t.at(), types.entry(t.kind()), t.kind().size, t.count());
        int named = 0;
        for (Map.Entry<Address, List<ExternalMethods.Entry>> h : by.entrySet()) {
            Function f = p.getFunctionManager().getFunctionAt(h.getKey());
            if (f == null) continue;
            if (t.cls() != null && f.getSymbol().getSource() == SourceType.DEFAULT && !named(f) && name(f, t, h.getValue())) named++;
            if (f.getSignatureSource() == SourceType.DEFAULT && !f.isThunk()) {
                Map<String, DataType> of = new HashMap<>(takes());
                of.put("target", target(t));
                prototype(f, null, of, "target", "reference", "arguments");
            }
            found |= note(f, comment(t, h.getValue()));
        }
        if (found || named > 0) counts.merge("dispatch_tables", 1, Integer::sum);
        if (named > 0) counts.merge("external_methods_named", named, Integer::sum);
    }

    /** Say `text` where `f` starts, unless something is said there; under
     *  the demangler's, which is the function's name as it was declared. */
    private boolean note(Function f, String text) {
        String said = f.getComment();
        if (said != null) {
            String mangled = Ptrauth.mangledAt(p, f.getEntryPoint());
            DemangledObject d = mangled == null ? null : Names.demangle(p, Mangled.itanium(mangled));
            if (d == null || !said.equals(d.getOriginalDemangled())) return false;
        }
        p.getListing().setComment(f.getEntryPoint(), CommentType.PLATE, said == null ? text : said + "\n" + text);
        return true;
    }

    /** Make functions of the handlers that are none: of their first
     *  instructions, then of all they run to. A body ends where another
     *  function starts, and one handler may jump to another (`pwrite` to
     *  `pwrite_nocancel`). */
    private void make(Collection<Address> handlers) throws CancelledException {
        FunctionManager fm = p.getFunctionManager();
        List<Function> made = new ArrayList<>();
        for (Address a : handlers) {
            m.checkCancelled();
            Function in = fm.getFunctionContaining(a);
            if (in != null && (in.getEntryPoint().equals(a) || !jumpedTo(a))) continue;
            if (p.getListing().getInstructionAt(a) == null) new DisassembleCommand(a, null, true).applyTo(p, m);
            Instruction first = p.getListing().getInstructionAt(a);
            if (first != null && new CreateFunctionCmd(null, a, new AddressSet(a, first.getMaxAddress()), SourceType.DEFAULT).applyTo(p, m)) {
                made.add(fm.getFunctionAt(a));
            }
        }
        for (Function f : made) CreateFunctionCmd.fixupFunctionBody(p, f, m);
    }

    /** Code inside a function that only plain jumps reach: another's, which
     *  its own ends with. */
    private boolean jumpedTo(Address a) {
        Instruction in = p.getListing().getInstructionAt(a);
        if (in == null || in.getFallFrom() != null) return false;
        boolean jumped = false;
        for (Reference r : p.getReferenceManager().getReferencesTo(a)) {
            if (!r.getReferenceType().isFlow()) continue;
            if (r.getReferenceType() != RefType.UNCONDITIONAL_JUMP) return false;
            jumped = true;
        }
        return jumped;
    }

    /** `f` has the name of what it jumps to. */
    private static boolean named(Function f) {
        return f.isThunk() && f.getThunkedFunction(true).getSymbol().getSource() != SourceType.DEFAULT;
    }

    private boolean name(Function f, ExternalMethods.Table t, List<ExternalMethods.Entry> of) {
        long first = of.get(0).selector(), last = of.get(of.size() - 1).selector();
        Namespace cls = t.by().getParentNamespace();
        String name = "externalMethod_" + first + (last == first ? "" : "_" + last);
        // another table of the class has its own for the selector
        if (!p.getSymbolTable().getSymbols(name, cls).isEmpty()) name += "_" + f.getEntryPoint();
        try {
            f.getSymbol().setNameAndNamespace(name, cls, SourceType.ANALYSIS);
            return true;
        } catch (Exception e) {
            return false;
        }
    }

    /** What the handlers' `target` points to: the client, when it is. */
    private DataType target(ExternalMethods.Table t) {
        DataType c = t.own() && t.by().getParentNamespace() instanceof GhidraClass g
            ? VariableUtilities.findExistingClassStruct(g, p.getDataTypeManager()) : null;
        return types.to(c != null ? c : DispatchTypes.VOID);
    }

    // ── a kernel's system calls, traps and MIG routines ────────────────────

    private void system(Map<String, Integer> counts) throws CancelledException {
        if (p.getDefaultPointerSize() != 8 || !MachoLoader.MACH_O_NAME.equals(p.getExecutableFormat())) return;
        SystemTables all = new SystemTables(p, m, types);
        int typed = 0, named = 0;
        for (SystemTables.Table t : all.tables) {
            if (types.apply(t.at(), t.entry(), t.size(), t.count())) typed++;
            label(t);
        }
        Map<Address, List<SystemTables.Call>> by = new LinkedHashMap<>();
        for (SystemTables.Call c : all.calls) {
            if (c.handler() != null && c.handler().getOffset() != 0) by.computeIfAbsent(c.handler(), k -> new ArrayList<>()).add(c);
        }
        make(by.keySet());
        for (Map.Entry<Address, List<SystemTables.Call>> h : by.entrySet()) {
            m.checkCancelled();
            Function f = p.getFunctionManager().getFunctionAt(h.getKey());
            if (f == null) continue; // code inside another function
            Set<String> names = new HashSet<>();
            for (SystemTables.Call c : h.getValue()) names.add(c.name());
            String only = names.size() == 1 ? names.iterator().next() : null;
            if (only != null && only.matches("\\w+") && f.getSymbol().getSource() == SourceType.DEFAULT && !named(f)) {
                try {
                    f.getSymbol().setName("_" + only, SourceType.ANALYSIS); // as its symbol would be
                    named++;
                } catch (Exception e) {
                    // it stays as it is
                }
            }
            note(f, SystemTables.Call.text(h.getValue()));
        }
        if (typed > 0) counts.merge("dispatch_tables", typed, Integer::sum);
        if (named > 0) counts.merge("system_calls_named", named, Integer::sum);
    }

    /** XNU's name for a table that has none. */
    private void label(SystemTables.Table t) {
        Symbol s = p.getSymbolTable().getPrimarySymbol(t.at());
        if (t.name() == null || s != null && s.getSource() != SourceType.DEFAULT) return;
        try {
            p.getSymbolTable().createLabel(t.at(), t.name(), SourceType.ANALYSIS).setPrimary();
        } catch (Exception e) {
            // it stays as it is
        }
    }

    // ── a handler's comment ────────────────────────────────────────────────

    /** `external method 9 of C (the T table at A, which C::externalMethod
     *  dispatches): in 2 scalars, out nothing`; entries alike together. */
    private static String comment(ExternalMethods.Table t, List<ExternalMethods.Entry> of) {
        Map<String, List<Long>> checks = new LinkedHashMap<>();
        for (ExternalMethods.Entry e : of) checks.computeIfAbsent(checks(e), k -> new ArrayList<>()).add(e.selector());
        List<String> what = new ArrayList<>();
        checks.forEach((c, s) -> what.add(checks.size() == 1 ? c : selectors(s) + ": " + c));
        return "external method" + (of.size() == 1 ? " " : "s ") + selectors(of.stream().map(ExternalMethods.Entry::selector).toList())
            + (t.cls() == null ? "" : " of " + t.cls()) + " (the " + t.kind().type + (t.count() == 0 ? "" : " table") + " at " + t.at()
            + ", which " + Names.qn(t.by()) + " dispatches): " + String.join("; ", what);
    }

    private static String selectors(List<Long> all) {
        return Ranges.text(all.stream().mapToLong(Long::longValue).toArray());
    }

    /** What an entry checks: `in 2 scalars and a 0x10-byte structure, out
     *  nothing; may run async; entitlement 'com.apple…'`. */
    private static String checks(ExternalMethods.Entry e) {
        return "in " + side(e.scalarsIn(), e.sizeIn()) + ", out " + side(e.scalarsOut(), e.sizeOut())
            + (e.async() ? "; may run async" : "") + (e.entitlement() == null ? "" : "; entitlement '" + e.entitlement() + "'");
    }

    private static String side(long scalars, long size) {
        String s = scalars == ExternalMethods.ANY ? "any scalars" : scalars == 0 ? null : scalars + (scalars == 1 ? " scalar" : " scalars");
        String b = size == ExternalMethods.ANY ? "a structure of any size" : size == 0 ? null : "a " + Bytes.hex(size) + "-byte structure";
        return s == null && b == null ? "nothing" : s == null ? b : b == null ? s : s + " and " + b;
    }
}
