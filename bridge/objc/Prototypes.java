package bridge.objc;

import java.util.*;

import bridge.program.Calls;
import bridge.program.Variadics;

import ghidra.app.util.bin.format.objc.objc1.Objc1TypeEncodings;
import ghidra.app.util.bin.format.objc.objc2.Objc2Constants;
import ghidra.program.database.SpecExtension;
import ghidra.program.model.address.Address;
import ghidra.program.model.data.DataType;
import ghidra.program.model.data.DataTypeManager;
import ghidra.program.model.data.FunctionDefinitionDataType;
import ghidra.program.model.data.ParameterDefinition;
import ghidra.program.model.data.ParameterDefinitionImpl;
import ghidra.program.model.data.StructureDataType;
import ghidra.program.model.data.VoidDataType;
import ghidra.program.model.lang.CompilerSpec;
import ghidra.program.model.lang.InjectPayload;
import ghidra.program.model.lang.InjectPayloadCallfixup;
import ghidra.program.model.lang.PcodeInjectLibrary;
import ghidra.program.model.listing.Function.FunctionUpdateType;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionManager;
import ghidra.program.model.listing.FunctionSignature;
import ghidra.program.model.listing.ParameterImpl;
import ghidra.program.model.listing.Program;
import ghidra.program.model.listing.ReturnParameterImpl;
import ghidra.program.model.listing.Variable;
import ghidra.program.model.symbol.Namespace;
import ghidra.program.model.symbol.SourceType;
import ghidra.program.model.symbol.Symbol;
import ghidra.program.model.symbol.SymbolTable;
import ghidra.util.exception.CancelledException;
import ghidra.util.exception.InvalidInputException;
import ghidra.util.task.TaskMonitor;

/** After analysis: the types of what sends messages, so that the C has each
 *  message's arguments and answer: objc_msgSend's own, the stubs', which it
 *  names too, and the retains that take their object in another register. */
public final class Prototypes {
    private Prototypes() {}

    /** The stubs' convention: a call of one passes no selector. */
    private static final String CONVENTION = "__objc_msgSend_stub";

    /** Messages of Foundation's whose answer is no object and comes back in
     *  another register: their types, for a program without a method of
     *  that name. */
    private static final Map<String, String> KNOWN = Map.of("floatValue", "f16@0:8", "doubleValue", "d16@0:8",
        "timeIntervalSinceNow", "d16@0:8", "timeIntervalSince1970", "d16@0:8",
        "timeIntervalSinceReferenceDate", "d16@0:8", "timeIntervalSinceDate:", "d24@0:8@16");

    /** Those of its variadic ones, which their types don't say. */
    private static final Set<String> VARIADIC = Set.of("stringWithFormat:", "localizedStringWithFormat:", "initWithFormat:",
        "initWithFormat:locale:", "stringByAppendingFormat:", "appendFormat:", "raise:format:", "predicateWithFormat:",
        "expressionWithFormat:", "arrayWithObjects:", "setWithObjects:", "orderedSetWithObjects:", "initWithObjects:",
        "dictionaryWithObjectsAndKeys:", "initWithObjectsAndKeys:", "handleFailureInMethod:object:file:lineNumber:description:",
        "handleFailureInFunction:file:lineNumber:description:");

    /** The sends' types, and `self`'s (Objects). */
    public static void all(Program p, TaskMonitor m) throws CancelledException {
        if (!Metadata.in(p)) return;
        messages(p, m);
        stubs(p, m);
        variadic(p, m);
        new Objects(p).methods(m);
        runtime(p, m);
    }

    // ── what sends messages ────────────────────────────────────────────────

    /** objc_msgSend and its variants: the receiver, the selector, and what
     *  the call passes. */
    private static void messages(Program p, TaskMonitor m) throws CancelledException {
        DataTypeManager dtm = p.getDataTypeManager();
        DataType id = type(p, "ID"), sel = type(p, "SEL"), ptr = dtm.getPointer(VoidDataType.dataType, p.getDefaultPointerSize());
        StructureDataType sup = new StructureDataType(Objc2Constants.CATEGORY_PATH, "objc_super", 0, dtm);
        sup.add(id, "receiver", null);
        sup.add(ptr, "super_class", null);
        FunctionManager fm = p.getFunctionManager();
        DataType start = dtm.getPointer(dtm.resolve(sup, null), p.getDefaultPointerSize());
        for (Function f : fm.getFunctionsNoStubs(true)) if (f.getName().contains("objc_msgSend")) message(p, f, id, sel, ptr, start);
        for (Function f : fm.getExternalFunctions()) if (f.getName().contains("objc_msgSend")) message(p, f, id, sel, ptr, start);
        m.checkCancelled();
    }

    private static void message(Program p, Function f, DataType id, DataType sel, DataType ptr, DataType sup) {
        var x = Sends.FAMILY.matcher(f.getName());
        if (!x.matches() || f.isThunk() || f.getSignatureSource() == SourceType.USER_DEFINED) return;
        List<DataType> params = new ArrayList<>();
        if ("_stret".equals(x.group(2))) params.add(ptr);
        params.add(x.group(1) == null ? id : sup);
        params.add(sel);
        prototype(p, f, null, id, params, true);
    }

    /** A stub is named for its selector and takes no selector. Its types are
     *  those of the program's methods it may reach, when they agree. */
    private static void stubs(Program p, TaskMonitor m) throws CancelledException {
        Sends sends = Sends.of(p);
        Metadata md = Metadata.of(p);
        Objc1TypeEncodings types = Setup.encodings(p);
        DataType id = type(p, "ID");
        Map<Function, String> all = new LinkedHashMap<>();
        for (Map.Entry<Address, String> e : new TreeMap<>(sends.stubs()).entrySet()) {
            Function f = p.getFunctionManager().getFunctionAt(e.getKey());
            if (f != null && !f.isThunk()) all.put(f, e.getValue());
        }
        for (Map.Entry<Function, String> e : all.entrySet()) {
            m.checkCancelled();
            Function f = e.getKey();
            String sel = e.getValue();
            Address[] jumps = f.getFunctionThunkAddresses(false);
            for (Address a : jumps == null ? new Address[0] : jumps) {
                if (Sends.code(p, a) && !sends.stubs().containsKey(a)) own(p, p.getFunctionManager().getFunctionAt(a));
            }
            if (p.getMemory().contains(f.getEntryPoint()) && f.getSymbol().getSource() != SourceType.USER_DEFINED) {
                try {
                    SymbolTable t = p.getSymbolTable();
                    Namespace ns = t.getNamespace(Sends.STUBS, p.getGlobalNamespace());
                    if (ns == null) ns = t.createNameSpace(p.getGlobalNamespace(), Sends.STUBS, SourceType.ANALYSIS);
                    f.setName(sel, SourceType.ANALYSIS);
                    f.setParentNamespace(ns);
                } catch (Exception x) {
                    // two stubs of one selector: the second keeps its name
                }
            }
            if (f.getSignatureSource() == SourceType.USER_DEFINED) continue;
            Set<String> encoded = new HashSet<>();
            for (Metadata.Method x : md.withSelector(sel)) encoded.add(x.types() == null ? "" : x.types());
            if (encoded.isEmpty() && KNOWN.containsKey(sel)) encoded.add(KNOWN.get(sel));
            List<DataType> params = new ArrayList<>(List.of(id));
            DataType result = id;
            boolean open = sel.contains(":"); // one without a colon takes nothing more
            if (encoded.isEmpty() && VARIADIC.contains(sel) && Variadics.onStack(p)) {
                int named = Methods.colons(sel);
                for (int i = 0; i < named; i++) params.add(id);
                try { // no register for the selector
                    update(p, f, Variadics.convention(p, "__variadic_message" + named, x -> x != 1 && x <= 1 + named), id, params, true);
                } catch (Exception x) {
                    // it keeps the prototype it had
                }
                continue;
            }
            if (encoded.size() == 1) {
                try {
                    FunctionSignature s = types.toFunctionSignature(sel, encoded.iterator().next());
                    ParameterDefinition[] args = s.getArguments();
                    for (int i = 2; i < args.length; i++) params.add(args[i].getDataType());
                    result = s.getReturnType();
                    open = false;
                } catch (RuntimeException x) { // a type Ghidra doesn't read
                    params = new ArrayList<>(List.of(id));
                }
            }
            prototype(p, f, CONVENTION, result, params, open);
        }
    }

    /** objc_msgSend's own calls with a variadic method's selector: on Apple's
     *  arm64 what follows the named arguments is on the stack. */
    private static void variadic(Program p, TaskMonitor m) throws CancelledException {
        if (!Variadics.onStack(p)) return;
        DataTypeManager dtm = p.getDataTypeManager();
        Sends sends = Sends.of(p);
        for (String sel : VARIADIC) {
            if (!Metadata.of(p).withSelector(sel).isEmpty()) continue; // the program's own
            for (Sends.Send s : sends.of(sel, m)) {
                Function f = s.form().equals("stub") ? null : p.getFunctionManager().getFunctionContaining(s.at());
                if (f == null) continue;
                FunctionDefinitionDataType type = new FunctionDefinitionDataType("message", dtm);
                List<ParameterDefinition> named = new ArrayList<>(List.of(new ParameterDefinitionImpl(null, type(p, "ID"), null),
                    new ParameterDefinitionImpl(null, type(p, "SEL"), null)));
                for (int i = Methods.colons(sel); i > 0; i--) named.add(new ParameterDefinitionImpl(null, type(p, "ID"), null));
                type.setArguments(named.toArray(ParameterDefinition[]::new));
                type.setReturnType(type(p, "ID"));
                type.setVarArgs(true);
                try {
                    type.setCallingConvention(Variadics.convention(named.size()));
                    Calls.type(f, s.at(), type);
                } catch (InvalidInputException e) {
                    // the call lacks arguments, as before
                }
            }
        }
    }

    /** A function whose code is one jump, a message or a call at its end, is
     *  no import's stub (Ghidra: a thunk). */
    static void own(Program p, Function f) {
        if (!f.isThunk()) return;
        f.setThunkedFunction(null);
        try {
            f.setCallingConvention(p.getCompilerSpec().getDefaultCallingConvention().getName());
        } catch (InvalidInputException e) {
            throw new IllegalStateException(e); // it is the program's own
        }
    }

    /** The convention of a message whose arguments aren't all known. Ghidra's
     *  for a stub has x8, where arm64 has a big structure returned, and the
     *  decompiler takes what is left there for an argument; so a copy
     *  without it, and one with x1 for `objc_msgSend` itself. Null where
     *  Ghidra has no stubs: the program's own convention. */
    private static String open(Program p, boolean stub) throws Exception {
        String name = stub ? "__gd_message_stub" : "__gd_message";
        if (p.getCompilerSpec().getCallingConvention(name) != null) return name;
        String xml = SpecExtension.getCompilerSpecExtension(p, SpecExtension.Type.PROTOTYPE_MODEL, CONVENTION);
        if (xml == null) return null;
        xml = xml.replace("\"" + CONVENTION + "\"", "\"" + name + "\"")
            .replaceFirst("(?s)<pentry[^>]*storage=\"hiddenret\"[^>]*>.*?</pentry>", "");
        if (!stub) xml = xml.replaceFirst("(?s)(<pentry[^>]*>\\s*<register name=\")x2(\"/>\\s*</pentry>)", "$1x1$2$1x2$2");
        new SpecExtension(p).addReplaceCompilerSpecExtension(xml, TaskMonitor.DUMMY);
        return name;
    }

    /** Give `f` a prototype. Its parameters get no names: the decompiler
     *  gives a caller's variable the name of the parameter it is passed as,
     *  and `self` is another object there. */
    private static void prototype(Program p, Function f, String convention, DataType result, List<DataType> params, boolean more) {
        try {
            update(p, f, more ? open(p, convention != null) : convention, result, params, more);
        } catch (Exception e) {
            // it keeps the prototype it had
        }
    }

    private static void update(Program p, Function f, String cc, DataType result, List<DataType> params, boolean more) throws Exception {
        List<Variable> all = new ArrayList<>();
        for (DataType t : params) all.add(new ParameterImpl(null, t, p));
        if (cc == null || p.getCompilerSpec().getCallingConvention(cc) == null) cc = CompilerSpec.CALLING_CONVENTION_unknown;
        f.updateFunction(cc, new ReturnParameterImpl(result, p), all, FunctionUpdateType.DYNAMIC_STORAGE_ALL_PARAMS, true,
            SourceType.ANALYSIS);
        f.setVarArgs(more);
    }

    /** What calls of the runtime's own functions do, as Ghidra's fixups say:
     *  a release is nothing, a claimed value is the one before. Analysis sets
     *  them, but for names that come later (`sym copy`); and it has
     *  `objc_retain_x8`, which takes its object in x8 and returns it in x0,
     *  return the x0 it was called with. */
    private static void runtime(Program p, TaskMonitor m) throws CancelledException {
        PcodeInjectLibrary known = p.getCompilerSpec().getPcodeInjectLibrary();
        Map<String, String> fixups = new HashMap<>();
        for (String n : known.getCallFixupNames()) {
            if (known.getPayload(InjectPayload.CALLFIXUP_TYPE, n) instanceof InjectPayloadCallfixup x) x.getTargets().forEach(t -> fixups.put(t, n));
        }
        for (Function f : objc(p)) {
            m.checkCancelled();
            String n = f.getName();
            try {
                if (n.matches("_objc_retain_x[1-9]\\d?")) f.setCallFixup(retain(p, n, m));
                else if (f.getCallFixup() == null && fixups.containsKey(n)) f.setCallFixup(fixups.get(n));
            } catch (Exception e) {
                // the call stays a call
            }
        }
    }

    /** The functions named `_objc_…`: another image's, wherever they are, too. */
    private static List<Function> objc(Program p) {
        List<Function> out = new ArrayList<>();
        for (Function f : p.getFunctionManager().getExternalFunctions()) if (f.getName().startsWith("_objc_")) out.add(f);
        for (Symbol s : p.getSymbolTable().scanSymbolsByName("_objc_")) {
            if (!s.getName().startsWith("_objc_")) break;
            if (s.getObject() instanceof Function f && !f.isThunk()) out.add(f);
        }
        return out;
    }

    /** The fixup of `_objc_retain_x8`, made when there is none. */
    private static String retain(Program p, String name, TaskMonitor m) throws Exception {
        String fixup = "gd" + name, reg = name.substring(name.lastIndexOf('_') + 1);
        if (!List.of(p.getCompilerSpec().getPcodeInjectLibrary().getCallFixupNames()).contains(fixup)) {
            new SpecExtension(p).addReplaceCompilerSpecExtension("<callfixup name=\"" + fixup + "\"><target name=\"" + fixup
                + "\"/><pcode><body><![CDATA[ x0 = " + reg + "; ]]></body></pcode></callfixup>", m);
        }
        return fixup;
    }

    /** Ghidra's `ID` or `SEL`. */
    static DataType type(Program p, String name) {
        DataTypeManager dtm = p.getDataTypeManager();
        DataType t = dtm.getDataType(Objc2Constants.CATEGORY_PATH, name);
        if (t != null) return t;
        String code = name.equals("SEL") ? ":" : "@";
        t = Setup.encodings(p).toFunctionSignature("x", code + "0").getReturnType();
        return dtm.resolve(t, null);
    }
}
