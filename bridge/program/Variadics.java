package bridge.program;

import java.io.IOException;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.function.IntPredicate;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import ghidra.program.model.data.AbstractFloatDataType;
import ghidra.program.model.data.CharDataType;
import ghidra.program.model.data.DataType;
import ghidra.program.model.data.IntegerDataType;
import ghidra.program.model.data.PointerDataType;
import ghidra.program.model.data.TypeDef;
import ghidra.program.model.data.VoidDataType;
import ghidra.program.model.lang.CompilerSpec;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Function.FunctionUpdateType;
import ghidra.program.model.listing.Parameter;
import ghidra.program.model.listing.ParameterImpl;
import ghidra.program.model.listing.Program;
import ghidra.program.model.listing.ReturnParameterImpl;
import ghidra.program.model.listing.Variable;
import ghidra.program.model.symbol.SourceType;
import ghidra.util.exception.CancelledException;
import ghidra.util.exception.InvalidInputException;
import ghidra.util.task.TaskMonitor;

/** Variadic functions on Apple's arm64, where what follows the named
 *  parameters is on the stack, though registers are free. The decompiler
 *  looks for a call's arguments in the convention's order, finds nothing in
 *  the next registers, and gives up before it comes to the stack:
 *  `printf("%d of %d\n")`. So such a function gets a convention of its own:
 *  the registers its named parameters take, then the stack. */
public final class Variadics {
    private Variadics() {}

    /** With how many registers it has: `__variadic1` is printf's. */
    private static final String NAME = "__variadic";
    private static final int REGISTERS = 8;

    /** Those Ghidra has no prototype for: a letter for what it returns, and
     *  one for each named parameter (`v` void, `s` a string, `p` a pointer,
     *  `i` an int). */
    private static final Map<String, String> KNOWN = Map.of("NSLog", "vp", "CFStringCreateWithFormat", "pppp",
        "CFStringAppendFormat", "vppp", "IOLog", "vs", "kprintf", "vs", "OSReportWithBacktrace", "vs",
        "_os_log_internal", "vppis");

    public static boolean onStack(Program p) {
        return p.getLanguageID().getIdAsString().endsWith(":AppleSilicon");
    }

    /** Make the conventions: before anything decompiles, as a decompiler
     *  reads them when it opens the program. */
    public static void conventions(Program p) {
        if (!onStack(p)) return;
        int tx = p.startTransaction("gd variadic conventions");
        try {
            for (int n = 1; n <= REGISTERS; n++) {
                int named = n;
                convention(p, NAME + n, x -> x < named);
            }
        } catch (Exception e) {
            throw new IllegalStateException("Ghidra's convention for Apple's arm64 isn't as expected: " + e.getMessage(), e);
        } finally {
            p.endTransaction(tx, true);
        }
    }

    /** The one for `named` parameters. */
    public static String convention(int named) {
        return NAME + named;
    }

    /** The program's own convention, with those of x0 to x7 that `has`
     *  takes, no register for a float, and then the stack. */
    public static String convention(Program p, String name, IntPredicate has) throws Exception {
        if (Conventions.has(p, name)) return name;
        String own = Conventions.own(p);
        int input = own.indexOf("</input>");
        if (input < 0) throw new IOException("no input");
        // Its rules are for registers it doesn't have.
        String in = own.substring(0, input).replaceAll("(?s)<!--.*?-->|<rule>.*?</rule>", "");
        Matcher m = Pattern.compile("(?s)<pentry[^>]*>\\s*<register name=\"([qx])(\\d)\"/>\\s*</pentry>").matcher(in);
        in = m.replaceAll(r -> r.group(1).equals("x") && (Integer.parseInt(r.group(2)) >= REGISTERS || has.test(Integer.parseInt(r.group(2))))
            ? Matcher.quoteReplacement(r.group()) : "");
        Conventions.add(p, name, in + own.substring(input));
        return name;
    }

    /** Give every variadic function its convention, and those of Apple's
     *  Ghidra doesn't know their prototype. */
    public static void all(Program p, TaskMonitor m) throws CancelledException {
        if (!onStack(p)) return;
        for (Function f : p.getFunctionManager().getExternalFunctions()) one(p, f);
        for (Function f : p.getFunctionManager().getFunctionsNoStubs(true)) {
            m.checkCancelled();
            one(p, f);
        }
    }

    private static void one(Program p, Function f) {
        if (f.isThunk()) return;
        String known = f.getSignatureSource() != SourceType.DEFAULT || !f.getName().startsWith("_") ? null : KNOWN.get(f.getName().substring(1));
        try {
            if (known != null) prototype(p, f, known);
            set(f);
        } catch (Exception e) {
            // its calls lack arguments, as before
        }
    }

    private static void prototype(Program p, Function f, String types) throws Exception {
        List<Variable> named = new ArrayList<>();
        for (char c : types.substring(1).toCharArray()) named.add(new ParameterImpl(null, type(p, c), p));
        f.updateFunction(CompilerSpec.CALLING_CONVENTION_unknown, new ReturnParameterImpl(type(p, types.charAt(0)), p), named,
            FunctionUpdateType.DYNAMIC_STORAGE_ALL_PARAMS, true, SourceType.ANALYSIS);
        f.setVarArgs(true);
    }

    private static DataType type(Program p, char c) {
        return switch (c) {
            case 'v' -> VoidDataType.dataType;
            case 'i' -> IntegerDataType.dataType;
            case 's' -> new PointerDataType(CharDataType.dataType, p.getDataTypeManager());
            default -> new PointerDataType(VoidDataType.dataType, p.getDataTypeManager());
        };
    }

    /** `f`'s convention, by its prototype: the one for its named parameters
     *  when it is variadic; else not one of these. A convention somebody
     *  chose stays. */
    public static void set(Function f) throws InvalidInputException {
        Program p = f.getProgram();
        if (!onStack(p)) return;
        if (f.isThunk()) f = f.getThunkedFunction(true);
        boolean ours = f.getCallingConventionName().startsWith(NAME);
        if (!ours && !Conventions.unset(f)) return;
        int n = f.hasVarArgs() ? f.getParameterCount() : 0;
        for (Parameter x : f.getParameters()) if (!inOne(x.getDataType())) n = 0;
        if (n >= 1 && n <= REGISTERS) f.setCallingConvention(NAME + n);
        else if (ours) f.setCallingConvention(p.getCompilerSpec().getDefaultCallingConvention().getName());
    }

    /** A value of the type takes one of x0 to x7. */
    private static boolean inOne(DataType t) {
        while (t instanceof TypeDef d) t = d.getBaseDataType();
        return t.getLength() <= 8 && !(t instanceof AbstractFloatDataType);
    }
}
