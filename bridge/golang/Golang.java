package bridge.golang;

import java.io.IOException;
import java.util.Arrays;
import java.util.HashSet;
import java.util.Map;
import java.util.NavigableMap;
import java.util.Set;

import bridge.Req;
import bridge.program.GoFunctions;
import bridge.recover.Step;

import ghidra.app.plugin.core.analysis.AutoAnalysisManager;
import ghidra.app.plugin.core.analysis.TransientProgramProperties;
import ghidra.app.services.AnalysisPriority;
import ghidra.app.util.bin.format.golang.GoBuildInfo;
import ghidra.app.util.bin.format.golang.rtti.GoFuncData;
import ghidra.app.util.bin.format.golang.rtti.GoRttiMapper;
import ghidra.app.util.bin.format.golang.rtti.GoSymbolName;
import ghidra.app.util.importer.MessageLog;
import ghidra.framework.Application;
import ghidra.framework.options.Options;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressRange;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.data.StringDataType;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionManager;
import ghidra.program.model.listing.Program;
import ghidra.program.model.symbol.SourceType;
import ghidra.program.model.symbol.SymbolUtilities;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;
import utilities.util.FileUtilities;

/** What gd adds to Ghidra's analysis of a Go program, as steps of it:
 *
 *  - first, the reader of Go's tables that its Go analyzers share
 *    (`GoTables`: the one they'd make reads nothing of a Go newer than
 *    Ghidra knows); and the functions that never return which Ghidra's list
 *    lacks;
 *  - after its strings, those in the data (`GoStrings`);
 *  - once the code is read, the parameters Go's tables don't name
 *    (`GoParams`), and the structure fields' tags (`GoTags`).
 *
 *  Of a processor Ghidra has no Go for, all of this is the functions and
 *  their names (`GoFunctions`). */
public final class Golang {
    /** Go 1.26's bounds checks call these; Ghidra 12.2 lists the functions
     *  they replaced. */
    private static final Set<String> NO_RETURN = Set.of("runtime.panicBounds", "runtime.panicExtend");

    /** Past Ghidra's "Golang Strings" (`GolangSymbolAnalyzer`'s
     *  STRINGS_PRIORITY), which finds those the code refers to. */
    private static final AnalysisPriority STRINGS = AnalysisPriority.REFERENCE_ANALYSIS.after().after().after().after();
    /** That one's look through the data, which `GoStrings` takes over. */
    private static final String SCAN = "Golang Strings.Search data segments";

    /** Ghidra's list of those that never return: its analysis of names
     *  reads it for x86-64 and ARM64 alone. */
    private static final String NO_RETURN_LIST = "GolangFunctionsThatDoNotReturn";

    /** The data is gd's to look through. */
    private boolean scan;
    private int functions, prototypes, tags;

    private Golang() {}

    /** Before an analysis of `p` starts; null when it isn't a Go program. */
    public static Golang schedule(Program p, AutoAnalysisManager am, TaskMonitor monitor) throws IOException, CancelledException {
        GoBuildInfo info = GoRttiMapper.isGolangProgram(p) ? GoBuildInfo.fromProgram(p) : null;
        Golang go = new Golang();
        if (info == null || info.getGoVer().isInvalid()) {
            if (GoFunctions.of(p, monitor).isEmpty()) return null;
            Step.schedule(am, "gd Go functions", AnalysisPriority.HIGHEST_PRIORITY, (m, log) -> {
                buildId(p, m);
                go.functions = functions(p, m);
            });
            Step.schedule(am, "gd Go entries", AnalysisPriority.FUNCTION_ANALYSIS.after(), (m, log) -> entries(p, m));
            return go;
        }
        Step.schedule(am, "gd Go tables", AnalysisPriority.HIGHEST_PRIORITY, (m, log) -> {
            buildId(p, m);
            tables(p, info, m, log);
            if (reader(p) == null) go.functions = functions(p, m);
            Options o = p.getOptions(Program.ANALYSIS_PROPERTIES);
            if (reader(p) == null || !o.getBoolean(SCAN, true)) return;
            o.setBoolean(SCAN, false);
            am.initializeOptions();
            go.scan = true;
        });
        Step.schedule(am, "gd Go strings", STRINGS, (m, log) -> {
            if (!go.scan) return;
            go.restore(p);
            GoStrings.all(p, reader(p), m);
        });
        Step.schedule(am, "gd Go parameters", AnalysisPriority.FUNCTION_ANALYSIS.after(), (m, log) -> {
            GoRttiMapper tables = reader(p);
            if (tables == null) return;
            go.prototypes += GoParams.all(p, tables, m);
            go.tags += GoTags.all(tables, m);
        });
        return go;
    }

    private void restore(Program p) {
        scan = false;
        p.getOptions(Program.ANALYSIS_PROPERTIES).restoreDefaultValue(SCAN);
    }

    /** The analysis is over, or was cancelled before it came to the strings. */
    public void close(Program p) throws Exception {
        if (scan) Req.tx(p, "gd analysis options", () -> {
            restore(p);
            return null;
        });
    }

    /** Add how much each step set to `counts`. */
    public void count(Map<String, Integer> counts) {
        if (functions > 0) counts.merge("go_functions", functions, Integer::sum);
        if (prototypes > 0) counts.merge("go_prototypes", prototypes, Integer::sum);
        if (tags > 0) counts.merge("go_tags", tags, Integer::sum);
    }

    /** The reader this analysis' steps share; null when there is none. */
    private static GoRttiMapper reader(Program p) {
        return TransientProgramProperties.getProperty(p, GoRttiMapper.class,
            TransientProgramProperties.SCOPE.ANALYSIS_SESSION, GoRttiMapper.class, () -> null);
    }

    private static void tables(Program p, GoBuildInfo info, TaskMonitor m, MessageLog log) throws Exception {
        GoRttiMapper go;
        try {
            go = TransientProgramProperties.getProperty(p, GoRttiMapper.class,
                TransientProgramProperties.SCOPE.ANALYSIS_SESSION, GoRttiMapper.class, () -> GoTables.read(p, info, m));
        } catch (CancelledException e) {
            throw e;
        } catch (Exception e) { // Ghidra goes on as without gd
            m.checkCancelled();
            log.appendMsg("Go " + info.getGoVer() + ": its tables aren't laid out as gd knows them: " + e.getMessage());
            System.err.println("bridge: Go " + info.getGoVer() + "'s tables: " + e);
            return;
        }
        for (GoFuncData fd : go.getAllFunctions()) {
            m.checkCancelled();
            if (NO_RETURN.contains(fd.getName())) neverReturns(p, fd.getFuncAddress());
        }
    }

    /** The text the code starts with, as one: tables point there. */
    private static void buildId(Program p, TaskMonitor m) throws Exception {
        AddressRange id = GoFunctions.buildId(p, m);
        if (id != null && p.getListing().isUndefined(id.getMinAddress(), id.getMaxAddress())) {
            p.getListing().createData(id.getMinAddress(), StringDataType.dataType, (int) id.getLength());
        }
    }

    /** The functions of a program whose other tables Ghidra doesn't read
     *  (it has no conventions of Go's for the processor), each by its name
     *  as Ghidra writes Go's: how many weren't there. */
    private static int functions(Program p, TaskMonitor m) throws Exception {
        Set<String> never = new HashSet<>(NO_RETURN);
        for (String line : FileUtilities.getLines(Application.findDataFileInAnyModule(NO_RETURN_LIST))) never.add(line.trim());
        FunctionManager fm = p.getFunctionManager();
        int n = 0;
        for (Map.Entry<Address, GoFunctions.Fn> e : GoFunctions.of(p, m).entrySet()) {
            m.checkCancelled();
            Address a = e.getKey();
            String full = e.getValue().name();
            GoSymbolName parsed = GoSymbolName.parse(full);
            String name = SymbolUtilities.replaceInvalidChars(parsed.asString(), true);
            Function f = fm.getFunctionAt(a);
            if (f == null) {
                f = fm.createFunction(name, parsed.getSymbolNamespace(p), a, new AddressSet(a), SourceType.IMPORTED);
                n++;
            } else if (f.getSymbol().getSource() != SourceType.USER_DEFINED) {
                if (Arrays.stream(p.getSymbolTable().getSymbols(a)).noneMatch(s -> s.getName().equals(name))) {
                    f.setName(name, SourceType.IMPORTED);
                    n++;
                }
                f.setParentNamespace(parsed.getSymbolNamespace(p));
            }
            if (never.contains(full)) f.setNoReturn(true);
        }
        return n;
    }

    /** Name what is called in the middle of a function by that one, as
     *  Ghidra does where it reads Go's tables: `duffzero` clears as many
     *  bytes as there is of it from there on. */
    private static void entries(Program p, TaskMonitor m) throws Exception {
        NavigableMap<Address, GoFunctions.Fn> all = GoFunctions.of(p, m);
        for (Function f : p.getFunctionManager().getFunctions(true)) {
            m.checkCancelled();
            Address a = f.getEntryPoint();
            Map.Entry<Address, GoFunctions.Fn> in = f.getSymbol().getSource() == SourceType.DEFAULT ? all.lowerEntry(a) : null;
            Function whole = in == null || a.compareTo(in.getValue().end()) >= 0 ? null : p.getFunctionManager().getFunctionAt(in.getKey());
            if (whole == null) continue;
            f.setName(whole.getName() + "_" + a, SourceType.ANALYSIS);
            f.setParentNamespace(whole.getParentNamespace());
        }
    }

    /** Before any code is disassembled, so that no caller runs on past it. */
    private static void neverReturns(Program p, Address a) throws Exception {
        Function f = p.getFunctionManager().getFunctionAt(a);
        if (f == null) f = p.getFunctionManager().createFunction(null, a, new AddressSet(a), SourceType.DEFAULT);
        f.setNoReturn(true);
    }
}
