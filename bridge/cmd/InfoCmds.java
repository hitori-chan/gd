package bridge.cmd;

import java.util.ArrayList;
import java.util.List;

import com.google.gson.JsonArray;
import com.google.gson.JsonObject;

import bridge.Err;
import bridge.Json;
import bridge.Programs;
import bridge.Registry;
import bridge.Req;
import bridge.program.Elf;
import bridge.program.Imports;
import bridge.program.Prog;
import bridge.recover.Relocations;
import bridge.work.Baseline;

import ghidra.framework.model.DomainFile;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.listing.CommentType;
import ghidra.program.model.listing.Data;
import ghidra.program.model.listing.FunctionManager;
import ghidra.program.model.listing.Library;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.symbol.ReferenceManager;
import ghidra.program.model.symbol.Symbol;
import ghidra.program.util.GhidraProgramUtilities;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

/** `gd info`: what the program is, and how much is in it. */
public final class InfoCmds {
    private InfoCmds() {}

    public static void register(Registry r) {
        r.prog("program_info", "Program metadata; detail=summary adds symbol/string/export counts, "
            + "detail=stats also data, comment and xref counts", InfoCmds::info);
    }

    static JsonObject meta(Program p) {
        DomainFile df = p.getDomainFile();
        return Json.obj("program", df != null ? df.getName() : p.getName(), "program_path", df == null ? null : df.getPathname(),
            "imagebase", p.getImageBase(), "memory_bytes", Prog.memorySize(p));
    }

    /** `d` with how much an import or an analysis left in the program. */
    static JsonObject counted(JsonObject d, Program p) {
        return Json.putAll(d, "functions", functionCount(p),
            "symbols", SymbolScan.of(p).primary(), "strings", DataScan.of(p).strings());
    }

    /** Metadata (cheap); `detail` summary adds the counts, stats the slow
     *  ones too. Each level is a superset of the one before. */
    private static JsonObject info(Req r) throws CancelledException {
        ProgramCmds.noteEntryOutside(r, r.p);
        String detail = r.opt("detail");
        if (detail == null || detail.equals("meta")) return Json.putAll(info(r.p), "sha256", r.p.getExecutableSHA256(), "state", Programs.state(r.p));
        if (detail.equals("summary")) return Json.merge(info(r.p), summary(r.p, DataScan.of(r.p)));
        if (detail.equals("stats")) return Json.merge(info(r.p), stats(r));
        throw Err.badArgs("detail must be meta, summary or stats: " + detail);
    }

    private static JsonObject info(Program p) {
        return Json.putAll(meta(p), "functions", functionCount(p),
            "language", p.getLanguageID(), "compiler", compiler(p), "changed", p.isChanged(),
            "analyzed", GhidraProgramUtilities.isAnalyzed(p) ? null : false);
    }

    private static JsonObject summary(Program p, DataScan data) {
        SymbolScan syms = SymbolScan.of(p);
        JsonObject d = meta(p);
        JsonArray entries = new JsonArray();
        syms.entries().forEach(entries::add);
        d.add("entry_points", entries);
        d.addProperty("functions", functionCount(p));
        d.addProperty("global_symbols", syms.primary());
        d.addProperty("imports", new Imports(p).all().size());
        // The libraries it needs (ELF DT_NEEDED, PE import DLLs).
        JsonArray libs = new JsonArray();
        for (String l : p.getExternalManager().getExternalLibraryNames()) if (!l.equals(Library.UNKNOWN)) libs.add(l);
        if (!libs.isEmpty()) d.add("libraries", libs);
        d.addProperty("exports", exportCount(p));
        d.addProperty("strings", data.strings());
        d.addProperty("blocks", p.getMemory().getBlocks().length);
        d.addProperty("language", p.getLanguageID().toString());
        Json.put(d, "sha256", p.getExecutableSHA256());
        JsonObject recovered = new JsonObject();
        Baseline.recovered(p).forEach(recovered::addProperty);
        if (!recovered.isEmpty()) d.add("recovered", recovered);
        JsonObject left = new JsonObject();
        Relocations.left(p).forEach(left::addProperty);
        if (!left.isEmpty()) d.add("relocations_left", left);
        return d;
    }

    private static JsonObject stats(Req r) throws CancelledException {
        Program p = r.p;
        DataScan data = DataScan.of(p);
        JsonObject d = summary(p, data);
        d.addProperty("data_items", data.items());
        d.addProperty("comments", countComments(r));
        d.addProperty("xrefs", countXrefs(r));
        return d;
    }

    /** Functions with code, as `fn ls` counts them: not the external ones
     *  the manager counts, nor their EXTERNAL-block thunks, nor other
     *  images'. */
    static int functionCount(Program p) {
        FunctionManager fm = p.getFunctionManager();
        int n = fm.getFunctionCount() - Prog.count(fm.getExternalFunctions())
            - Prog.count(fm.getFunctions(Prog.outside(p), true));
        MemoryBlock ext = p.getMemory().getBlock(MemoryBlock.EXTERNAL_BLOCK_NAME);
        if (ext != null) n -= Prog.count(fm.getFunctions(new AddressSet(ext.getStart(), ext.getEnd()), true));
        return n - Prog.count(fm.getFunctions(Prog.helpers(p), true));
    }

    /** The loader's compiler name, else the compiler spec ("gcc", "windows");
     *  ELF loaders mostly record "unknown". */
    private static String compiler(Program p) {
        String c = p.getCompiler();
        if (c != null && !c.isBlank() && !c.equalsIgnoreCase("unknown")) return c;
        String spec = p.getCompilerSpec().getCompilerSpecID().getIdAsString();
        return spec.equals("default") ? "unknown" : spec;
    }

    /** One pass over the symbol table: primary non-external symbols, and
     *  the program entry: the
     *  external entry point named entry/_start/start (ELF, PE and Mach-O
     *  loaders' names; exports are entry points too, so the name decides). */
    private record SymbolScan(int primary, List<String> entries) {
        static SymbolScan of(Program p) {
            int primary = 0;
            List<String> entries = new ArrayList<>();
            for (Symbol s : p.getSymbolTable().getSymbolIterator()) {
                try {
                    if (s.isExternal()) continue;
                    if (!s.isPrimary()) continue;
                    primary++;
                    String nm = s.getName();
                    if ((nm.equals("entry") || nm.equals("_start") || nm.equals("start"))
                            && p.getSymbolTable().isExternalEntryPoint(s.getAddress())) {
                        entries.add(s.getAddress().toString());
                    }
                } catch (Exception e) {
                    // skip broken symbol
                }
            }
            return new SymbolScan(primary, entries);
        }
    }

    /** One pass over defined data: items and strings. */
    private record DataScan(int items, int strings) {
        static DataScan of(Program p) {
            // Strings as `str ls` counts them: not file metadata.
            int items = 0, strings = 0;
            for (Data d : p.getListing().getDefinedData(true)) {
                items++;
                if (d.hasStringValue() && !Prog.metaBlock(p.getMemory().getBlock(d.getMinAddress()))) strings++;
            }
            return new DataScan(items, strings);
        }
    }

    /** The exports as `sym ls` marks them: a dynamic ELF's in .dynsym
     *  (possibly 0), else the external entry points. */
    private static int exportCount(Program p) {
        try {
            List<Address> dyn = Elf.dynsymExports(p, TaskMonitor.DUMMY);
            if (dyn != null) return dyn.size();
        } catch (Exception ignored) {}
        return Prog.count(p.getSymbolTable().getExternalEntryPointIterator());
    }

    /** Comments as `cmt ls` lists them (not on file metadata). */
    private static int countComments(Req r) throws CancelledException {
        int n = 0;
        for (CommentType ct : NoteCmds.ALL_COMMENTS) {
            for (var it = r.p.getListing().getCommentCodeUnitIterator(ct, r.p.getMemory()); it.hasNext(); ) {
                r.checkCancelled();
                if (!Prog.loaderNote(r.p, it.next().getAddress())) n++;
            }
        }
        return n;
    }

    /** References in memory, of code and data. */
    private static int countXrefs(Req r) throws CancelledException {
        ReferenceManager rm = r.p.getReferenceManager();
        int n = 0;
        for (var it = rm.getReferenceSourceIterator(r.p.getMemory(), true); it.hasNext(); ) {
            r.checkCancelled();
            n += rm.getReferenceCountFrom(it.next());
        }
        return n;
    }
}
