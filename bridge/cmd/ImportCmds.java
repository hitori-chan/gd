package bridge.cmd;

import java.io.File;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.StringJoiner;

import com.google.gson.JsonObject;

import bridge.Err;
import bridge.Json;
import bridge.Programs;
import bridge.Registry;
import bridge.Req;
import bridge.btf.Kernel;
import bridge.program.Suggest;
import bridge.recover.Fixups;
import bridge.recover.Labels;
import bridge.recover.Relocations;
import bridge.recover.Undefined;
import bridge.recover.Variant;
import bridge.work.Baseline;

import ghidra.app.util.bin.ByteProvider;
import ghidra.app.util.importer.ProgramLoader;
import ghidra.app.util.opinion.BinaryLoader;
import ghidra.app.util.opinion.LoadException;
import ghidra.app.util.opinion.LoadResults;
import ghidra.app.util.opinion.LoadSpec;
import ghidra.framework.model.DomainFile;
import ghidra.framework.model.Project;
import ghidra.framework.model.ProjectData;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressFormatException;
import ghidra.program.model.lang.CompilerSpec;
import ghidra.program.model.lang.CompilerSpecDescription;
import ghidra.program.model.lang.Language;
import ghidra.program.model.lang.LanguageCompilerSpecPair;
import ghidra.program.model.lang.LanguageDescription;
import ghidra.program.model.lang.LanguageService;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.mem.MemoryBlockSourceInfo;
import ghidra.program.util.DefaultLanguageService;
import ghidra.util.exception.CancelledException;

/** A file imported into the project, by a loader or as raw bytes. */
public final class ImportCmds {
    private ImportCmds() {}

    /** After the name of a program that is being imported. */
    private static final String UNDER_WAY = ".importing";

    public static void register(Registry r) {
        r.project("import", "Import a binary into the project (auto-analysis unless analyze=false)", ImportCmds::importBinary);
    }

    private static JsonObject importBinary(Req r) throws Exception {
        String file = r.str("path");
        boolean analyze = r.bool("analyze", true);
        File f = new File(file);
        if (!f.isFile()) throw Err.badArgs("file not found: " + file);
        String name = r.opt("program");
        if (name == null || name.isBlank()) name = f.getName();
        ProjectData project = r.programs.project.getProjectData();
        DomainFile old = project.getFile(Programs.path(name));
        if (old != null && !r.bool("replace", false)) {
            throw Err.badArgs("program already exists: " + name).hint("`gd open FILE --name NEW` imports another copy");
        }
        if (old != null) {
            r.programs.notShown(old);
            r.programs.unchanged(old, r.opt("state"));
        }
        String kernel = old == null ? null : Kernel.of(old.getMetadata());
        // Under its name, in place of an old program, only once it is all
        // there: an import that fails, is cancelled or dies with the bridge
        // leaves the old one as it was, or none, which the next one makes.
        String path = Programs.path(name), title = path.substring(path.lastIndexOf('/') + 1);
        DomainFile dead = project.getFile(path + UNDER_WAY);
        if (dead != null) {
            r.programs.close(dead.getPathname());
            dead.delete();
        }
        DomainFile df = load(r, f, path + UNDER_WAY, Raw.of(r, old));
        JsonObject recovered = new JsonObject();
        try {
            Program p = r.programs.get(df);
            Req.tx(p, "gd name", () -> {
                p.setName(title);
                return null;
            });
            // A part of a file, loaded from a scratch copy: its file.
            String origin = r.opt("origin");
            if (origin != null && !origin.equals(f.getPath())) Req.tx(p, "gd origin", () -> {
                p.setExecutablePath(origin);
                return null;
            });
            boolean recover = r.bool("recover", true);
            if (recover) Req.tx(p, "gd call fixups", () -> Fixups.add(p, r.m));
            if (recover) Req.tx(p, "gd labels", () -> Labels.aside(p, r.m));
            int relocated = recover ? Req.tx(p, "gd relocations", () -> Relocations.finish(p, r.m)) : 0;
            if (analyze) recovered = ProgramCmds.runAnalysis(p, r.m, recover, Baseline.NOTHING);
            else Req.tx(p, "gd baseline", () -> {
                Baseline.record(p, Baseline.NOTHING, Map.of());
                return null;
            });
            if (relocated > 0) recovered.addProperty("relocations_applied", relocated);
            if (recover || r.opt("btf") != null) Kernel.read(r, p, kernel).forEach(recovered::addProperty);
            Programs.save(p, r.m);
            r.checkCancelled();
        } catch (Throwable t) {
            r.programs.close(df.getPathname());
            df.delete();
            if (t instanceof CancelledException) throw new Err(Err.Code.CANCELLED, name + (old == null ? " is not imported" : " is as it was"));
            throw t;
        }
        df = r.programs.place(df, title, old);
        r.kept();
        Program p = r.programs.use(df);
        ProgramCmds.noteEntryOutside(r, p);
        noteRelocations(r, p);
        if (analyze && BinaryLoader.BINARY_NAME.equals(p.getExecutableFormat()) && InfoCmds.functionCount(p) == 0) {
            r.notes.add("nothing in raw bytes says where code starts: `gd fn gaps -f 'NOT padding'` lists what reads as functions, "
                + "and with `-o ids | gd fn create -` makes them");
        }
        JsonObject d = InfoCmds.counted(Json.putAll(ProgramCmds.programRef(p, df), "analyzed", analyze), p);
        recovered.entrySet().forEach(e -> d.add(e.getKey(), e.getValue()));
        return d;
    }

    /** Relocations nothing applied: the code there has the file's bytes. */
    private static void noteRelocations(Req r, Program p) {
        Map<String, Integer> left = Relocations.left(p);
        if (left.isEmpty()) return;
        int n = left.values().stream().mapToInt(Integer::intValue).sum();
        StringJoiner types = new StringJoiner(", ");
        left.entrySet().stream().limit(3).forEach(e -> types.add(e.getKey() + " " + e.getValue()));
        if (left.size() > 3) types.add("…");
        r.notes.add(n + " relocations Ghidra can't apply (" + types + "): addresses and constants in the code there are wrong; "
            + "`gd dis` names each, `gd info` counts them");
    }

    /** How to load a file as the request says, not as its format does: its
     *  language, and with a base address nothing but its bytes, there. */
    private record Raw(Language language, CompilerSpec compiler, Address base) {
        static final Raw NOTHING = new Raw(null, null, null);
        static final String LANGUAGES = "--language takes a Ghidra language: ARM:LE:32:v8, AARCH64:LE:64:v8A, "
            + "x86:LE:64:default:gcc, …; a part of one (mips) lists those with it";

        /** What the request asks for, else how `old` was loaded if it was
         *  raw bytes, else nothing: the format decides. */
        static Raw of(Req r, DomainFile old) throws Exception {
            String lang = r.opt("language"), base = r.opt("base");
            if (lang == null && base == null) {
                Map<String, String> was = old == null ? Map.of() : old.getMetadata();
                if (!BinaryLoader.BINARY_NAME.equals(was.get("Executable Format"))) return NOTHING;
                // "ARM:LE:32:v8 (1.108)"
                lang = was.get("Language ID").replaceAll(" .*", "") + ":" + was.get("Compiler ID");
                base = loadedAt(r, old);
            }
            if (lang == null) throw Err.badArgs("raw bytes at " + base + " need a language").hint(LANGUAGES);
            // PROCESSOR:ENDIAN:SIZE:VARIANT, and a compiler after it
            String[] parts = lang.split(":", 5);
            Language l = language(String.join(":", Arrays.copyOf(parts, Math.min(parts.length, 4))));
            CompilerSpec c = parts.length < 5 ? l.getDefaultCompilerSpec() : compiler(l, parts[4]);
            return new Raw(l, c, base == null ? null : address(l, base));
        }

        /** Where the raw bytes in `old` start: its lowest address may be of
         *  a device's registers, which the recovery has made blocks for. */
        private static String loadedAt(Req r, DomainFile old) throws Exception {
            Object consumer = new Object();
            Program p = (Program) old.getReadOnlyDomainObject(consumer, DomainFile.DEFAULT_VERSION, r.m);
            try {
                for (MemoryBlock b : p.getMemory().getBlocks()) {
                    for (MemoryBlockSourceInfo si : b.getSourceInfos()) {
                        if (si.getFileBytes().isPresent() && si.getFileBytesOffset() == 0) return si.getMinAddress().toString(false);
                    }
                }
                return p.getMinAddress().toString(false);
            } finally {
                p.release(consumer);
            }
        }

        /** Ghidra's loader logs an address it can't read and loads at 0. */
        private static Address address(Language l, String base) {
            try {
                Address at = l.getDefaultSpace().getAddress(base);
                if (at != null) return at;
            } catch (AddressFormatException e) {
                // said below
            }
            throw Err.badArgs(base + " is not an address in " + l.getLanguageID());
        }

        private static CompilerSpec compiler(Language l, String id) throws Exception {
            List<String> all = new ArrayList<>();
            for (CompilerSpecDescription d : l.getCompatibleCompilerSpecDescriptions()) {
                String known = d.getCompilerSpecID().getIdAsString();
                if (known.equalsIgnoreCase(id)) return l.getCompilerSpecByID(d.getCompilerSpecID());
                all.add(known);
            }
            throw Err.badArgs("no compiler " + id + " for " + l.getLanguageID()).hint("compilers: " + String.join(", ", all));
        }

        private static Language language(String id) throws Exception {
            LanguageService service = DefaultLanguageService.getLanguageService();
            List<String> all = new ArrayList<>();
            for (LanguageDescription d : service.getLanguageDescriptions(false)) {
                String known = d.getLanguageID().getIdAsString();
                if (known.equalsIgnoreCase(id)) return service.getLanguage(d.getLanguageID());
                all.add(known);
            }
            String part = id.toLowerCase(Locale.ROOT);
            List<String> with = all.stream().filter(k -> k.toLowerCase(Locale.ROOT).contains(part)).sorted().toList();
            if (with.isEmpty()) with = Suggest.close(all, id);
            throw Err.badArgs("no language " + id).hint(with.isEmpty() ? LANGUAGES : "languages: " + String.join(", ", with));
        }
    }

    /** `f` loaded into the project as `name`, saved and closed. */
    private static DomainFile load(Req r, File f, String name, Raw raw) throws Exception {
        r.programs.makeRoom();
        r.m.setMessage("importing " + f.getName());
        Project project = r.programs.project;
        DomainFile df;
        ByteProvider roomy = raw.base == null && r.bool("recover", true) ? Undefined.of(f) : null;
        ProgramLoader.Builder b = ProgramLoader.builder().project(project).name(name).monitor(r.m);
        b = roomy == null ? b.source(f) : b.source(roomy);
        if (raw.language != null) b.language(raw.language).compiler(raw.compiler);
        LoadSpec ordinary = raw.language == null ? Variant.ordinary(f, r.m) : null;
        if (ordinary != null) {
            LanguageCompilerSpecPair of = ordinary.getLanguageCompilerSpec();
            b.loaders(ordinary.getLoader().getClass()).language(of.languageID).compiler(of.compilerSpecID);
        }
        if (raw.base != null) b.loaders(BinaryLoader.class).addLoaderArg("-loader-baseAddr", raw.base.toString(false));
        LoadResults<Program> results;
        try (roomy) {
            results = b.load();
        } catch (LoadException e) {
            // "No load spec found", or a base outside the language's memory
            throw Err.badArgs("can't load " + f.getName() + ": " + e.getMessage())
                .hint(raw.language == null
                    ? "raw bytes load with --language ID --base ADDR (ARM:LE:32:v8, AARCH64:LE:64:v8A, …), Intel HEX with --language alone" : "");
        }
        try {
            results.save(r.m);
            df = results.getPrimary().getSavedDomainFile();
        } finally {
            // Release the loader's instance before we open our own, so the
            // project holds exactly one live instance of the new file.
            results.close();
        }
        // Commit the project so the new file is durable even if the JVM is
        // killed before the store's periodic commit.
        r.programs.commit();
        r.loaded();
        return df;
    }
}
