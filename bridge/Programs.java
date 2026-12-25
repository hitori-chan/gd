package bridge;

import java.io.IOException;
import java.util.*;

import bridge.code.CIndex;
import bridge.code.KeptC;
import bridge.golang.GoConventions;
import bridge.program.Conventions;
import bridge.program.Encoding;

import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileOptions;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.plugin.assembler.Assembler;
import ghidra.app.plugin.assembler.Assemblers;
import ghidra.framework.model.DomainFile;
import ghidra.framework.model.DomainFolder;
import ghidra.framework.model.DomainObject;
import ghidra.framework.model.Project;
import ghidra.program.database.ProgramContentHandler;
import ghidra.program.database.data.DataTypeManagerDB;
import ghidra.program.model.address.AddressSpace;
import ghidra.program.model.address.GenericAddressSpace;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Program;
import ghidra.util.task.TaskMonitor;

/** The project's open programs, each under its own consumer with its own
 *  decompiler and assembler: the current one (the last imported) and the
 *  ones requests named. A program stays open, with its unsaved changes and
 *  its undo history, until it is closed or room is needed: past CAP the
 *  least recently used one is saved, then closed; but never one a Ghidra
 *  GUI shows, which is neither gd's to save nor to close. Lane only, except
 *  the snapshots. */
public final class Programs {
    /** Programs kept open. */
    static final int CAP = 4;

    /** Immutable view of the current program for the control plane. */
    record Snap(String name, String path, String language) {
        static final Snap NONE = new Snap(null, null, null);
    }

    public final Project project;
    // By project path. Access order: the eldest goes first.
    private final LinkedHashMap<String, Open> open = new LinkedHashMap<>(8, 0.75f, true);
    private Open current;
    private volatile Snap snap = Snap.NONE;
    private volatile List<String> others = List.of();
    /** What the next reply says beside its answer. */
    private final List<String> notes = new ArrayList<>();

    private final String build;
    private final boolean gui;

    Programs(Project project, String build, boolean gui) {
        this.project = project;
        this.build = build;
        this.gui = gui;
        if (gui) snapshot();
    }

    // ── control plane: snapshots only ──────────────────────────────────────

    Snap snap() { return snap; }

    /** The open programs but the current one, by path. */
    List<String> others() { return others; }

    private void snapshot() {
        if (gui) {
            List<DomainFile> live = live();
            snap = live.isEmpty() ? Snap.NONE : new Snap(live.get(0).getName(), live.get(0).getPathname(), null);
            others = live.stream().skip(1).map(DomainFile::getPathname).toList();
            return;
        }
        snap = current == null ? Snap.NONE
            : new Snap(current.df.getName(), current.df.getPathname(), current.p.getLanguageID().toString());
        others = open.values().stream().filter(o -> o != current).map(o -> o.df.getPathname()).toList();
    }

    // ── lane only ──────────────────────────────────────────────────────────

    /** The current program as it is (null: none), for a script that may
     *  need none. */
    public Program current() { return current == null ? null : current.p; }

    /** `spec` ("ls", "/ls", "dir/sub/ls") as a path in the project. */
    public static String path(String spec) {
        if (spec == null || spec.isBlank()) throw Err.badArgs("program name required");
        StringBuilder path = new StringBuilder();
        for (String part : spec.trim().split("/")) {
            if (!part.isEmpty()) path.append('/').append(part);
        }
        if (path.length() == 0) throw Err.badArgs("bad program path: " + spec);
        return path.toString();
    }

    /** A project file by name or path. */
    public DomainFile resolve(String spec) {
        DomainFile df = project.getProjectData().getFile(path(spec));
        if (df == null) {
            throw Err.notFound("no program " + spec + " in " + project.getName())
                .hint("its programs: " + names()).hint("`gd open FILE` imports one");
        }
        return df;
    }

    /** The project's program paths, root ones as bare names (for errors). */
    private String names() {
        List<String> out = new ArrayList<>();
        Deque<DomainFolder> todo = new ArrayDeque<>(List.of(project.getProjectData().getRootFolder()));
        while (!todo.isEmpty() && out.size() < 20) {
            DomainFolder f = todo.pop();
            for (DomainFile x : f.getFiles()) out.add(f.getParent() == null ? x.getName() : x.getPathname());
            todo.addAll(Arrays.asList(f.getFolders()));
        }
        return out.isEmpty() ? "none" : String.join(", ", out);
    }

    /** The first program in the project root (analyzeHeadless order); in a
     *  GUI, the one it shows. */
    DomainFile first() {
        List<DomainFile> live = gui ? live() : List.of();
        if (!live.isEmpty()) return live.get(0);
        for (DomainFile f : project.getProjectData().getRootFolder().getFiles()) {
            if (ProgramContentHandler.PROGRAM_CONTENT_TYPE.equals(f.getContentType())) return f;
        }
        return null;
    }

    /** The program a request targets: `spec` (a project file name or path,
     *  opened if it isn't; the current program stays the same) or, when
     *  absent, the current one (none yet: the project's first). */
    public Program get(String spec) {
        if (spec != null && !spec.isBlank()) return get(resolve(spec));
        if (current != null && !gui) return get(current.df);
        DomainFile df = first();
        if (df == null) throw Err.noProgram("no program in " + project.getName()).hint("`gd open FILE` imports one");
        return use(df);
    }

    /** `df`'s program, opened if it isn't. */
    public Program get(DomainFile df) {
        return open(df).p;
    }

    /** The same, as the current program. */
    public Program use(DomainFile df) {
        current = open(df);
        snapshot();
        return current.p;
    }

    private Open open(DomainFile df) {
        Open o = opened(df);
        if (!gui) plainAddresses(o.p);
        conventions(o.p);
        return o;
    }

    /** Ghidra reads the names of a program's calling conventions when one is
     *  first asked for, also after an undo, and lets threads look into them
     *  half read. A method whose `__thiscall` isn't found then has no `this`
     *  until the program is opened again: so they are read here, before a
     *  request's threads ask. */
    private static void conventions(Program p) {
        if (p.getDataTypeManager() instanceof DataTypeManagerDB d) d.getCallingConventionName(Byte.MAX_VALUE);
    }

    /** An address without its space's name is in the default one, where a
     *  language has several (RISC-V's `ram` beside `csreg`) as where it has
     *  one. Ghidra keeps this per language and turns it on again with each
     *  program it loads: so for every request. A GUI's display isn't gd's to
     *  change. */
    private static void plainAddresses(Program p) {
        for (AddressSpace s : new AddressSpace[] {p.getAddressFactory().getDefaultAddressSpace(), p.getLanguage().getDefaultSpace()}) {
            if (s instanceof GenericAddressSpace named) named.setShowSpaceName(false);
        }
    }

    private Open opened(DomainFile df) {
        String key = df.getPathname();
        Open o = open.get(key);
        if (o != null && o.take() && usable(o.p)) return o;
        boolean wasCurrent = o != null && o == current;
        if (o != null) close(key); // its file was closed under us: open it again
        else makeRoom();
        Open.Hold hold = new Open.Hold();
        DomainObject obj;
        try {
            obj = df.getDomainObject(hold, true, false, TaskMonitor.DUMMY);
        } catch (Exception e) {
            throw Err.io("cannot open " + key + ": " + e.getMessage());
        }
        if (!(obj instanceof Program p)) {
            obj.release(hold);
            throw Err.badArgs("not a program: " + key);
        }
        GoConventions.correct(p);
        o = new Open(df, p, hold, build);
        open.put(key, o);
        if (wasCurrent) current = o;
        snapshot();
        return o;
    }

    /** Close the least recently used programs until one more fits, their
     *  changes saved. One that can't be saved stays open: what it holds is
     *  nowhere else. */
    public void makeRoom() {
        for (Open o : List.copyOf(open.values())) {
            if (open.size() < CAP) return;
            if (o == current) continue;
            String key = o.df.getPathname();
            try {
                if (!shared(o.p)) save(o.p, TaskMonitor.DUMMY);
            } catch (Exception e) {
                notes.add("cannot save " + key.substring(1) + ", so it stays open: " + e.getMessage());
                continue;
            }
            close(key);
        }
    }

    /** What happened on the way to a reply, for its `notes`. */
    void takeNotes(List<String> to) {
        to.addAll(notes);
        notes.clear();
    }

    /** Close the program at `path`, if it is open, its unsaved changes
     *  dropped. */
    public void close(String path) {
        Open o = open.remove(path);
        if (o == null) return;
        if (o == current) current = null;
        snapshot();
        o.close();
    }

    // ── in Ghidra's GUI ────────────────────────────────────────────────────

    /** After a request, and now and then: give up the programs the GUI
     *  shows. One only gd has open stays while it holds writes: the GUI
     *  asks about them as it closes the project. */
    void done() {
        if (!gui) return;
        for (Open o : List.copyOf(open.values())) {
            o.giveBack();
            if (o.done()) close(o.df.getPathname());
        }
        snapshot();
    }

    /** The project's open programs by path, those only gd has open last. */
    private List<DomainFile> live() {
        return project.getOpenData().stream()
            .filter(f -> ProgramContentHandler.PROGRAM_CONTENT_TYPE.equals(f.getContentType())
                && project.getProjectLocator().equals(f.getProjectLocator()))
            .sorted(Comparator.comparing((DomainFile f) -> !Open.shown(f.getConsumers())).thenComparing(DomainFile::getPathname))
            .toList();
    }

    /** A GUI shows `p`, and may have unsaved work of the user's in it. */
    public boolean shared(Program p) {
        return gui && Open.shown(p.getConsumerList());
    }

    /** Refuse to delete or replace `df` while a GUI shows it. */
    public void notShown(DomainFile df) {
        if (gui && Open.shown(df.getConsumers())) {
            throw Err.badState(df.getName() + " is open in Ghidra's GUI").hint("close it there first");
        }
    }

    /** Refuse to delete or replace `df` when it isn't as it was at `state`,
     *  when the one who asks looked at it: another wrote since. */
    public void unchanged(DomainFile df, String state) {
        if (state != null && !state.equals(state(df))) {
            throw Err.badState(df.getName() + " has changed since gd looked at it: it stays").hint("try again");
        }
    }

    private String state(DomainFile df) {
        Open o = open.get(df.getPathname());
        return o == null ? save(df) : state(o.p);
    }

    private static final String PROCESS = ProcessHandle.current().pid() + "." + System.currentTimeMillis();

    /** A program's state: as it was saved, or as changed since. */
    public static String state(Program p) {
        String saved = save(p.getDomainFile());
        return p.isChanged() ? saved + "." + PROCESS + "." + p.getModificationNumber() : saved;
    }

    /** Commit the project's own files. A GUI's saves its tools with them:
     *  that is the GUI's to do. */
    public void commit() {
        if (!gui) try { project.save(); } catch (Exception ignored) {}
    }

    void closeAll() {
        for (String path : List.copyOf(open.keySet())) close(path);
    }

    /** Save every open program; the ones that couldn't be: "NAME: why". */
    List<String> saveAll(TaskMonitor m) {
        List<String> failed = new ArrayList<>();
        for (Open o : List.copyOf(open.values())) {
            if (o.p.isClosed()) continue;
            try {
                save(o.p, m);
            } catch (Exception e) {
                failed.add(o.df.getPathname().substring(1) + ": " + e.getMessage());
            }
        }
        return failed;
    }

    /** `df` as `name`, in place of `old`, which is deleted, unless null.
     *  Both are closed: `df` is saved already, and `old`'s changes go with
     *  it. */
    public DomainFile place(DomainFile df, String name, DomainFile old) throws Exception {
        close(df.getPathname());
        if (old == null) return df.setName(name);
        close(old.getPathname());
        DomainFile aside = old.setName(freeName(old.getParent(), name + ".old"));
        try {
            df = df.setName(name);
        } catch (Exception e) {
            aside.setName(name);
            throw e;
        }
        KeptC.delete(aside);
        aside.delete();
        return df;
    }

    /** `name`, or `name2`, `name3`… when `dir` has it. */
    public static String freeName(DomainFolder dir, String name) {
        String free = name;
        for (int i = 2; dir.getFile(free) != null; i++) free = name + i;
        return free;
    }

    /** `p` answers table reads, now or in a few moments: one whose backing
     *  file was closed under us does not. */
    private static boolean usable(Program p) {
        if (p.isClosed()) return false;
        if (alive(p, true)) return true;
        for (int i = 0; i < 5; i++) {
            try {
                Thread.sleep(300);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                return false;
            }
            if (alive(p, false)) return true;
        }
        return false;
    }

    private static boolean alive(Program p, boolean full) {
        try {
            if (full) p.getFunctionManager().getFunctionCount();
            p.getSymbolTable().getSymbolIterator().hasNext();
            return true;
        } catch (Throwable t) {
            return false;
        }
    }

    private Open of(Program p) {
        for (Open o : open.values()) if (o.p == p) return o;
        throw Err.internal("program is not open: " + p.getName());
    }

    /** `f` decompiled: a recent result for this program state, else the
     *  program's decompiler (a completed result is kept). */
    public DecompileResults decompile(Program p, Function f, int timeoutSecs, TaskMonitor m) {
        return of(p).decompile(f, timeoutSecs, m);
    }

    /** The C of the program's functions, kept. */
    public CIndex c(Program p) {
        Open o = of(p);
        if (o.c == null) o.c = new CIndex(p, o.disk);
        return o.c;
    }

    public static void configure(DecompInterface d, Program p) {
        // The program's decompiler options, as the GUI applies them; the
        // process defaults differ (read-only memory is not constant, so
        // calls through a RELRO GOT stay `(*(code *)PTR_x)()`).
        DecompileOptions opts = new DecompileOptions();
        opts.grabFromProgram(p);
        // Constants in hex, as everything else gd prints: the default
        // (best fit) prints round values in decimal (`this + 10000` for
        // +0x2710). DecompileCmds.c prints 0x0..0x9 as digits.
        opts.setIntegerFormat(DecompileOptions.IntegerFormatEnum.Hexadecimal);
        // All of the program's functions have it: it says nothing.
        if (Conventions.has(p, Conventions.ELFV2)) opts.setConventionPrint(false);
        d.setOptions(opts);
    }

    public Assembler assembler(Program p) {
        Open o = of(p);
        if (o.assembler == null) {
            boolean x86 = p.getLanguage().getProcessor().toString().equals("x86");
            o.assembler = x86 ? Assemblers.getAssembler(p, new Encoding()) : Assemblers.getAssembler(p);
        }
        return o.assembler;
    }

    /** Which save of which program `df` holds: Ghidra counts the saves. */
    public static String save(DomainFile df) {
        return df.getFileID() + "." + df.getVersion();
    }

    /** Save the open program in place (DomainObject.save — it stays open, so
     *  no reopen and no consumer juggling). Save is refused while a
     *  transaction is active (e.g. a background analysis task): wait,
     *  bounded. */
    public static void save(Program p, TaskMonitor m) throws Exception {
        if (!p.isChanged()) return;
        if (!p.canSave()) throw Err.badState("program cannot be saved (read-only file or project)");
        String lastErr = null;
        for (int i = 0; i < 100; i++) { // ~30 s
            m.checkCancelled();
            try {
                p.save("gd save", m);
                return;
            } catch (IOException e) {
                lastErr = String.valueOf(e.getMessage());
                if (!lastErr.contains("active transaction")) throw Err.io("save failed: " + lastErr);
                Thread.sleep(300);
            }
        }
        throw Err.badState("save failed: a transaction stayed open for 30 s (" + lastErr + ")");
    }
}
