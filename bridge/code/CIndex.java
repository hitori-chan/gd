package bridge.code;

import java.util.*;
import java.util.concurrent.CancellationException;
import java.util.concurrent.ConcurrentHashMap;

import bridge.Programs;
import bridge.Req;
import bridge.cmd.DecompileCmds;
import bridge.program.Names;
import bridge.program.Prog;

import ghidra.app.decompiler.DecompileResults;
import ghidra.app.decompiler.parallel.DecompilerCallback;
import ghidra.app.decompiler.parallel.ParallelDecompiler;
import ghidra.framework.data.DomainObjectAdapterDB;
import ghidra.framework.model.DomainObjectChangeRecord;
import ghidra.framework.model.DomainObjectChangedEvent;
import ghidra.framework.model.DomainObjectEvent;
import ghidra.framework.model.DomainObjectListener;
import ghidra.framework.model.TransactionInfo;
import ghidra.framework.model.TransactionListener;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressIterator;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.address.AddressSpace;
import ghidra.program.model.data.DataType;
import ghidra.program.model.data.DataTypePath;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Program;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.Symbol;
import ghidra.program.model.symbol.SymbolType;
import ghidra.program.util.ProgramChangeRecord;
import ghidra.program.util.ProgramEvent;
import ghidra.util.Swing;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

/** The C of a program's functions (CCode), decompiled side by side, once,
 *  and kept while nothing it rests on changes: a write drops the C of the
 *  functions it can show in (a comment's function; a renamed function's
 *  callers; the functions naming a changed type), and the next command
 *  that needs those makes them again. Lane only, but for the listener. */
public final class CIndex implements DomainObjectListener {
    /** What is kept of a function: its C, packed, with the addresses and
     *  types it names; or why it has none, and the seconds it was given. */
    record Kept(byte[] code, long[] names, String[] types, String failed, int secs) {}

    /** Seconds one function of many may take: one the decompiler can't
     *  settle doesn't hold the rest. */
    public static final int EACH = 60;
    /** Changes looked at one by one; past this, all the C is dropped. */
    private static final int MANY = 50_000;

    private final Program p;
    private final KeptC disk;
    /** The C on disk isn't read yet; what is in memory isn't there. */
    private boolean unread, unwritten;
    private long wrote = System.nanoTime();
    /** C goes to disk as soon as it is made when the last write, or the
     *  opening, is longer ago than this. */
    private static final long WRITE_NS = 20_000_000_000L;
    private final Map<Address, Kept> made = new ConcurrentHashMap<>();
    private final Map<String, String> typeNames = new ConcurrentHashMap<>(); // one String per name
    private final List<ProgramChangeRecord> changes = new ArrayList<>();
    private boolean all, restored;
    /** Everything changed since the first C was made: what an undo or a
     *  redo can bring back. */
    private Changed ever = new Changed();
    private final History history = new History();

    /** What changes touch: addresses, types by name, functions by entry;
     *  or anything at all. */
    private static final class Changed {
        final AddressSet at = new AddressSet();
        final Set<String> types = new HashSet<>();
        final Set<Address> in = new HashSet<>();
        boolean any;

        boolean isEmpty() {
            return !any && at.isEmpty() && types.isEmpty() && in.isEmpty();
        }
    }

    public CIndex(Program p, KeptC disk) {
        this.p = p;
        this.disk = disk;
        unread = disk.exists();
        history.start();
        p.addListener(this);
        p.addTransactionListener(history);
    }

    public void close() {
        write();
        p.removeListener(this);
        p.removeTransactionListener(history);
        made.clear();
    }

    /** Put the C on disk when it is of the program as its file has it: C
     *  made since, or what a save's writes left of the C there. */
    private void write() {
        if (p.isClosed() || p.isChanged() || !unwritten && disk.current()) return;
        refresh();
        disk.write(made);
        unwritten = false;
        wrote = System.nanoTime();
    }

    /** The functions with C of their own: neither an import nor a jump to
     *  another function. */
    public static boolean hasC(Function f) {
        return !f.isThunk() && !f.isExternal() && Prog.noCode(f) == null;
    }

    public static List<Function> functions(Req r) throws Exception {
        List<Function> out = new ArrayList<>();
        for (Function f : r.p.getFunctionManager().getFunctions(true)) {
            r.checkCancelled();
            if (hasC(f)) out.add(f);
        }
        return out;
    }

    /** Decompile those of `wanted` whose C isn't kept, each in at most
     *  `secs`. What was made stays when the command is cancelled. */
    void make(Req r, Collection<Function> wanted, int secs) throws Exception {
        make(r, wanted, secs, null);
    }

    /** `until`: those in their order, for as long as that goes on. */
    private void make(Req r, Collection<Function> wanted, int secs, Deadline until) throws Exception {
        refresh();
        List<Function> todo = new ArrayList<>();
        for (Function f : wanted) {
            Kept k = made.get(f.getEntryPoint());
            if (k == null || (k.failed != null && k.secs > 0 && k.secs < secs)) todo.add(f);
        }
        if (todo.isEmpty()) return;
        TaskMonitor m = until == null ? r.m : until;
        if (todo.size() <= 2) { // a running decompiler, not a pool of new ones
            for (Function f : todo) {
                DecompileResults dr = m.isCancelled() ? null : r.programs.decompile(p, f, secs, m);
                if (!m.isCancelled()) keep(f, dr, secs);
            }
            r.checkCancelled();
            return;
        }
        if (until == null) todo.sort(Comparator.comparingLong((Function f) -> Prog.bodySize(f.getBody())).reversed()); // a long one last would run alone
        DecompilerCallback<Void> each = new DecompilerCallback<>(p, d -> Programs.configure(d, p)) {
            /** The queue has a monitor of its own, which hears of a cancel
             *  only while it runs, not of one before. */
            @Override
            public Void process(Function f, TaskMonitor own) throws Exception {
                return m.isCancelled() ? null : super.process(f, own);
            }

            @Override
            public Void process(DecompileResults dr, TaskMonitor own) {
                if (!own.isCancelled() && !m.isCancelled() && dr != null) keep(dr.getFunction(), dr, secs);
                return null;
            }
        };
        each.setTimeout(secs);
        r.m.setMessage("decompiling " + todo.size() + " functions");
        try {
            ParallelDecompiler.decompileFunctions(each, todo, m);
        } catch (CancelledException | CancellationException | InterruptedException e) {
            if (until == null || !until.isCancelled()) throw e;
        } finally {
            each.dispose();
            if (System.nanoTime() - wrote > WRITE_NS) write(); // else as the program closes
        }
        r.checkCancelled();
    }

    private void keep(Function f, DecompileResults dr, int secs) {
        Kept k;
        if (DecompileCmds.completed(dr)) {
            try {
                CCode.Read c = CCode.read(p, dr);
                String[] types = c.types().stream().map(t -> typeNames.computeIfAbsent(t, x -> x)).toArray(String[]::new);
                k = new Kept(c.code().pack(), c.names(), types, null, secs);
            } catch (RuntimeException | StackOverflowError e) {
                e.printStackTrace();
                k = new Kept(null, new long[0], new String[0], "its C can't be read: " + e, 0);
            }
        } else {
            boolean late = dr != null && dr.isTimedOut();
            String why = dr == null || dr.getErrorMessage() == null || dr.getErrorMessage().isBlank() ? "decompile failed"
                : dr.getErrorMessage().trim();
            k = new Kept(null, new long[0], new String[0], late ? "not decompiled in " + secs + " s" : why, late ? secs : 0);
        }
        made.put(f.getEntryPoint(), k);
        unwritten = true;
    }

    /** A function's C (made before), or null when it has none. */
    CCode get(Function f) {
        Kept k = made.get(f.getEntryPoint());
        return k == null || k.code == null ? null : CCode.unpack(k.code);
    }

    /** What a command does with a function's C; false: it has enough. */
    @FunctionalInterface
    public interface Use {
        boolean take(Function f, CCode c) throws Exception;
    }

    /** The C of `wanted`, made as needed, each given to `use` in order;
     *  the functions without C are said in one note. `few`: `use` may have
     *  enough early, so a slice is made at a time. */
    public void each(Req r, Collection<Function> wanted, int secs, boolean few, Use use) throws Exception {
        List<Function> list = List.copyOf(wanted);
        if (!few) make(r, list, secs);
        for (int i = 0; i < list.size(); i += SLICE) {
            r.checkCancelled();
            List<Function> slice = list.subList(i, Math.min(i + SLICE, list.size()));
            if (few) make(r, slice, secs);
            List<CCode> code = slice.parallelStream().map(this::get).toList();
            for (int k = 0; k < slice.size(); k++) {
                if (code.get(k) != null && !use.take(slice.get(k), code.get(k))) return;
            }
        }
        noteFailed(r, list);
    }

    /** `each`, for `ms` and no longer: what has C by then is given to
     *  `use`. The functions likely to have `text` come first, unless `few`
     *  are enough. How many weren't got to. */
    public int within(Req r, List<Function> list, int secs, boolean few, long ms, String text, boolean regex, Use use) throws Exception {
        try (Deadline end = new Deadline(r.m, ms)) {
            if (!few) {
                List<Function> order;
                try (Deadline part = new Deadline(end, ms / 4)) {
                    order = Likely.first(p, list, text, regex, part);
                }
                make(r, order, secs, end);
            }
            for (int i = 0; i < list.size(); i += SLICE) {
                r.checkCancelled();
                List<Function> slice = list.subList(i, Math.min(i + SLICE, list.size()));
                if (few && !end.isCancelled()) make(r, slice, secs, end);
                List<CCode> code = slice.parallelStream().map(this::get).toList();
                for (int k = 0; k < slice.size(); k++) {
                    if (code.get(k) != null && !use.take(slice.get(k), code.get(k))) return 0;
                }
            }
        }
        noteFailed(r, list);
        return (int) list.stream().filter(f -> !made.containsKey(f.getEntryPoint())).count();
    }

    public static final int SLICE = 512;

    /** Why a function has no C. */
    String why(Function f) {
        Kept k = made.get(f.getEntryPoint());
        return k == null || k.failed == null ? "no C" : k.failed;
    }

    private void noteFailed(Req r, List<Function> wanted) {
        Map<String, List<String>> why = new LinkedHashMap<>();
        int n = 0;
        for (Function f : wanted) {
            Kept k = made.get(f.getEntryPoint());
            if (k == null || k.failed == null) continue;
            n++;
            why.computeIfAbsent(k.failed, x -> new ArrayList<>()).add(Names.qn(f));
        }
        if (n == 0) return;
        StringBuilder sb = new StringBuilder(n + (n == 1 ? " function has" : " functions have") + " no C, so not looked at: ");
        List<String> parts = new ArrayList<>();
        for (Map.Entry<String, List<String>> e : why.entrySet()) {
            if (parts.size() == 3) {
                parts.add("…");
                break;
            }
            List<String> f = e.getValue();
            parts.add(String.join(", ", f.subList(0, Math.min(3, f.size()))) + (f.size() > 3 ? " and " + (f.size() - 3) + " more" : "")
                + " (" + e.getKey() + ")");
        }
        r.notes.add(sb + String.join("; ", parts));
    }

    // ── what a change drops ────────────────────────────────────────────────

    private static final Set<ProgramEvent> NOT_IN_C = EnumSet.of(ProgramEvent.SYMBOL_SOURCE_CHANGED,
        ProgramEvent.SYMBOL_ANCHOR_FLAG_CHANGED, ProgramEvent.SYMBOL_ASSOCIATION_ADDED, ProgramEvent.SYMBOL_ASSOCIATION_REMOVED,
        ProgramEvent.EXTERNAL_ENTRY_ADDED, ProgramEvent.EXTERNAL_ENTRY_REMOVED, ProgramEvent.PROGRAM_TREE_CREATED,
        ProgramEvent.PROGRAM_TREE_REMOVED, ProgramEvent.PROGRAM_TREE_RENAMED, ProgramEvent.GROUP_ADDED, ProgramEvent.GROUP_REMOVED,
        ProgramEvent.GROUP_RENAMED, ProgramEvent.GROUP_COMMENT_CHANGED, ProgramEvent.GROUP_ALIAS_CHANGED,
        ProgramEvent.GROUP_REPARENTED, ProgramEvent.MODULE_REORDERED, ProgramEvent.FRAGMENT_MOVED, ProgramEvent.FRAGMENT_CHANGED,
        ProgramEvent.DATA_TYPE_CATEGORY_ADDED, ProgramEvent.DATA_TYPE_CATEGORY_REMOVED, ProgramEvent.DATA_TYPE_CATEGORY_RENAMED,
        ProgramEvent.DATA_TYPE_CATEGORY_MOVED, ProgramEvent.SOURCE_ARCHIVE_ADDED, ProgramEvent.SOURCE_ARCHIVE_CHANGED,
        ProgramEvent.BOOKMARK_TYPE_ADDED, ProgramEvent.BOOKMARK_TYPE_REMOVED, ProgramEvent.BOOKMARK_ADDED,
        ProgramEvent.BOOKMARK_REMOVED, ProgramEvent.BOOKMARK_CHANGED, ProgramEvent.FUNCTION_TAG_CREATED,
        ProgramEvent.FUNCTION_TAG_CHANGED, ProgramEvent.FUNCTION_TAG_DELETED, ProgramEvent.FUNCTION_TAG_APPLIED,
        ProgramEvent.FUNCTION_TAG_UNAPPLIED, ProgramEvent.CODE_UNIT_PROPERTY_CHANGED, ProgramEvent.CODE_UNIT_PROPERTY_ALL_REMOVED,
        ProgramEvent.CODE_UNIT_PROPERTY_RANGE_REMOVED, ProgramEvent.ADDRESS_PROPERTY_MAP_ADDED,
        ProgramEvent.ADDRESS_PROPERTY_MAP_REMOVED, ProgramEvent.ADDRESS_PROPERTY_MAP_CHANGED, ProgramEvent.INT_PROPERTY_MAP_ADDED,
        ProgramEvent.INT_PROPERTY_MAP_REMOVED, ProgramEvent.INT_PROPERTY_MAP_CHANGED, ProgramEvent.CODE_UNIT_USER_DATA_CHANGED,
        ProgramEvent.USER_DATA_CHANGED, ProgramEvent.RELOCATION_ADDED, ProgramEvent.SOURCE_FILE_ADDED,
        ProgramEvent.SOURCE_FILE_REMOVED, ProgramEvent.SOURCE_MAP_CHANGED);

    private static final Set<ProgramEvent> TYPES = EnumSet.of(ProgramEvent.DATA_TYPE_ADDED, ProgramEvent.DATA_TYPE_REMOVED,
        ProgramEvent.DATA_TYPE_RENAMED, ProgramEvent.DATA_TYPE_MOVED, ProgramEvent.DATA_TYPE_CHANGED, ProgramEvent.DATA_TYPE_REPLACED);

    /** Any thread: only noted here, looked at on the lane. */
    @Override
    public void domainObjectChanged(DomainObjectChangedEvent ev) {
        synchronized (changes) {
            for (DomainObjectChangeRecord c : ev) {
                if (all) return;
                if (c.getEventType() == DomainObjectEvent.RESTORED) { // an undo, a redo
                    restored = true;
                } else if (c.getEventType() == DomainObjectEvent.PROPERTY_CHANGED) {
                    all |= c.getOldValue() instanceof String s && s.startsWith("Decompiler."); // how it prints
                } else if (c instanceof ProgramChangeRecord pc && pc.getEventType() instanceof ProgramEvent e && !NOT_IN_C.contains(e)) {
                    changes.add(pc);
                    all = changes.size() > MANY;
                }
            }
            if (all) changes.clear();
        }
    }

    /** Whether an undo or a redo went past the writes `ever` knows: into one
     *  from before the first C was made. */
    private final class History implements TransactionListener {
        private int before, depth; // undoable writes: older than the C, in all
        private boolean redo; // what can be redone is older than the C
        boolean lost;

        void start() {
            before = depth = p.getAllUndoNames().size();
            redo = !p.getAllRedoNames().isEmpty();
            lost = false;
        }

        @Override
        public void transactionStarted(DomainObjectAdapterDB o, TransactionInfo t) {}

        @Override
        public void transactionEnded(DomainObjectAdapterDB o) {
            TransactionInfo t = p.getCurrentTransactionInfo();
            synchronized (changes) {
                // Ghidra keeps 50 writes: a new one then pushes out the oldest
                if (t != null && t.hasCommittedDBTransaction() && p.getAllUndoNames().size() == depth && before > 0) before--;
            }
        }

        @Override
        public void undoStackChanged(DomainObjectAdapterDB o) {
            synchronized (changes) {
                depth = p.getAllUndoNames().size();
                if (p.getAllRedoNames().isEmpty()) redo = false;
            }
        }

        @Override
        public void undoRedoOccurred(DomainObjectAdapterDB o) {
            synchronized (changes) {
                int now = p.getAllUndoNames().size();
                lost |= now < before || (redo && now > depth);
            }
        }
    }

    /** Drop the C that what changed since can show in. */
    private void refresh() {
        Swing.runNow(p::flushEvents); // in a GUI, behind what an undo told that thread to say
        if (unread) {
            unread = false;
            made.putAll(disk.read(p)); // of the program as it was opened: what changed since follows
        }
        List<ProgramChangeRecord> now;
        boolean undone;
        synchronized (changes) {
            now = List.copyOf(changes);
            changes.clear();
            undone = restored;
            if (all || history.lost) made.clear();
            all = restored = false;
            if (made.isEmpty()) {
                ever = new Changed();
                history.start();
                return;
            }
        }
        Changed c = new Changed();
        for (ProgramChangeRecord x : now) add(c, x);
        ever.at.add(c.at);
        ever.types.addAll(c.types);
        ever.in.addAll(c.in);
        ever.any |= c.any;
        if (undone) c = ever; // it is as some of the writes since left it
        if (c.any) {
            made.clear();
            refresh();
            return;
        }
        if (c.isEmpty()) return;
        Set<Address> stale = new HashSet<>(c.in);
        if (!c.at.isEmpty()) {
            p.getFunctionManager().getFunctionsOverlapping(c.at).forEachRemaining(f -> stale.add(f.getEntryPoint()));
            for (AddressIterator it = p.getReferenceManager().getReferenceDestinationIterator(c.at, true); it.hasNext(); ) {
                for (Reference ref : p.getReferenceManager().getReferencesTo(it.next())) {
                    Function f = Prog.containing(p, ref.getFromAddress());
                    if (f != null) stale.add(f.getEntryPoint());
                }
            }
        }
        made.keySet().removeAll(stale);
        AddressSet at = c.at;
        Set<String> types = c.types;
        if (at.isEmpty() && types.isEmpty()) return;
        made.values().removeIf(k -> names(k, at) || Arrays.stream(k.types).anyMatch(types::contains));
    }

    /** What one change touches, into `to`. */
    private void add(Changed to, ProgramChangeRecord c) {
        ProgramEvent e = (ProgramEvent) c.getEventType();
        if (TYPES.contains(e)) {
            type(c.getOldValue(), to.types);
            type(c.getNewValue(), to.types);
            return;
        }
        if (c.getObject() instanceof Symbol s) {
            if (s.getParentNamespace() instanceof Function f && s.getSymbolType() != SymbolType.LABEL) {
                to.in.add(f.getEntryPoint()); // its variable; a parameter's type is the function's change
                return;
            }
            if (s.getSymbolType().isNamespace() && s.getSymbolType() != SymbolType.FUNCTION) {
                to.any |= e != ProgramEvent.SYMBOL_ADDED; // a class renamed: any name in it
                return;
            }
        }
        if (c.getStart() == null || !c.getStart().isMemoryAddress() && !c.getStart().isExternalAddress()) {
            if (c.getObject() instanceof Function f) to.in.add(f.getEntryPoint());
            else if (c.getStart() == null) to.any = true; // the memory map, the language
            return;
        }
        Address end = c.getEnd() != null && c.getEnd().hasSameAddressSpace(c.getStart()) && c.getEnd().compareTo(c.getStart()) >= 0
            ? c.getEnd() : c.getStart();
        to.at.add(c.getStart(), end);
        Function f = p.getFunctionManager().getFunctionAt(c.getStart());
        if (f != null) Prog.callTargets(f).forEach(t -> to.at.add(t, t)); // named by its thunks too
    }

    private boolean names(Kept k, AddressSet at) {
        for (long a : k.names) {
            for (AddressSpace s : p.getAddressFactory().getAddressSpaces()) {
                boolean code = s == p.getAddressFactory().getDefaultAddressSpace() || s.isOverlaySpace();
                if (code && at.contains(CCode.address(p, s, a))) return true;
            }
        }
        return false;
    }

    /** A type's name, and those of the types holding one: their layout may
     *  move with it. */
    private static void type(Object o, Set<String> out) {
        if (o instanceof DataTypePath path) {
            out.add(path.getDataTypeName());
        } else if (o instanceof String name) {
            out.add(name);
        } else if (o instanceof DataType dt) {
            Deque<DataType> todo = new ArrayDeque<>(List.of(dt));
            Set<DataType> seen = new HashSet<>();
            while (!todo.isEmpty()) {
                DataType t = todo.pop();
                if (!seen.add(t)) continue;
                out.add(t.getName());
                todo.addAll(t.getParents());
            }
        }
    }
}
