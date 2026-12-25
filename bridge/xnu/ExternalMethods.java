package bridge.xnu;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.util.*;

import bridge.Programs;
import bridge.code.CallValues;
import bridge.code.Ranges;
import bridge.cxx.Metaclasses;
import bridge.cxx.Ptrauth;
import bridge.cxx.VirtualCalls;
import bridge.cxx.VtableReader;
import bridge.cxx.Vtables;
import bridge.program.Bytes;
import bridge.program.Prog;
import bridge.program.Scan;

import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.pcode.HighFunction;
import ghidra.program.model.pcode.PcodeOp;
import ghidra.program.model.pcode.PcodeOpAST;
import ghidra.program.model.symbol.Namespace;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.Symbol;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

/** The external methods of IOKit's user clients: the tables a client's
 *  `externalMethod` picks a handler from, and what each entry checks before
 *  it runs. Two forms:
 *
 *  - `IOUserClient2022::dispatchExternalMethod(selector, arguments, table,
 *    count, target, reference)` takes the table and its length;
 *  - the older `IOUserClient::externalMethod(selector, arguments, dispatch,
 *    target, reference)` takes the selector's one entry, so the client's own
 *    code picks it: `&table[selector]` below a bound, or an entry of its own
 *    for a selector it compares with.
 *
 *  What a call is handed comes from the decompiler (CallValues), and a table
 *  counts only when each of its entries reads as one. */
public final class ExternalMethods {
    private ExternalMethods() {}

    /** The two layouts of an entry. */
    public enum Kind {
        NEW("IOExternalMethodDispatch2022", 0x28), OLD("IOExternalMethodDispatch", 0x18);

        public final String type;
        public final int size;

        Kind(String type, int size) {
            this.type = type;
            this.size = size;
        }
    }

    /** What a method takes as many or as much of as its caller gives. */
    public static final long ANY = 0xffff_ffffL;
    /** Selectors a table is read for, at most (IOUserServer's start at
     *  0x1000), and the most a structure an entry checks holds. */
    private static final int MOST = 8192, LARGE = 0x100_0000;
    private static final int SECONDS = 60;

    /** An entry: the selector that picks it, its handler (null: none, the
     *  client goes on itself) and what it checks. */
    public record Entry(long selector, Address handler, long scalarsIn, long sizeIn, long scalarsOut, long sizeOut,
            boolean async, String entitlement) {
        boolean empty() {
            return handler == null && scalarsIn == 0 && sizeIn == 0 && scalarsOut == 0 && sizeOut == 0 && !async && entitlement == null;
        }
    }

    /** A table, or a lone entry (`count` 0): where it starts, the function
     *  that hands it over, that function's class (null: none known), whether
     *  the handlers are called on that class's object, and the entries that
     *  selectors pick. */
    public record Table(Kind kind, Address at, int count, Function by, String cls, boolean own, List<Entry> entries) {}

    private static final String OLDER = "14externalMethodEjP25IOExternalMethodArgumentsP24IOExternalMethodDispatchP8OSObjectPv";

    /** Every table of the program, by address. */
    public static List<Table> of(Program p, TaskMonitor m) throws CancelledException {
        return of(p, calls(p, m), m);
    }

    /** The calls that hand a table or an entry over, by the function that
     *  makes them. A program that registers no class with IOKit, and names
     *  no `externalMethod`, has none. */
    static Map<Function, Map<Address, Kind>> calls(Program p, TaskMonitor m) throws CancelledException {
        if (p.getDefaultPointerSize() != 8 || Metaclasses.of(p, m).byClass.isEmpty()
                && !p.getSymbolTable().getSymbols("externalMethod").hasNext()
                && !p.getSymbolTable().getSymbols("dispatchExternalMethod").hasNext()) return Map.of();
        Map<Function, Map<Address, Kind>> calls = new LinkedHashMap<>();
        newer(p, calls);
        older(p, m, calls);
        return calls;
    }

    static List<Table> of(Program p, Map<Function, Map<Address, Kind>> calls, TaskMonitor m) throws CancelledException {
        if (calls.isEmpty()) return List.of();
        Reader r = new Reader(p);
        DecompInterface d = new DecompInterface();
        try {
            Programs.configure(d, p);
            CallValues.configure(d);
            if (!d.openProgram(p)) return List.of();
            for (Map.Entry<Function, Map<Address, Kind>> c : calls.entrySet()) {
                m.checkCancelled();
                DecompileResults dr = d.decompileFunction(c.getKey(), SECONDS, m);
                HighFunction hf = dr == null ? null : dr.getHighFunction();
                if (hf != null) r.read(c.getKey(), hf, c.getValue());
            }
        } finally {
            d.dispose();
        }
        return r.tables();
    }

    // ── the calls ──────────────────────────────────────────────────────────

    /** The method `name` of `cls`: this program's, or an import, whose
     *  namespace is under its library's. */
    static List<Symbol> members(Program p, String cls, String name) {
        List<Symbol> out = new ArrayList<>();
        for (Symbol s : p.getSymbolTable().getSymbols(name)) if (cls.equals(s.getParentNamespace().getName())) out.add(s);
        return out;
    }

    /** `IOUserClient::externalMethod` itself. */
    private static boolean isBase(Symbol s) {
        return "IOUserClient".equals(s.getParentNamespace().getName());
    }

    private static void newer(Program p, Map<Function, Map<Address, Kind>> calls) {
        for (Symbol s : members(p, "IOUserClient2022", "dispatchExternalMethod")) direct(p, s.getAddress(), Kind.NEW, calls);
    }

    /** Calls of a base's `externalMethod` with a dispatch: virtual ones whose
     *  discriminator is the method's, or that go through a named class's
     *  vtable at its slot; and direct ones. */
    private static void older(Program p, TaskMonitor m, Map<Function, Map<Address, Kind>> calls) throws CancelledException {
        for (Symbol s : p.getSymbolTable().getSymbols("externalMethod")) {
            if (isBase(s) || isOlder(Ptrauth.mangledAt(p, s.getAddress()))) direct(p, s.getAddress(), Kind.OLD, calls);
        }
        Vtables vts = Vtables.of(p, m);
        Set<Long> slots = new HashSet<>();
        for (Vtables.Cls c : vts.classes) {
            for (Vtables.Vtable vt : c.vtables()) {
                for (Vtables.Entry e : vt.entries()) {
                    String name = e.symbol() != null ? e.symbol() : e.target() == null ? null : Ptrauth.mangledAt(p, e.target());
                    if (isOlder(name)) slots.add(e.cell().subtract(vt.point()));
                }
            }
        }
        int disc = Ptrauth.hash("_ZN12IOUserClient" + OLDER);
        for (VirtualCalls.Site s : sites(p, vts, disc, m)) {
            if (s.disc() != null ? s.disc() == disc : s.vtable() != null && slots.contains(s.slot())) add(p, s.at(), Kind.OLD, calls);
        }
    }

    /** The virtual calls to look among: in arm64e code, those of the
     *  functions that have the discriminator `disc`, which its bytes say. */
    private static Collection<VirtualCalls.Site> sites(Program p, Vtables vts, int disc, TaskMonitor m) throws CancelledException {
        boolean[] signs = new boolean[1];
        Set<Function> with = new LinkedHashSet<>();
        try {
            Scan.run(p, List.of(word(PACIBSP, -1), word(MOVK_48 | disc << 5, ~0x1f)), m, (which, at) -> {
                Function f = which == 0 || at.getOffset() % 4 != 0 ? null : Prog.containing(p, at);
                signs[0] |= which == 0;
                if (f != null) with.add(f);
                return true;
            });
        } catch (CancelledException e) {
            throw e;
        } catch (Exception e) {
            signs[0] = false; // so all of them
        }
        if (!signs[0]) return VirtualCalls.of(p, vts, m).values();
        List<VirtualCalls.Site> out = new ArrayList<>();
        for (Function f : with) out.addAll(VirtualCalls.in(p, vts, f, m));
        return out;
    }

    /** `pacibsp`, and `movk x0, #0, lsl #48`. */
    private static final int PACIBSP = 0xd503_237f, MOVK_48 = 0xf2e0_0000;

    private static Scan.Pattern word(int value, int mask) {
        return new Scan.Pattern(bytes(value), bytes(mask));
    }

    private static byte[] bytes(int v) {
        return ByteBuffer.allocate(4).order(ByteOrder.LITTLE_ENDIAN).putInt(v).array();
    }

    private static boolean isOlder(String mangled) {
        return mangled != null && mangled.contains(OLDER);
    }

    /** The calls of what is at `callee`: a function, or the label an object
     *  file's import is. */
    private static void direct(Program p, Address callee, Kind k, Map<Function, Map<Address, Kind>> calls) {
        Function f = p.getFunctionManager().getFunctionAt(callee);
        List<Reference> to = new ArrayList<>();
        if (f != null) to = Prog.refsTo(p, f);
        else p.getReferenceManager().getReferencesTo(callee).forEach(to::add);
        for (Reference ref : to) {
            if (ref.getReferenceType().isCall() || ref.getReferenceType().isJump()) add(p, ref.getFromAddress(), k, calls);
        }
    }

    private static void add(Program p, Address at, Kind k, Map<Function, Map<Address, Kind>> calls) {
        Function by = Prog.containing(p, at);
        if (by != null && !by.isThunk()) calls.computeIfAbsent(by, x -> new TreeMap<>()).put(at, k);
    }

    // ── what they are handed ───────────────────────────────────────────────

    /** Where the selectors' entries lie: selector 0's (whether or not there
     *  is one), and how far apart they are (0: one for all of them). */
    private record Place(Kind kind, Function by, long base, long each) {}

    /** Selectors for which a function hands over something else, or a value
     *  not known. */
    private record Other(Function by, Place at, Ranges when) {}

    /** The selectors that pick from a place, and whether those are surely
     *  all of them that come by it (CallValues); where the table starts and its
     *  entries, when the call says (0: it doesn't); whether the handlers get
     *  the client itself. */
    private record Picked(Ranges when, boolean sure, long start, long count, boolean own) {
        Picked and(Picked o) {
            return new Picked(when.or(o.when), sure && o.sure, start, Math.max(count, o.count), own && o.own);
        }
    }

    private static final class Reader {
        final Program p;
        final VtableReader.Words words;
        final Map<Place, Picked> found = new LinkedHashMap<>();
        final List<Other> others = new ArrayList<>();

        Reader(Program p) {
            this.p = p;
            words = new VtableReader.Words(p);
        }

        void read(Function by, HighFunction hf, Map<Address, Kind> calls) {
            for (Iterator<PcodeOpAST> it = hf.getPcodeOps(); it.hasNext(); ) {
                PcodeOp op = it.next();
                Kind k = op.getOpcode() == PcodeOp.CALL || op.getOpcode() == PcodeOp.CALLIND ? calls.get(op.getSeqnum().getTarget()) : null;
                if (k == Kind.NEW) newer(by, hf, op);
                else if (k == Kind.OLD) older(by, hf, op);
            }
        }

        private void found(Function by, Place at, Picked x) {
            others.add(new Other(by, at, x.when));
            found.merge(at, x, Picked::and);
        }

        /** Whether what `at` is said to be picked by may pick another. */
        private boolean unsure(Place at, Picked x) {
            return !x.sure && others.stream().anyMatch(o -> o.by.equals(at.by) && !at.equals(o.at) && !o.when.and(x.when).isEmpty());
        }

        private void newer(Function by, HighFunction hf, PcodeOp call) {
            boolean own = CallValues.same(call, 0, 5);
            for (CallValues.Way w : CallValues.of(p, hf, call, 1, 1, 3, 4)) {
                CallValues.Linear index = w.args().get(0), table = w.args().get(1), count = w.args().get(2);
                if (table == null || table.m() != 0 || count == null || count.m() != 0 || count.k() <= 0 || count.k() > MOST) {
                    others.add(new Other(by, null, only(w)));
                    continue;
                }
                // `selector - 0x100` for the index: the entries' selectors start there
                long less = index != null && index.m() == 1 ? index.k() : 0;
                found(by, new Place(Kind.NEW, by, table.k() + less * Kind.NEW.size, Kind.NEW.size),
                    new Picked(only(w).and(Ranges.of(-less, count.k() - less)), w.sure(), table.k(), count.k(), own));
            }
        }

        private void older(Function by, HighFunction hf, PcodeOp call) {
            boolean own = CallValues.same(call, 0, 4);
            for (CallValues.Way w : CallValues.of(p, hf, call, 1, 1, 3)) {
                CallValues.Linear e = w.args().get(1);
                if (e == null || e.m() != 0 && e.m() != Kind.OLD.size || e.m() == 0 && e.k() == 0) {
                    others.add(new Other(by, null, only(w)));
                } else {
                    found(by, new Place(Kind.OLD, by, e.k(), e.m()), new Picked(only(w), w.sure(), 0, 0, own));
                }
            }
        }

        /** The selectors of a way whose first value is the selector: the one
         *  it is, on a way taken for that one alone. */
        private static Ranges only(CallValues.Way w) {
            CallValues.Linear s = w.args().get(0);
            return s != null && s.m() == 0 ? Ranges.of(s.k(), s.k() + 1) : w.when();
        }

        List<Table> tables() {
            List<Table> out = new ArrayList<>();
            found.forEach((at, x) -> {
                // for any selector, or for some of these: what picks one isn't seen
                if (x.when.isEmpty() || x.when.size() > MOST || unsure(at, x)) return;
                List<Entry> entries = new ArrayList<>();
                long[] selectors = x.when.values();
                for (long s : selectors) {
                    Entry e = entry(at.kind, s, words.addr(at.base + s * at.each));
                    if (e == null) return;
                    if (!e.empty()) entries.add(e);
                }
                if (entries.isEmpty()) return;
                long first = selectors[0], last = selectors[selectors.length - 1];
                Address start = words.addr(x.count > 0 ? x.start : at.base + first * at.each);
                int count = x.count > 0 ? (int) x.count : at.each == 0 ? 0 : (int) (last - first + 1);
                Namespace cls = at.by.getParentNamespace();
                out.add(new Table(at.kind, start, count, at.by, cls.isGlobal() ? null : cls.getName(true), x.own, entries));
            });
            out.sort(Comparator.comparing(Table::at));
            return out;
        }

        /** The entry at `at`, or null: it doesn't read as one. */
        private Entry entry(Kind k, long selector, Address at) {
            if (at == null || !p.getMemory().contains(at)) return null;
            Address handler = words.ptr(at);
            Long a = words.u32(at.add(8)), b = words.u32(at.add(0xc)), c = words.u32(at.add(0x10)), d = words.u32(at.add(0x14));
            if (handler == null || !size(a) || !size(b) || !size(c) || !size(d)) return null;
            if (handler.getOffset() == 0) handler = null;
            else if (!code(handler)) return null;
            if (k == Kind.OLD) return new Entry(selector, handler, a, b, c, d, false, null);
            Long async = words.word(at.add(0x18)), text = words.word(at.add(0x20));
            if (async == null || async < 0 || async > 1 || text == null) return null;
            String entitlement = text == 0 ? null : string(p, words.addr(text));
            return text != 0 && entitlement == null ? null : new Entry(selector, handler, a, b, c, d, async == 1, entitlement);
        }

        private static boolean size(Long v) {
            return v != null && (v <= LARGE || v == ANY);
        }

        /** Code of this program's, or a function of another image's. */
        private boolean code(Address a) {
            MemoryBlock b = p.getMemory().getBlock(a);
            return b != null && b.isExecute() && !b.isExternalBlock() || p.getFunctionManager().getFunctionAt(a) != null;
        }

    }

    /** The printable text at `a`, or null. */
    static String string(Program p, Address a) {
        byte[] b = new byte[256];
        int n = 0;
        try {
            int got = p.getMemory().getBytes(a, b);
            while (n < got && Bytes.printable(b[n])) n++;
            return n > 0 && n < got && b[n] == 0 ? new String(b, 0, n, StandardCharsets.US_ASCII) : null;
        } catch (Exception e) {
            return null;
        }
    }
}
