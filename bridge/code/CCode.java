package bridge.code;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.*;
import java.util.stream.Collectors;
import java.util.zip.Deflater;
import java.util.zip.DeflaterOutputStream;
import java.util.zip.InflaterInputStream;

import com.google.gson.JsonObject;

import bridge.Json;
import bridge.cmd.DecompileCmds;
import bridge.program.Bytes;
import bridge.program.Names;
import bridge.program.Widths;

import ghidra.app.decompiler.ClangFieldToken;
import ghidra.app.decompiler.ClangToken;
import ghidra.app.decompiler.ClangTypeToken;
import ghidra.app.decompiler.ClangVariableToken;
import ghidra.app.decompiler.DecompileResults;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSpace;
import ghidra.program.model.address.OverlayAddressSpace;
import ghidra.program.model.data.Array;
import ghidra.program.model.data.DataType;
import ghidra.program.model.data.TypeDef;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Program;
import ghidra.program.model.pcode.HighFunction;
import ghidra.program.model.pcode.HighSymbol;
import ghidra.program.model.pcode.PcodeOp;
import ghidra.program.model.pcode.PcodeOpAST;
import ghidra.program.model.pcode.Varnode;
import ghidra.program.model.symbol.Reference;

/** What one function's C says: its text, each line's address, the memory
 *  it reads and writes, the calls it makes, and what it rests on (the
 *  addresses and types it names, so a change of one says whose C is out of
 *  date). */
public final class CCode {
    /** One read or write of memory (`kind`: load, store). `use`: the
     *  statement a read's value goes into, or a write's when its assignment
     *  is inside more; `to`: the global a read's value is copied to;
     *  `cond`: what it runs under; `call`: the call that makes it (`memset`),
     *  or UNUSED: a read the C leaves out (Dropped);
     *  `either`: each pointer the base may be, when it is one of several. */
    public record Access(long at, int line, String kind, int size, String var, Way way, String field, long element, String value,
            String use, String to, String cond, String call, List<Way> either) {
        static final String UNUSED = "";

        public String base() {
            return way.base;
        }

        String calledBy() {
            return UNUSED.equals(call) ? null : call;
        }

        Boolean unused() {
            return UNUSED.equals(call) ? true : null;
        }

        public long off() {
            return way.off;
        }

        public long target() {
            return way.target;
        }

        public String index() {
            return way.index;
        }

        /** What a variable `expr` goes by leads to: `param_1+0x8 or g_buf`. */
        private String is() {
            return either.isEmpty() ? null : either.stream().map(Way::expr).distinct().collect(Collectors.joining(" or "));
        }

        JsonObject row(Program p, CCode in) {
            return Json.obj("address", in.code(p, at), "line", line == 0 ? null : line, "kind", kind, "size", size == 0 ? null : size,
                "var", var, "base", way.base, "offset", signed(way.off), "index", way.index, "scale",
                way.index == null || way.scale == 1 ? null : way.scale, "field", field, "element", element == 0 ? null : element, "target",
                way.target == NONE ? null : in.address(p, way.target), "expr", way.expr(), "is", is(), "value", value, "use", use, "to", to,
                "call", calledBy(), "unused", unused(), "cond", cond);
        }
    }

    /** Where an access is, as Place has it (`target` NONE: at no address of
     *  the program's own). */
    public record Way(String base, long off, String index, long scale, Span span, long target, boolean stack) {
        static Way of(Place w) {
            return new Way(w.root(), w.off(), w.index(), w.scale(), w.span(),
                w.target() == null ? NONE : w.target().getOffset(), w.stack());
        }

        String expr() {
            return Place.expr(base, off, index, scale);
        }

        void write(DataOutputStream o) throws IOException {
            string(o, base);
            string(o, index);
            for (long v : new long[] {off, scale, target}) o.writeLong(v);
            o.writeBoolean(stack);
            if (index != null) for (long v : new long[] {span.from(), span.step(), span.lo(), span.hi()}) o.writeLong(v);
        }

        static Way read(DataInputStream i) throws IOException {
            String base = string(i), index = string(i);
            long off = i.readLong(), scale = i.readLong(), target = i.readLong();
            boolean stack = i.readBoolean();
            Span span = index == null ? null : new Span(i.readLong(), i.readLong(), i.readLong(), i.readLong());
            return new Way(base, off, index, scale, span, target, stack);
        }
    }

    /** A call's argument: as the C prints it; the constants it may be; and,
     *  when it rests on the caller's parameters, constants and globals
     *  alone, what it is: `root` and a byte offset (`*(this+0x10)`, 8). */
    public record Arg(String text, String constants, String root, long off) {
        public String shown() {
            return constants != null ? constants : text;
        }
    }

    /** A call: the function called (NONE: through a pointer), its arguments
     *  (null: the C doesn't show the call). */
    public record Call(long at, int line, long target, List<Arg> args, String cond) {}

    /** No address: odd, in the hole of a 64-bit address space. */
    public static final long NONE = Long.MIN_VALUE + 1;
    private static final int CLIP = 160;

    /** The address space its code is in (an overlay's functions have
     *  their own). */
    private final String space;
    public final String text;
    /** By line (as `text` has them), the first address of its code. */
    public final long[] lines;
    public final List<String> params;
    public final List<Access> accesses;
    public final List<Call> calls;

    private CCode(String space, String text, long[] lines, List<String> params, List<Access> accesses, List<Call> calls) {
        this.space = space;
        this.text = text;
        this.lines = lines;
        this.params = params;
        this.accesses = accesses;
        this.calls = calls;
    }

    /** A global's or a function's address, for code in the space `from`: an
     *  overlay's own where it lies over the others. */
    static Address address(Program p, AddressSpace from, long at) {
        Address a = p.getAddressFactory().getDefaultAddressSpace().getAddress(at);
        return from instanceof OverlayAddressSpace o ? o.translateAddress(a) : a;
    }

    Address address(Program p, long at) {
        return address(p, p.getAddressFactory().getAddressSpace(space), at);
    }

    /** The address of this function's code at `at` (`lines`, `Access.at`,
     *  `Call.at`). */
    public Address code(Program p, long at) {
        return p.getAddressFactory().getAddressSpace(space).getAddress(at);
    }

    static String signed(long v) {
        return v < 0 ? "-" + Bytes.hex(-v) : Bytes.hex(v);
    }

    // ── from the decompiler ────────────────────────────────────────────────

    /** A function's C with what it rests on: the addresses it names (names)
     *  and the types it has (types). */
    record Read(CCode code, long[] names, Set<String> types) {}

    static Read read(Program p, DecompileResults dr) {
        Markup c = new Markup(dr);
        return new Read(of(p, dr, c), names(p, dr), types(dr, c));
    }

    private static CCode of(Program p, DecompileResults dr, Markup c) {
        String raw = DecompileCmds.c(dr);
        int skew = 0; // `dec` leaves out the blank lines around the C
        while (skew < raw.length() && raw.charAt(skew) == '\n') skew++;
        String text = raw.substring(skew).stripTrailing();
        long[] lines = new long[(int) text.lines().count()];
        Arrays.fill(lines, NONE);
        AddressSpace space = dr.getFunction().getEntryPoint().getAddressSpace();
        for (int i = 0; i < c.size(); i++) {
            Address a = c.token(i).getMinAddress();
            int at = c.line(i) - 1 - skew;
            if (a == null || !a.getAddressSpace().equals(space) || at < 0 || at >= lines.length) continue;
            if (lines[at] == NONE || Long.compareUnsigned(a.getOffset(), lines[at]) < 0) lines[at] = a.getOffset();
        }
        return new Reader(p, dr.getHighFunction(), c, skew).read(space.getName(), text, lines);
    }

    /** The accesses and calls of a function, from its p-code and markup. */
    private static final class Reader {
        final Program p;
        final HighFunction hf;
        final Markup c;
        final int skew;
        final Map<Address, Integer> lineAt = new HashMap<>();
        final List<Access> accesses = new ArrayList<>();
        final List<Call> calls = new ArrayList<>();
        /** The writes of a part of a global; the inputs of those that say
         *  what stays as it is. */
        final Map<PcodeOp, List<Part>> parts = new HashMap<>();
        final Set<List<Object>> left = new HashSet<>();

        Reader(Program p, HighFunction hf, Markup c, int skew) {
            this.p = p;
            this.hf = hf;
            this.c = c;
            this.skew = skew;
        }

        CCode read(String space, String text, long[] lines) {
            List<String> params = new ArrayList<>();
            if (hf != null) {
                for (int i = 0; i < hf.getFunctionPrototype().getNumParams(); i++) {
                    HighSymbol s = hf.getFunctionPrototype().getParam(i);
                    params.add(s == null ? "" : s.getName());
                }
                for (int i = 0; i < c.size(); i++) {
                    PcodeOp op = c.token(i).getPcodeOp();
                    if (op != null) lineAt.putIfAbsent(op.getSeqnum().getTarget(), i);
                }
                List<PcodeOpAST> ops = new ArrayList<>();
                hf.getPcodeOps().forEachRemaining(ops::add);
                ops.sort(Comparator.comparing(PcodeOp::getSeqnum));
                for (PcodeOpAST op : ops) if (op.getOpcode() == PcodeOp.PIECE && Place.isGlobal(p, op.getOutput())) parts(op);
                for (PcodeOpAST op : ops) read(op);
                merged();
                Map<Long, Integer> shown = new HashMap<>();
                for (PcodeOpAST op : ops) {
                    if (op.getOpcode() == PcodeOp.LOAD) shown.merge(op.getSeqnum().getTarget().getOffset(), op.getOutput().getSize(), Math::max);
                }
                Set<List<Long>> had = new HashSet<>(); // a switch's own check reads what it shows once
                for (Access a : accesses) had.add(List.of(a.off(), (long) a.size()));
                for (Dropped.Read d : Dropped.of(p, hf.getFunction(), shown)) {
                    if (had.contains(List.of(d.off(), (long) d.size()))) continue;
                    accesses.add(new Access(d.at(), 0, "load", d.size(), null, new Way(d.register(), d.off(), null, 0, null, NONE, false),
                        null, 0, null, null, null, null, Access.UNUSED, List.of()));
                }
                accesses.sort(Comparator.comparingLong((Access a) -> a.at() + Long.MIN_VALUE));
            }
            return new CCode(space, text, lines, params, accesses, calls);
        }

        private void read(PcodeOp op) {
            switch (op.getOpcode()) {
                case PcodeOp.LOAD -> {
                    if (!mergesIn(op)) pointer(op, op.getInput(1), "load", op.getOutput());
                }
                case PcodeOp.STORE -> pointer(op, op.getInput(1), "store", op.getInput(2));
                case PcodeOp.CALL, PcodeOp.CALLIND -> call(op);
                case PcodeOp.CALLOTHER -> {
                    if (device(op)) return;
                    copies(op, token(op, null), c.arguments(op));
                }
                default -> {}
            }
            // Globals: the decompiler reads and writes them directly, with
            // no LOAD or STORE. Only what the C shows counts, not a value
            // carried past a call; a call's or a branch's target is none.
            int shown = c.of(op);
            if (shown < 0) return;
            int oc = op.getOpcode();
            boolean flow = oc == PcodeOp.CALL || oc == PcodeOp.BRANCH || oc == PcodeOp.CBRANCH;
            for (int i = flow ? 1 : 0; i < op.getNumInputs(); i++) {
                if (Place.isGlobal(p, op.getInput(i)) && !left.contains(List.of(op, i))) global(op, op.getInput(i), "load", shown, null);
            }
            Address to = Place.written(p, op.getOutput());
            if (to == null) return;
            List<Part> of = parts.getOrDefault(op, List.of());
            if (of.isEmpty()) global(op, new Varnode(to, op.getOutput().getSize()), "store", shown, null);
            for (Part x : of) global(op, x.to, "store", shown, Place.text(p, x.value));
        }

        private record Part(Varnode to, Varnode value) {}

        /** A write of a part of a global is one of all of it to the
         *  decompiler, with the rest as it was: `g = CONCAT13(3, g)`. It
         *  writes only what isn't there already, and reads nothing. */
        private void parts(PcodeOp op) {
            List<Part> out = new ArrayList<>();
            int had = left.size();
            split(op, op.getOutput().getAddress(), op.getOutput().getSize(), out);
            if (left.size() > had) parts.put(op, out);
        }

        private void split(PcodeOp piece, Address at, int size, List<Part> out) {
            for (int i = 0; i < 2; i++) { // the high part, the low
                Varnode v = piece.getInput(i);
                Address to = p.getLanguage().isBigEndian() == (i == 0) ? at : at.add(size - v.getSize());
                PcodeOp d = v.getDef();
                if (v.isAddress() && v.getAddress().equals(to)) left.add(List.of(piece, i));
                else if (d != null && d.getOpcode() == PcodeOp.PIECE && !v.isAddress()) split(d, to, v.getSize(), out);
                else out.add(new Part(new Varnode(to, v.getSize()), v));
            }
        }

        /** A read or a write of volatile memory: an operation of the
         *  decompiler's own (userop.cc). Of a read nobody uses it has no
         *  size: the instruction does. */
        private boolean device(PcodeOp op) {
            long id = op.getInput(0).getOffset();
            if (id != 0x10000001L && id != 0x10000002L) return false;
            boolean writes = id == 0x10000002L;
            Varnode v = writes ? op.getInput(2) : op.getOutput();
            Address a = op.getInput(1).getAddress();
            Instruction in = v == null ? p.getListing().getInstructionAt(op.getSeqnum().getTarget()) : null;
            int size = v != null ? v.getSize() : in == null ? 1 : Math.max(1, Widths.of(in, writes));
            global(op, new Varnode(a, size), writes ? "store" : "load", token(op, null), null);
            return true;
        }

        /** MIPS's stores of a word's left or right part (`swl`, `swr`): to
         *  Ghidra a read of all of it, and a write with the part merged
         *  in. The processor reads nothing. */
        private boolean mergesIn(PcodeOp op) {
            if (!p.getLanguage().getProcessor().toString().equals("MIPS")) return false;
            Instruction in = p.getListing().getInstructionAt(op.getSeqnum().getTarget());
            if (in != null && in.getDelaySlotDepth() > 0) in = in.getNext();
            return in != null && in.getMnemonicString().matches("_?s[wd][lr]");
        }

        /** The token of an access: the op's own; for a member (`this->fw`)
         *  its address's; else one of the same instruction. -1: none. */
        private int token(PcodeOp op, Varnode at) {
            int i = c.of(op);
            if (i < 0 && at != null && at.getDef() != null) i = c.of(at.getDef());
            return i >= 0 ? i : lineAt.getOrDefault(op.getSeqnum().getTarget(), -1);
        }

        private void pointer(PcodeOp op, Varnode at, String kind, Varnode value) {
            List<Place> others = new ArrayList<>();
            Place w = Place.of(p, at, others);
            String field = w.target() != null ? Place.fieldAt(p, w.target()) : Place.field(at);
            add(op, op.getSeqnum().getTarget().getOffset(), token(op, at), kind, value == null ? 0 : value.getSize(), w, others, field,
                field == null || w.target() != null ? 0 : Place.element(at), value, null);
        }

        /** `value`: what is written there, when it isn't all `op` has. */
        private void global(PcodeOp op, Varnode v, String kind, int token, String value) {
            Address a = v.getAddress();
            String loc = Names.locOf(p, a), name = loc != null ? loc : a.toString();
            add(op, site(op.getSeqnum().getTarget(), a, v.getSize(), kind.equals("store")), token, kind, v.getSize(), new Place(name, null, 0, null, 0, null, true, a, false), List.of(), Place.fieldAt(p, a), 0, v, value);
        }

        /** An instruction that reads or writes `size` bytes at `to`, by
         *  Ghidra's reference. */
        private record Touch(Address at, Address to, int size, boolean writes) {
            boolean of(Address a, int n) {
                return to.hasSameAddressSpace(a) && (to.compareTo(a) <= 0 ? a.subtract(to) < size : to.subtract(a) < n);
            }
        }

        /** The most bytes an instruction is looked for with. */
        private static final int WIDEST = 64;

        /** By their addresses; of one, in the order of the code. */
        private TreeMap<Long, List<Touch>> touches;

        private TreeMap<Long, List<Touch>> touches() {
            if (touches != null) return touches;
            touches = new TreeMap<>();
            for (Address from : p.getReferenceManager().getReferenceSourceIterator(hf.getFunction().getBody(), true)) {
                Reference[] refs = p.getReferenceManager().getReferencesFrom(from);
                Instruction in = p.getListing().getInstructionAt(from);
                for (boolean writes : new boolean[] {false, true}) {
                    List<Address> to = new ArrayList<>();
                    for (Reference r : refs) {
                        boolean does = writes ? r.getReferenceType().isWrite() : r.getReferenceType().isRead();
                        if (does && r.isMemoryReference() && !r.isStackReference()) to.add(r.getToAddress());
                    }
                    if (in == null || to.isEmpty()) continue;
                    int size = Math.max(1, Widths.all(in, writes) / to.size()); // `ldm`: a reference for each word
                    for (Address a : to) touches.computeIfAbsent(a.getOffset(), k -> new ArrayList<>()).add(new Touch(from, a, size, writes));
                }
            }
            return touches;
        }

        /** The instruction that does what the decompiler has at `at` to the
         *  `size` bytes of a global at `a`: it reads one where the function
         *  starts or in the sum that uses it, and makes one write of two, or
         *  four of one. The last one before `at`, or the first behind. */
        private long site(Address at, Address a, int size, boolean writes) {
            Address best = null;
            boolean exact = false;
            for (List<Touch> to : touches().subMap(a.getOffset() - WIDEST, a.getOffset() + Math.max(1, size)).values()) {
                for (Touch t : to) {
                    if (t.writes != writes || !t.of(a, size)) continue;
                    if (t.at.equals(at)) return at.getOffset();
                    boolean same = t.to.equals(a);
                    if (exact && !same) continue;
                    if (best == null || same && !exact || better(t.at, best, at)) best = t.at;
                    exact |= same;
                }
            }
            return (best != null ? best : at).getOffset();
        }

        private static boolean better(Address one, Address than, Address at) {
            boolean before = one.compareTo(at) < 0, had = than.compareTo(at) < 0;
            return before != had ? before : before == one.compareTo(than) > 0;
        }

        /** The C has two reads of a global as one when nothing is written in
         *  between, and of two writes the last: a row for each instruction
         *  there is, by the one shown. */
        private void merged() {
            TreeMap<Long, List<Access>> direct = new TreeMap<>();
            for (Access a : accesses) {
                if (a.target() != NONE && a.index() == null && a.call() == null) direct.computeIfAbsent(a.target(), k -> new ArrayList<>()).add(a);
            }
            if (direct.isEmpty()) return;
            for (Touch t : touches().values().stream().flatMap(List::stream).toList()) {
                String kind = t.writes ? "store" : "load";
                Access by = null;
                boolean had = false;
                for (List<Access> to : direct.subMap(t.to.getOffset() - WIDEST, t.to.getOffset() + t.size).values()) {
                    for (Access a : to) {
                        if (!a.kind.equals(kind) || !t.of(address(p, hf.getFunction().getEntryPoint().getAddressSpace(), a.target()), Math.max(1, a.size))) continue;
                        had |= a.at == t.at.getOffset();
                        if (by == null || Math.abs(a.at - t.at.getOffset()) < Math.abs(by.at - t.at.getOffset())) by = a;
                    }
                }
                if (had || by == null) continue;
                String loc = Names.locOf(p, t.to);
                Way way = new Way(loc != null ? loc : t.to.toString(), 0, null, 0, null, t.to.getOffset(), false);
                accesses.add(new Access(t.at.getOffset(), by.line, kind, t.size, null, way, Place.fieldAt(p, t.to), 0, null, t.writes ? null : by.use, null, null, null, List.of()));
            }
        }

        private void add(PcodeOp op, long at, int i, String kind, int size, Place w, List<Place> others, String field, long element,
                Varnode v, String value) {
            String use = null, to = null;
            int eq = c.assignment(op);
            if (kind.equals("store")) {
                if (eq >= 0) {
                    if (value == null) value = clip(c.right(eq));
                    if (!c.isStatement(eq)) use = clip(c.statement(eq));
                }
            } else if (i >= 0) {
                use = clip(c.statement(i));
                to = copiedTo(v);
            }
            accesses.add(new Access(at, i < 0 ? 0 : c.line(i) - skew, kind, size,
                w.var(), Way.of(w), field, element, value, use, to,
                i < 0 ? null : c.condition(i), null, others.stream().map(Way::of).toList()));
        }

        /** A constant as Place writes it; -1 for one of 32 bits or more, no
         *  size of anything here. */
        private static long number(String s) {
            try {
                return Integer.decode(s);
            } catch (NumberFormatException e) {
                return -1;
            }
        }

        /** What a call that copies or fills memory writes, and reads. */
        private void copies(PcodeOp op, int i, List<String> printed) {
            Copies how = Copies.of(p, op);
            if (how == null || op.getNumInputs() < how.most() + 2) return; // the C may show fewer
            Varnode n = op.getInput(1 + how.size());
            List<String> size = Place.constants(n);
            long bytes = size == null || size.size() != 1 ? 0 : how.each() * number(size.get(0));
            if (bytes < 0 || bytes > Integer.MAX_VALUE) bytes = 0;
            for (int k : how.from() < 0 ? new int[] {how.to()} : new int[] {how.to(), how.from()}) {
                List<Place> others = new ArrayList<>();
                Place w = Place.of(p, op.getInput(1 + k), others);
                boolean to = k == how.to();
                int by = to ? how.from() >= 0 ? how.from() : how.value() : -1;
                String value = by >= 0 && printed != null && by < printed.size() ? printed.get(by) : to && how.value() < 0 ? "0" : null;
                accesses.add(new Access(op.getSeqnum().getTarget().getOffset(), i < 0 ? 0 : c.line(i) - skew, to ? "store" : "load",
                    (int) bytes, w.var(), Way.of(w), w.target() != null ? Place.fieldAt(p, w.target()) : Place.field(op.getInput(1 + k)),
                    w.target() != null ? 0 : Place.element(op.getInput(1 + k)),
                    clip(value), to || i < 0 ? null : clip(c.statement(i)), null,
                    i < 0 ? null : c.condition(i), how.name(), others.stream().map(Way::of).toList()));
            }
        }

        /** The global a value read is copied to, by itself or through a
         *  variable, or null. */
        private String copiedTo(Varnode v) {
            Deque<Varnode> todo = new ArrayDeque<>();
            if (v != null && !Place.isGlobal(p, v)) todo.add(v);
            for (int n = 0; !todo.isEmpty() && n < 16; n++) {
                for (Iterator<PcodeOp> it = todo.pop().getDescendants(); it.hasNext(); ) {
                    PcodeOp d = it.next();
                    if (d.getOpcode() != PcodeOp.COPY && d.getOpcode() != PcodeOp.CAST) continue;
                    if (Place.isGlobal(p, d.getOutput())) return Names.locOf(p, d.getOutput().getAddress());
                    if (d.getOutput() != null) todo.add(d.getOutput());
                }
            }
            return null;
        }

        private void call(PcodeOp op) {
            int i = c.callee(op);
            Varnode t = op.getInput(0);
            long target = op.getOpcode() == PcodeOp.CALL && t.isAddress() ? t.getAddress().getOffset() : NONE;
            List<String> printed = c.arguments(op);
            List<Arg> args = null;
            if (printed != null) {
                args = new ArrayList<>();
                boolean match = printed.size() == op.getNumInputs() - 1;
                for (int k = 0; k < printed.size(); k++) {
                    Varnode v = match ? op.getInput(k + 1) : null;
                    List<String> of = v == null ? null : Place.constants(v);
                    String text = printed.get(k), constants = of == null || quoted(text) ? null : String.join(" or ", of);
                    Place w = v == null || constants != null || quoted(text) ? null : Place.of(p, v);
                    boolean known = w != null && w.known() && w.index() == null;
                    args.add(new Arg(clip(text), constants, constants != null ? constants : quoted(text) ? text
                        : known ? w.root() : null, known ? w.off() : 0));
                }
            }
            if (i < 0) i = lineAt.getOrDefault(op.getSeqnum().getTarget(), -1);
            copies(op, i, printed);
            calls.add(new Call(op.getSeqnum().getTarget().getOffset(), i < 0 ? 0 : c.line(i) - skew, target, args,
                i < 0 ? null : c.condition(i)));
        }

        private static boolean quoted(String text) {
            return text.startsWith("\"") || text.startsWith("@\"") || text.startsWith("L\"") || text.startsWith("u\"");
        }
    }

    static String clip(String s) {
        return s == null || s.isEmpty() ? null : s.length() <= CLIP ? s : s.substring(0, CLIP - 1) + "…";
    }

    // ── what it rests on ───────────────────────────────────────────────────

    /** The addresses the C names (globals, callees), sorted. */
    private static long[] names(Program p, DecompileResults dr) {
        TreeSet<Long> out = new TreeSet<>();
        HighFunction hf = dr.getHighFunction();
        if (hf == null) return new long[0];
        AddressSpace space = p.getAddressFactory().getDefaultAddressSpace();
        for (Iterator<HighSymbol> it = hf.getGlobalSymbolMap().getSymbols(); it.hasNext(); ) {
            HighSymbol s = it.next();
            Address a = s.getStorage() == null ? null : s.getStorage().getMinAddress();
            if (a != null && a.getAddressSpace().getPhysicalSpace().equals(space)) out.add(a.getOffset());
        }
        for (Iterator<PcodeOpAST> it = hf.getPcodeOps(); it.hasNext(); ) {
            PcodeOpAST op = it.next();
            if (op.getOpcode() != PcodeOp.CALL || !op.getInput(0).isAddress()) continue;
            if (op.getInput(0).getAddress().getAddressSpace().getPhysicalSpace().equals(space)) out.add(op.getInput(0).getAddress().getOffset());
        }
        return out.stream().mapToLong(Long::longValue).toArray();
    }

    /** The names of the types in the C and of its variables. */
    private static Set<String> types(DecompileResults dr, Markup c) {
        Set<String> out = new HashSet<>();
        HighFunction hf = dr.getHighFunction();
        if (hf != null) {
            hf.getLocalSymbolMap().getSymbols().forEachRemaining(s -> type(s.getDataType(), out));
            hf.getGlobalSymbolMap().getSymbols().forEachRemaining(s -> type(s.getDataType(), out));
        }
        for (int i = 0; i < c.size(); i++) {
            ClangToken t = c.token(i);
            if (t instanceof ClangTypeToken x) type(x.getDataType(), out);
            else if (t instanceof ClangFieldToken x) type(x.getDataType(), out);
            else if (t instanceof ClangVariableToken x && x.getHighVariable() != null) type(x.getHighVariable().getDataType(), out);
        }
        return out;
    }

    private static void type(DataType t, Set<String> out) {
        for (int i = 0; i < 16 && t != null; i++) {
            if (t instanceof ghidra.program.model.data.Pointer x) {
                t = x.getDataType();
            } else if (t instanceof Array x) {
                t = x.getDataType();
            } else {
                out.add(t.getName());
                if (!(t instanceof TypeDef x)) return;
                t = x.getDataType();
            }
        }
    }

    // ── kept small ─────────────────────────────────────────────────────────

    /** These bytes hold a kext's C in a tenth of its size. */
    byte[] pack() {
        ByteArrayOutputStream bytes = new ByteArrayOutputStream();
        Deflater level = new Deflater(Deflater.BEST_SPEED);
        try (DataOutputStream o = new DataOutputStream(new DeflaterOutputStream(bytes, level, 1 << 13))) {
            string(o, space);
            string(o, text);
            o.writeInt(lines.length);
            for (long l : lines) o.writeLong(l);
            o.writeInt(params.size());
            for (String s : params) string(o, s);
            o.writeInt(accesses.size());
            for (Access a : accesses) {
                o.writeLong(a.at);
                o.writeInt(a.line);
                o.writeInt(a.size);
                o.writeLong(a.element);
                for (String s : new String[] {a.kind, a.var, a.field, a.value, a.use, a.to, a.cond, a.call}) string(o, s);
                a.way.write(o);
                o.writeInt(a.either.size());
                for (Way w : a.either) w.write(o);
            }
            o.writeInt(calls.size());
            for (Call c : calls) {
                o.writeLong(c.at);
                o.writeInt(c.line);
                o.writeLong(c.target);
                string(o, c.cond);
                o.writeInt(c.args == null ? -1 : c.args.size());
                for (Arg a : c.args == null ? List.<Arg>of() : c.args) {
                    string(o, a.text);
                    string(o, a.constants);
                    string(o, a.root);
                    o.writeLong(a.off);
                }
            }
        } catch (IOException e) {
            throw new java.io.UncheckedIOException(e);
        } finally {
            level.end();
        }
        return bytes.toByteArray();
    }

    static CCode unpack(byte[] packed) {
        try (DataInputStream i = new DataInputStream(new java.io.BufferedInputStream(
                new InflaterInputStream(new ByteArrayInputStream(packed)), 1 << 13))) {
            String space = string(i), text = string(i);
            long[] lines = new long[i.readInt()];
            for (int k = 0; k < lines.length; k++) lines[k] = i.readLong();
            List<String> params = new ArrayList<>();
            for (int n = i.readInt(); n > 0; n--) params.add(string(i));
            int n = i.readInt();
            List<Access> accesses = new ArrayList<>(n);
            for (; n > 0; n--) {
                long at = i.readLong();
                int line = i.readInt(), size = i.readInt();
                long element = i.readLong();
                String kind = string(i), var = string(i), field = string(i), value = string(i), use = string(i), to = string(i),
                    cond = string(i), call = string(i);
                Way way = Way.read(i);
                List<Way> either = new ArrayList<>();
                for (int k = i.readInt(); k > 0; k--) either.add(Way.read(i));
                accesses.add(new Access(at, line, kind, size, var, way, field, element, value, use, to, cond, call, either));
            }
            n = i.readInt();
            List<Call> calls = new ArrayList<>(n);
            for (; n > 0; n--) {
                long at = i.readLong();
                int line = i.readInt();
                long target = i.readLong();
                String cond = string(i);
                int k = i.readInt();
                List<Arg> args = k < 0 ? null : new ArrayList<>(k);
                for (; k > 0; k--) args.add(new Arg(string(i), string(i), string(i), i.readLong()));
                calls.add(new Call(at, line, target, args, cond));
            }
            return new CCode(space, text, lines, params, accesses, calls);
        } catch (IOException e) {
            throw new java.io.UncheckedIOException(e);
        }
    }

    static void string(DataOutputStream o, String s) throws IOException {
        if (s == null) {
            o.writeInt(-1);
            return;
        }
        byte[] b = s.getBytes(StandardCharsets.UTF_8);
        o.writeInt(b.length);
        o.write(b);
    }

    static String string(DataInputStream i) throws IOException {
        int n = i.readInt();
        return n < 0 ? null : new String(i.readNBytes(n), StandardCharsets.UTF_8);
    }
}
