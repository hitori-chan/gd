package bridge.rust;

import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.NavigableMap;
import java.util.NavigableSet;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.stream.Stream;

import bridge.program.Bytes;
import bridge.program.Prog;
import bridge.work.Baseline;

import ghidra.app.util.sourcelanguage.RustSourceLanguage;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.address.AddressSpace;
import ghidra.program.model.data.AbstractStringDataType;
import ghidra.program.model.data.DataUtilities;
import ghidra.program.model.data.DataUtilities.ClearDataMode;
import ghidra.program.model.data.StringUTF8DataType;
import ghidra.program.model.data.Undefined;
import ghidra.program.model.listing.Data;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.MemoryAccessException;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.pcode.PcodeOp;
import ghidra.program.model.pcode.Varnode;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.SourceType;
import ghidra.program.model.util.CodeUnitInsertionException;
import ghidra.util.exception.CancelledException;
import ghidra.util.exception.InvalidInputException;
import ghidra.util.task.TaskMonitor;

/** A Rust program's literals. They lie one after another with no NUL
 *  between them; what uses one has its length beside its address: a slice
 *  in a table, the code that takes the address, or the two arrays LLVM
 *  makes of a `match` that picks one. Ghidra splits them where something
 *  refers to them, but only in what it took for a string, up to a NUL.
 *
 *  A format string is a template in newer Rust (`core::fmt::Arguments`): its
 *  pieces, each behind its length, and a byte or more for each argument. In
 *  older, its pieces are a table of slices. */
public final class RustStrings {
    /** A literal is no longer than this. */
    private static final int MAX = 0xffff;
    /** Instructions looked at for a length, after the one that takes an
     *  address and before it. */
    private static final int AFTER = 8, BEFORE = 4;
    /** Bytes of code between two instructions that copy one literal. */
    private static final int CLOSE = 48;
    /** Text nothing says the length of is a literal from this many bytes on. */
    private static final int LONG = 4;
    /** And what is only read, as code copies a literal's bytes, not a number. */
    private static final int READ = 8;

    private record Block(long start, byte[] bytes) {
        boolean has(long a) { return a >= start && a - start < bytes.length; }
        byte at(long a) { return bytes[(int) (a - start)]; }
    }

    private final Program p;
    private final TaskMonitor m;
    private final AddressSpace space;
    private final int word;
    private final boolean big;
    /** Where the data starts that people gave a type. */
    private final AddressSetView users;
    /** What is only read, where literals are. */
    private final NavigableMap<Long, Block> constant = new TreeMap<>();
    /** Where something points, or a table says. */
    private final NavigableSet<Long> starts = new TreeSet<>();
    /** Where code only reads: it copies a short literal in parts. */
    private final NavigableMap<Long, List<Read>> reads = new TreeMap<>();

    /** So many bytes, by the instruction at `by`. */
    private record Read(int size, Address by) {}
    /** Lengths said of what starts there, the likeliest first. */
    private final NavigableMap<Long, Set<Integer>> lengths = new TreeMap<>();
    private final NavigableMap<Long, Template> templates = new TreeMap<>();
    private final List<Passed> passed = new ArrayList<>();
    /** Lengths by how the function called takes them. */
    private final Map<Long, Integer> sure = new HashMap<>();

    /** The code passes `to` the address of a literal, and `n` next to it. */
    private record Passed(long at, int n, Address to) {}

    /** A format string: how many bytes it has, as it is written, its pieces. */
    private record Template(int size, String shown, Map<Long, Integer> pieces) {}

    private RustStrings(Program p, TaskMonitor m) {
        this.p = p;
        this.m = m;
        space = p.getAddressFactory().getDefaultAddressSpace();
        word = p.getDefaultPointerSize();
        big = p.getMemory().isBigEndian();
        users = Baseline.applied(p);
    }

    /** How many literals got a string of their own. */
    public static int run(Program p, TaskMonitor m) throws CancelledException {
        if (!p.getSourceLanguageIDs().contains(RustSourceLanguage.RUST_ID)) return 0;
        RustStrings r = new RustStrings(p, m);
        List<Block> data = r.blocks();
        r.uses();
        for (Block b : data) r.slices(b);
        for (Block b : r.constant.values()) r.digits(b);
        r.callees();
        return r.mark();
    }

    // ── what says where one is ──────────────────────────────────────────────

    /** The program's data; what is only read of it goes to `constant`. */
    private List<Block> blocks() throws CancelledException {
        List<Block> out = new ArrayList<>();
        for (MemoryBlock b : p.getMemory().getBlocks()) {
            m.checkCancelled();
            // A Mach-O's constants are in its text segment.
            boolean code = b.isExecute() && !b.getName().equals("__const") && !b.getName().equals("__cstring");
            if (code || !b.isInitialized() || b.isOverlay() || !b.getStart().getAddressSpace().equals(space) || b.getSize() > Integer.MAX_VALUE - 8
                || Prog.metaBlock(b)) continue;
            byte[] bytes = new byte[(int) b.getSize()];
            try {
                b.getBytes(b.getStart(), bytes);
            } catch (MemoryAccessException e) {
                continue;
            }
            Block x = new Block(b.getStart().getOffset(), bytes);
            out.add(x);
            if (!b.isWrite()) constant.put(x.start, x);
        }
        return out;
    }

    /** What code and data refer to, and the lengths code has beside it. */
    private void uses() throws CancelledException {
        AddressSet where = new AddressSet();
        for (Block b : constant.values()) where.add(address(b.start), address(b.start + b.bytes.length - 1));
        List<Map.Entry<Instruction, Long>> tables = new ArrayList<>();
        Set<Long> passing = new HashSet<>();
        for (Address a : p.getReferenceManager().getReferenceDestinationIterator(where, true)) {
            m.checkCancelled();
            long at = a.getOffset();
            Template t = template(at);
            for (Reference r : p.getReferenceManager().getReferencesTo(a)) {
                Instruction in = p.getListing().getInstructionAt(r.getFromAddress());
                if (r.getReferenceType().isRead()) {
                    int size = in == null ? 0 : loaded(in);
                    if (size > 0) reads.computeIfAbsent(at, k -> new ArrayList<>()).add(new Read(size, r.getFromAddress()));
                    continue;
                }
                if (r.getReferenceType().isWrite()) continue; // of what is only read: a wrong one
                if (in == null || forms(in, at)) starts.add(at);
                else passing.add(at);
                if (in == null) continue;
                if (t != null) templates.put(at, t);
                lengths.computeIfAbsent(at, k -> new LinkedHashSet<>()).addAll(beside(in));
                Passed call = passed(at, in);
                if (call != null) passed.add(call);
                if (at % 4 == 0) tables.add(Map.entry(in, at));
            }
        }
        for (Map.Entry<Instruction, Long> t : tables) {
            m.checkCancelled();
            table(t.getKey(), t.getValue());
        }
        passing.removeIf(at -> character(at - 1) && lengths.getOrDefault(at, Set.of()).stream().noneMatch(n -> fits(at, n)));
        starts.addAll(passing);
    }

    /** `in` makes the address `at`, of a constant that is all of it or its
     *  low bits. What only has it, may have a pointer that runs along a text. */
    private static boolean forms(Instruction in, long at) {
        for (PcodeOp op : in.getPcode()) {
            for (Varnode v : op.getInputs()) if (v.isConstant() && (v.getOffset() & 0xfff) == (at & 0xfff)) return true;
        }
        return false;
    }

    /** `&str`s in the data: an address and a length. */
    private void slices(Block b) throws CancelledException {
        if (word != 4 && word != 8) return;
        for (int i = (int) (-b.start & word - 1); i + 2 * word <= b.bytes.length; i += word) {
            if ((i & 0xffff) == 0) m.checkCancelled();
            long n = Bytes.rd(b.bytes, i + word, word, big);
            if (n < 1 || n > MAX) continue;
            long at = Bytes.rd(b.bytes, i, word, big);
            if (!text(at, (int) n)) continue;
            starts.add(at);
            Set<Integer> had = lengths.computeIfAbsent(at, k -> new LinkedHashSet<>());
            Set<Integer> all = new LinkedHashSet<>(Set.of((int) n));
            all.addAll(had);
            lengths.put(at, all);
        }
    }

    /** `core::fmt`'s "00" to "99", which code points into the middle of. */
    private void digits(Block b) {
        StringBuilder all = new StringBuilder();
        for (int i = 0; i < 100; i++) all.append(i / 10).append(i % 10);
        int i = new String(b.bytes, StandardCharsets.ISO_8859_1).indexOf(all.toString());
        if (i < 0) return;
        long at = b.start + i;
        starts.subSet(at, at + all.length()).clear();
        starts.add(at);
        lengths.put(at, Set.of(all.length()));
    }

    /** Constants the code sets near `in`, the nearest first: a length, or
     *  twice that and one, as `fmt::Arguments` has it for a literal alone. */
    private static List<Integer> beside(Instruction in) {
        List<Integer> out = new ArrayList<>();
        Instruction after = in, before = in;
        for (int n = 0; n < AFTER; n++) {
            after = after == null || after.getFallThrough() == null ? null : after.getNext();
            if (after != null) constants(after, out);
            before = before == null || n >= BEFORE ? null : before.getPrevious();
            if (before != null && before.getFallThrough() == null) before = null;
            if (before != null) constants(before, out);
        }
        return out.stream().flatMap(v -> (v & 1) == 1 && v > 1 ? Stream.of(v, v >> 1) : Stream.of(v)).toList();
    }

    /** The next call after `in`, if a constant is set on the way there. */
    private static Passed passed(long at, Instruction in) {
        List<Integer> n = new ArrayList<>();
        for (int i = 0; i < AFTER; i++) {
            if (in.getFallThrough() == null) return null;
            in = in.getNext();
            if (in == null) return null;
            if (in.getFlowType().isCall()) {
                Reference[] to = in.getReferencesFrom();
                return n.isEmpty() || to.length == 0 ? null : new Passed(at, n.get(0), to[0].getToAddress());
            }
            constants(in, n);
        }
        return null;
    }

    /** A function takes either a `&str`, with its length, or an `Arguments`,
     *  with twice that and one. Which one shows where only one of them fits. */
    private void callees() {
        Map<Address, Integer> twice = new HashMap<>();
        for (Passed c : passed) {
            boolean one = fits(c.at, c.n), half = (c.n & 1) == 1 && fits(c.at, c.n >> 1);
            if (one != half) twice.merge(c.to, half ? 1 : -1, Integer::sum);
        }
        for (Passed c : passed) {
            int by = twice.getOrDefault(c.to, 0);
            if (by > 0 && (c.n & 1) == 1) sure.putIfAbsent(c.at, c.n >> 1);
            if (by < 0) sure.putIfAbsent(c.at, c.n);
        }
    }

    private boolean fits(long at, int n) {
        return text(at, n) && ends(at + n);
    }

    private static void constants(Instruction in, List<Integer> out) {
        for (PcodeOp op : in.getPcode()) {
            Varnode v = switch (op.getOpcode()) {
                case PcodeOp.COPY -> op.getInput(0);
                case PcodeOp.STORE -> op.getInput(2);
                default -> null;
            };
            if (v != null && v.isConstant() && v.getSize() >= 4 && v.getOffset() > 0 && v.getOffset() <= 2 * MAX + 1) out.add((int) v.getOffset());
        }
    }

    /** What LLVM makes of `match n { 0 => "a", 1 => "b", … }`: offsets from
     *  the table's own start, and an array of lengths. */
    private void table(Instruction in, long at) {
        Block b = block(at);
        Long next = starts.higher(at);
        List<Long> to = new ArrayList<>();
        for (long a = at; b != null && b.has(a + 3) && (next == null || a < next); a += 4) {
            long s = at + (int) Bytes.rd(b.bytes, (int) (a - b.start), 4, big);
            if (!text(s, 1)) break;
            to.add(s);
        }
        if (to.size() < 2) return;
        starts.addAll(to);
        for (long l : near(in)) {
            for (int size : new int[] {1, 2, 4, 8}) {
                List<Integer> n = l == at ? List.of() : array(l, size, to.size());
                boolean fits = !n.isEmpty();
                for (int i = 0; fits && i < n.size(); i++) fits = text(to.get(i), n.get(i)) && ends(to.get(i) + n.get(i));
                if (!fits) continue;
                for (int i = 0; i < n.size(); i++) lengths.computeIfAbsent(to.get(i), k -> new LinkedHashSet<>()).add(n.get(i));
                return;
            }
        }
    }

    /** Constants the code around `in` refers to. */
    private Set<Long> near(Instruction in) {
        Set<Long> out = new LinkedHashSet<>();
        Instruction after = in, before = in;
        for (int n = 0; n < 2 * AFTER; n++) {
            after = after == null ? null : after.getNext();
            before = before == null ? null : before.getPrevious();
            for (Instruction x : new Instruction[] {after, before}) {
                if (x == null) continue;
                for (Reference r : x.getReferencesFrom()) {
                    Address to = r.getToAddress();
                    if (to.getAddressSpace().equals(space) && block(to.getOffset()) != null) out.add(to.getOffset());
                }
            }
        }
        return out;
    }

    private List<Integer> array(long at, int size, int n) {
        Block b = block(at);
        if (b == null || !b.has(at + (long) size * n - 1)) return List.of();
        List<Integer> out = new ArrayList<>();
        for (int i = 0; i < n; i++) {
            long v = Bytes.rd(b.bytes, (int) (at - b.start) + i * size, size, big);
            if (v < 1 || v > MAX) return List.of();
            out.add((int) v);
        }
        return out;
    }

    // ── format strings ──────────────────────────────────────────────────────

    /** The template at `a`, by the rules in `core/src/fmt/mod.rs`: with an
     *  argument and some text, or it is none. */
    private Template template(long a) {
        Block b = block(a);
        StringBuilder shown = new StringBuilder();
        Map<Long, Integer> pieces = new TreeMap<>();
        boolean argument = false;
        for (long at = a; b != null && b.has(at); ) {
            int n = b.at(at++) & 0xff;
            if (n == 0) return argument && !pieces.isEmpty() ? new Template((int) (at - a), shown.toString(), pieces) : null;
            if (n >= 0xc0) {
                argument = true;
                shown.append("{}");
                at += ((n & 1) != 0 ? 4 : 0) + ((n & 2) != 0 ? 2 : 0) + ((n & 4) != 0 ? 2 : 0) + ((n & 8) != 0 ? 2 : 0);
                continue;
            }
            if (n > 0x80) return null;
            if (n == 0x80) {
                if (!b.has(at + 1)) return null;
                n = (int) Bytes.rd(b.bytes, (int) (at - b.start), 2, false);
                at += 2;
            }
            if (n == 0 || !text(at, n)) return null;
            pieces.put(at, n);
            shown.append(new String(b.bytes, (int) (at - b.start), n, StandardCharsets.UTF_8));
            at += n;
        }
        return null;
    }

    // ── the program ─────────────────────────────────────────────────────────

    private int mark() throws CancelledException {
        // A template's first byte, its first piece's length, may be a character.
        templates.keySet().removeIf(at -> text(at, 1) && lengths.getOrDefault(at, Set.of()).stream().anyMatch(n -> text(at, n) && ends(at + n)));
        for (Map.Entry<Long, Template> t : templates.entrySet()) starts.add(t.getKey() + t.getValue().size);
        int n = 0;
        Set<Long> said = new HashSet<>();
        long end = Long.MIN_VALUE; // of the last one
        for (long at : starts) {
            m.checkCancelled();
            if (at < end) continue;
            Template t = templates.get(at);
            if (t != null) {
                n += template(at, t);
                end = at + t.size;
                continue;
            }
            int size = length(at, at == end);
            if (size == 0) continue;
            if (string(at, size, true)) n++;
            end = at + size;
            said.add(at);
        }
        end = Long.MIN_VALUE;
        for (long at : reads.keySet()) {
            m.checkCancelled();
            Data had = p.getListing().getDefinedDataContaining(address(at));
            int size = at < end ? 0 : copied(at);
            // Ghidra ends a string where the code's next load is.
            if (had != null && !Undefined.isUndefined(had.getDataType())
                && (had.getMinAddress().getOffset() != at || had.getLength() >= size || said.contains(at))) continue;
            if (size < READ || size > far(at) || vector(at, size) || !string(at, size, false)) continue;
            n++;
            end = at + size;
        }
        return n;
    }

    /** How many bytes `in` reads. */
    private static int loaded(Instruction in) {
        int n = 0;
        for (PcodeOp op : in.getPcode()) {
            if (op.getOpcode() == PcodeOp.LOAD) n += op.getOutput().getSize();
            if (op.getOpcode() == PcodeOp.COPY && op.getInput(0).isAddress()) n += op.getInput(0).getSize();
        }
        return n;
    }

    /** One byte over and over: a constant for a search of 16 at once. */
    private boolean vector(long at, int size) {
        Block b = block(at);
        if (size < READ || !b.has(at + size - 1)) return false;
        for (int i = 1; i < size; i++) if (b.at(at + i) != b.at(at)) return false;
        return true;
    }

    /** How many bytes from `at` on the code copies: what instructions close
     *  to each other read, each from where the last stopped or before. */
    private int copied(long at) {
        List<Read> by = new ArrayList<>(reads.get(at));
        long end = at;
        for (Read r : by) end = Math.max(end, at + r.size);
        for (Map.Entry<Long, List<Read>> next : reads.tailMap(at, false).entrySet()) {
            if (next.getKey() > end) break;
            for (Read r : next.getValue()) {
                if (vector(next.getKey(), r.size)) continue;
                if (by.stream().noneMatch(x -> close(x, r))) continue;
                by.add(r);
                end = Math.max(end, next.getKey() + r.size);
            }
        }
        for (Read r : by) end = Math.max(end, stored(r.by, end));
        return (int) (end - at);
    }

    /** Where a literal ends whose last bytes the code near `by` has as a
     *  number, the rest of it read up to `end`. */
    private long stored(Address by, long end) {
        Instruction in = p.getListing().getInstructionAt(by), after = in, before = in;
        for (int i = 0; i < AFTER; i++) {
            after = after == null || after.getFallThrough() == null ? null : after.getNext();
            before = before == null || i >= BEFORE ? null : before.getPrevious();
            if (before != null && before.getFallThrough() == null) before = null;
            long to = Math.max(after == null ? end : tail(after, end), before == null ? end : tail(before, end));
            if (to > end) return to;
        }
        return end;
    }

    /** Where the number `in` sets ends, if its bytes are those at `end`, or
     *  from a little before it on. */
    private long tail(Instruction in, long end) {
        Block b = block(end);
        if (b == null) return end;
        for (PcodeOp op : in.getPcode()) {
            if (op.getOpcode() != PcodeOp.COPY && op.getOpcode() != PcodeOp.STORE) continue;
            Varnode v = op.getInput(op.getNumInputs() - 1);
            if (!v.isConstant()) continue;
            int size = (71 - Long.numberOfLeadingZeros(v.getOffset())) / 8;
            for (int over = 0; size > 1 && over < size; over++) {
                long from = end - over;
                if (b.has(from) && b.has(from + size - 1) && Bytes.rd(b.bytes, (int) (from - b.start), size, big) == v.getOffset()) return from + size;
            }
        }
        return end;
    }

    /** How long the literal at `at` is; 0 when nothing says. `behind`:
     *  right behind another. */
    private int length(long at, boolean behind) {
        if (block(at) == null) return 0;
        Set<Integer> said = lengths.getOrDefault(at, Set.of());
        Integer by = sure.get(at);
        if (by != null && fits(at, by)) return by;
        for (int n : said) if (fits(at, n)) return n;
        if (by != null && by >= LONG && text(at, by)) return by;
        // Behind another literal it is none of C's, which start after a NUL.
        if (text(at - 1, 1)) for (int n : said) if (n >= LONG && text(at, n)) return n;
        // In the middle of something, as code points into a table of digits.
        if (!behind && character(at - 1)) return 0;
        int n = far(at);
        return n >= LONG && ends(at + n) ? n : 0;
    }

    /** How far the text at `at` goes, or up to where another starts. */
    private int far(long at) {
        Long next = starts.higher(at);
        long far = next == null ? at + MAX : Math.min(next, at + MAX);
        int n = 0;
        while (at + n < far && character(at + n)) n++;
        return text(at, n) ? n : 0;
    }

    /** One may end before `a`: another starts there, or a constant, or what
     *  code copies, or it is no text. */
    private boolean ends(long a) {
        return starts.contains(a) || !character(a) || reads.getOrDefault(a, List.of()).stream().anyMatch(r -> r.size >= READ && !goesOn(a, r));
    }

    /** `r`, of what is at `a`, goes on with a copy from before it. */
    private boolean goesOn(long a, Read r) {
        for (Map.Entry<Long, List<Read>> e : reads.subMap(a - CLOSE, a).entrySet()) {
            for (Read x : e.getValue()) if (e.getKey() + x.size >= a && close(x, r)) return true;
        }
        return false;
    }

    private static boolean close(Read a, Read b) {
        return Math.abs(a.by.getOffset() - b.by.getOffset()) <= CLOSE;
    }

    private int template(long at, Template t) {
        if (!free(at, t.size)) return 0;
        // A string over a piece's length or an argument is a wrong one.
        for (long a = at; a < at + t.size; a++) {
            Data d = p.getListing().getDefinedDataContaining(address(a));
            Integer size = d == null ? null : t.pieces.get(d.getMinAddress().getOffset());
            if (d != null && (size == null || !there(a, size))) clear(a, 1);
            else if (d != null) a += size - 1;
        }
        int n = 0;
        for (Map.Entry<Long, Integer> piece : t.pieces.entrySet()) if (piece.getValue() >= LONG && string(piece.getKey(), piece.getValue(), false)) n++;
        String name = t.shown.strip().replaceAll("[^!-~]+", "_");
        try {
            Address a = address(at);
            if (p.getSymbolTable().getPrimarySymbol(a) == null || p.getSymbolTable().getPrimarySymbol(a).getSource() == SourceType.DEFAULT) {
                p.getSymbolTable().createLabel(a, "fmt_" + name.substring(0, Math.min(name.length(), 48)) + "_" + a, SourceType.ANALYSIS);
            }
        } catch (InvalidInputException e) {
            // it stays a DAT_
        }
        return n;
    }

    /** A string there, unless there is one already; what one Ghidra made
     *  had before it and behind it stays text. */
    private boolean string(long at, int size, boolean rest) {
        if (there(at, size) || !free(at, size)) return false;
        long[] was = clear(at, size);
        try {
            DataUtilities.createData(p, address(at), StringUTF8DataType.dataType, size, ClearDataMode.CLEAR_ALL_UNDEFINED_CONFLICT_DATA);
            if (rest) {
                rest(was[0], at);
                rest(at + size, was[1]);
            }
            return true;
        } catch (CodeUnitInsertionException e) {
            return false;
        }
    }

    /** There is this string already, or it with C's NUL. */
    private boolean there(long at, int size) {
        Data d = p.getListing().getDefinedDataAt(address(at));
        if (d == null || !(d.getDataType() instanceof AbstractStringDataType)) return false;
        int n = d.getLength();
        return n == size || n == size + 1 && block(at).has(at + size) && block(at).at(at + size) == 0;
    }

    /** What is left of a longer string, from one address to another. */
    private void rest(long from, long to) throws CodeUnitInsertionException {
        int n = 0;
        while (from + n < to && character(from + n)) n++;
        if (n >= LONG && text(from, n)) DataUtilities.createData(p, address(from), StringUTF8DataType.dataType, n, ClearDataMode.CLEAR_ALL_UNDEFINED_CONFLICT_DATA);
    }

    /** Nothing is there but strings analysis made. */
    private boolean free(long at, int size) {
        for (Address a = address(at), end = address(at + size - 1); a != null && a.compareTo(end) <= 0; ) {
            Data d = p.getListing().getDataContaining(a);
            if (d == null || users.contains(d.getMinAddress()) || d.isDefined() && !(d.getDataType() instanceof AbstractStringDataType) && !Undefined.isUndefined(d.getDataType())) return false;
            a = d.getMaxAddress().next();
        }
        return true;
    }

    /** Clear what is in the way; from where to where that was. */
    private long[] clear(long at, int size) {
        Data first = p.getListing().getDataContaining(address(at)), last = p.getListing().getDataContaining(address(at + size - 1));
        p.getListing().clearCodeUnits(first.getMinAddress(), last.getMaxAddress(), false);
        return new long[] {first.getMinAddress().getOffset(), last.getMaxAddress().getOffset() + 1};
    }

    // ── bytes ───────────────────────────────────────────────────────────────

    private Address address(long a) {
        return space.getAddress(a);
    }

    private Block block(long a) {
        Map.Entry<Long, Block> e = constant.floorEntry(a);
        return e != null && e.getValue().has(a) ? e.getValue() : null;
    }

    /** A byte of text; those past ASCII only `text` can tell. */
    private boolean character(long a) {
        Block b = block(a);
        return b != null && character(b.at(a));
    }

    private static boolean character(byte c) {
        return c < 0 || c >= ' ' && c < 0x7f || c == '\n' || c == '\t' || c == '\r' || c == 0x1b;
    }

    private boolean text(long a, int n) {
        Block b = block(a);
        if (b == null || n < 1 || !b.has(a + n - 1)) return false;
        int from = (int) (a - b.start);
        boolean ascii = true;
        for (int i = from; i < from + n; i++) {
            if (!character(b.bytes[i])) return false;
            ascii &= b.bytes[i] >= 0;
        }
        if (ascii) return true;
        try {
            StandardCharsets.UTF_8.newDecoder().decode(ByteBuffer.wrap(b.bytes, from, n));
            return true;
        } catch (CharacterCodingException e) {
            return false;
        }
    }
}
