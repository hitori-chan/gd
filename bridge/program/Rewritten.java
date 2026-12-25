package bridge.program;

import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Deque;
import java.util.Iterator;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;

import bridge.Err;
import bridge.Json;

import ghidra.app.cmd.disassemble.DisassembleCommand;
import ghidra.app.util.PseudoDisassembler;
import ghidra.program.database.ProgramDB;
import ghidra.program.database.map.AddressMap;
import ghidra.program.disassemble.Disassembler;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressIterator;
import ghidra.program.model.address.AddressOverflowException;
import ghidra.program.model.address.AddressRange;
import ghidra.program.model.address.AddressRangeImpl;
import ghidra.program.model.address.AddressRangeIterator;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.listing.Bookmark;
import ghidra.program.model.listing.BookmarkManager;
import ghidra.program.model.listing.BookmarkType;
import ghidra.program.model.listing.FlowOverride;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Listing;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.MemoryAccessException;
import ghidra.program.model.symbol.Equate;
import ghidra.program.model.symbol.EquateReference;
import ghidra.program.model.symbol.ExternalLocation;
import ghidra.program.model.symbol.OffsetReference;
import ghidra.program.model.symbol.RefType;
import ghidra.program.model.symbol.RefTypeFactory;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.ReferenceManager;
import ghidra.program.model.symbol.ShiftedReference;
import ghidra.program.model.symbol.SourceType;
import ghidra.program.model.util.AddressSetPropertyMap;
import ghidra.program.model.util.StringPropertyMap;
import ghidra.util.exception.CancelledException;
import ghidra.util.exception.DuplicateNameException;
import ghidra.util.task.TaskMonitor;

/** Code written over. To write there Ghidra clears the instruction, and with
 *  it what analysis or a user found of it: where a computed call goes, an
 *  address built in two halves, that a call never returns. That is kept with
 *  the instruction's bytes, for when they come back (`patch rm`). */
public final class Rewritten {
    /** What an instruction was before it was first written over, by its
     *  address; also what was none, and became part of one. */
    private static final String WAS = "gd patched code";

    private final Program p;
    /** Where what Ghidra couldn't read was gone to from, in its mark. */
    private static final Pattern FLOW = Pattern.compile("\\(flow from (\\S+)\\)$");

    private final Listing l;
    private final TaskMonitor m;
    private final StringPropertyMap was;
    private final AddressSetView led;
    /** Calls that ended their functions, of what is said to return since;
     *  and those that do since, of what is said never to. */
    private final AddressSet ended = new AddressSet(), since = new AddressSet();

    private Rewritten(Program p, TaskMonitor m) throws Exception {
        this.p = p;
        this.m = m;
        l = p.getListing();
        StringPropertyMap map = p.getUsrPropertyManager().getStringPropertyMap(WAS);
        was = map != null ? map : p.getUsrPropertyManager().createStringPropertyMap(WAS);
        led = Mark.LED.in(p);
    }

    /** The code read again, and of that what is as the file has it, but
     *  nothing had been said of: it was first read since a patch. `ended`:
     *  calls that ended their functions, of what is said to return since;
     *  they may do so still. `since`: those that didn't, and do. */
    public record Read(AddressSetView code, AddressSetView anew, AddressSetView ended, AddressSetView since) {}

    /** Write `bytes` at `at` (caller holds a transaction), and read the code
     *  there again, up to where the old and the new have an instruction's
     *  start in common. Data keeps its type. What nothing leads to any more
     *  isn't read. */
    public static Read write(Program p, Address at, byte[] bytes, TaskMonitor m) throws Exception {
        Rewritten w = new Rewritten(p, m);
        AddressSet range = new AddressSet(at, at.add(bytes.length - 1)), code = w.code(range), anew = new AddressSet();
        w.unmark(range.union(code));
        for (AddressRange r : code) w.clear(r);
        AddressSet led = code.intersect(w.led);
        code.delete(led);
        p.getMemory().setBytes(at, bytes);
        w.grow(led); // what leads there reads it
        if (!code.isEmpty()) w.read(code, anew);
        return new Read(code, anew, w.ended, w.since);
    }

    /** Without Ghidra's marks on bytes it read no code from: those in `code`,
     *  and where that went, which only the comment has. */
    private void unmark(AddressSetView code) throws CancelledException {
        Disassembler.clearBadInstructionErrors(p, code, m);
        BookmarkManager marks = p.getBookmarkManager();
        List<Bookmark> from = new ArrayList<>();
        for (Iterator<Bookmark> it = marks.getBookmarksIterator(BookmarkType.ERROR); it.hasNext(); ) {
            m.checkCancelled();
            Bookmark b = it.next();
            if (!b.getCategory().equals(Disassembler.ERROR_BOOKMARK_CATEGORY) || b.getComment() == null) continue;
            Matcher flow = FLOW.matcher(b.getComment());
            if (flow.find() && p.getAddressFactory().getAddress(flow.group(1)) instanceof Address a && code.contains(a)) from.add(b);
        }
        from.forEach(marks::removeBookmark);
    }

    /** Code read by the way, as something leads there again: what was said of
     *  it before a patch, if it is what it was. As `Read.ended`. */
    public static AddressSetView back(Program p, AddressSetView read, TaskMonitor m) throws Exception {
        if (read.isEmpty() || p.getUsrPropertyManager().getStringPropertyMap(WAS) == null) return new AddressSet();
        Rewritten w = new Rewritten(p, m);
        for (Address a : w.was.getPropertyIterator(read)) {
            m.checkCancelled();
            JsonObject o = w.at(a);
            if (o.remove("cut") != null) w.was.add(a, o.toString());
            if (w.l.getInstructionAt(a) instanceof Instruction in) w.back(in);
        }
        return w.ended;
    }

    /** Of `read`, code read by the way, what is some only by a patch, and
     *  what that goes on to: written where none was then, so that nothing is
     *  kept of it. */
    public static void led(Program p, AddressSetView read, TaskMonitor m) throws Exception {
        Deque<Address> todo = new ArrayDeque<>();
        for (AddressRange w : read.isEmpty() ? List.<AddressRange>of() : Patches.written(p)) {
            Instruction first = p.getListing().getInstructionContaining(w.getMinAddress());
            for (Instruction in : p.getListing().getInstructions(first != null ? first.getMinAddress() : w.getMinAddress(), true)) {
                m.checkCancelled();
                Address a = in.getMinAddress();
                if (a.compareTo(w.getMaxAddress()) > 0) break;
                if (before(p, a) == null && Patches.any(p, new AddressRangeImpl(a, in.getMaxAddress()))) todo.add(a);
            }
        }
        AddressSet led = new AddressSet();
        while (!todo.isEmpty()) {
            m.checkCancelled();
            Address a = todo.poll();
            Instruction in = led.contains(a) || !read.contains(a) ? null : p.getListing().getInstructionAt(a);
            if (in == null) continue;
            led.add(a, tail(in));
            if (in.getFallThrough() != null) todo.add(in.getFallThrough());
            todo.addAll(List.of(in.getFlows()));
        }
        Mark.LED.add(p, led);
    }

    /** Some of `code` was written over. */
    public static boolean any(Program p, AddressSetView code) {
        StringPropertyMap was = p.getUsrPropertyManager().getStringPropertyMap(WAS);
        return was != null && was.getPropertyIterator(code).hasNext();
    }

    /** What was written over and is code that something leads to, or would
     *  be, but for its bytes. */
    public static AddressSet code(Program p, TaskMonitor m) throws CancelledException {
        AddressSet out = new AddressSet();
        StringPropertyMap was = p.getUsrPropertyManager().getStringPropertyMap(WAS);
        AddressSet loose = new AddressSet();
        Address behind = null; // bytes that are none
        if (was != null) for (Address a : was.getPropertyIterator()) {
            m.checkCancelled();
            if (none(was, a)) continue;
            Instruction is = p.getListing().getInstructionContaining(a);
            boolean led = is != null ? led(p, is, loose) : a.equals(behind) || leads(p, a);
            if (led) out.add(a);
            else if (is != null) loose.add(is.getMinAddress());
            behind = led && is == null ? before(was, a).getMaxAddress().next() : null;
        }
        return out;
    }

    /** What was written over and is an instruction, whether anything leads
     *  there or not. */
    public static AddressSet read(Program p) {
        AddressSet out = new AddressSet();
        StringPropertyMap was = p.getUsrPropertyManager().getStringPropertyMap(WAS);
        if (was != null) for (Address a : was.getPropertyIterator()) {
            if (!none(was, a) && p.getListing().getInstructionContaining(a) != null) out.add(a);
        }
        return out;
    }

    /** There was no code at `a`. */
    private static boolean none(StringPropertyMap was, Address a) {
        return JsonParser.parseString(was.getString(a)).getAsJsonObject().has("none");
    }

    private static boolean leads(Program p, Address a) {
        for (Reference r : p.getReferenceManager().getReferencesTo(a)) if (r.getReferenceType().isFlow()) return true;
        return into(p, a) != null;
    }

    /** The instruction that goes on to `a`, or whose delay slot is there;
     *  null for none. What is in a slot itself says it goes on, whatever the
     *  branch does. */
    public static Instruction into(Program p, Address a) {
        Instruction in = a.previous() == null ? null : p.getListing().getInstructionContaining(a.previous());
        int slots = 0;
        for (; in != null && in.isInDelaySlot(); in = in.getPrevious()) slots++;
        return in != null && (a.equals(in.getFallThrough()) || in.getDelaySlotDepth() > slots) ? in : null;
    }

    /** Where code may go on from `a`: past what a patch made no instruction. */
    public static Address past(Program p, Address a) {
        while (a != null && p.getListing().getInstructionContaining(a) == null && before(p, a) instanceof AddressRange had) a = had.getMaxAddress().next();
        return a;
    }

    /** Of `before`, which was `code`, what is none now: nothing leads there.
     *  Nor to what a write left of the instruction that was there, read as
     *  others, which would be in its way. Where code is behind: nothing may
     *  lead there either. */
    public static AddressSet cut(Program p, AddressSetView before, TaskMonitor m) throws CancelledException {
        AddressSet behind = new AddressSet();
        StringPropertyMap was = p.getUsrPropertyManager().getStringPropertyMap(WAS);
        AddressSet code = code(p, m), todo = before.subtract(code);
        while (!todo.isEmpty()) {
            m.checkCancelled();
            Address a = todo.getMinAddress();
            todo.delete(a, a);
            AddressSet had = new AddressSet(before(was, a));
            Disassembler.clearBadInstructionErrors(p, had, m);
            for (Instruction in : p.getListing().getInstructions(had, true)) {
                if (!led(p, in, new AddressSet())) p.getListing().clearCodeUnits(in.getMinAddress(), in.getMaxAddress(), false);
            }
            JsonObject o = JsonParser.parseString(was.getString(a)).getAsJsonObject();
            o.addProperty("cut", true);
            was.add(a, o.toString());
            Address next = had.getMaxAddress().next();
            if (next == null) continue;
            if (was.hasProperty(next) && !none(was, next) && !code.contains(next)) todo.add(next); // what that ran on into
            else behind.add(next);
        }
        return behind;
    }

    /** Something goes to `in`, or to what runs on into it, or that is a
     *  function's; `loose`: where nothing does. */
    private static boolean led(Program p, Instruction in, AddressSetView loose) {
        for (Address a = in.getMinAddress(); a != null && !loose.contains(a); ) {
            if (p.getFunctionManager().getFunctionContaining(a) != null) return true;
            for (Reference r : p.getReferenceManager().getReferencesTo(a)) if (r.getReferenceType().isFlow()) return true;
            Instruction at = p.getListing().getInstructionAt(a);
            a = at == null ? null : at.getFallFrom();
        }
        return false;
    }

    /** Code with something said of it, while some is cut off or patched. */
    public enum Mark {
        /** A function's start, which went with the code that led there. */
        GONE("gd functions cut off"),
        /** It is some only as a patch leads there. */
        LED("gd code by patches"),
        /** What the analysis found in it is by a patch before it. */
        FOUND("gd code found by patches");

        private final String map;

        Mark(String map) {
            this.map = map;
        }

        public AddressSet in(Program p) {
            AddressSetPropertyMap on = p.getAddressSetPropertyMap(map);
            return on == null ? new AddressSet() : on.getAddressSet();
        }

        public void add(Program p, AddressSetView code) throws CancelledException {
            if (code.isEmpty()) return;
            AddressSetPropertyMap on = p.getAddressSetPropertyMap(map);
            try {
                if (on == null) on = p.createAddressSetPropertyMap(map);
            } catch (DuplicateNameException e) {
                throw Err.internal(e.getMessage());
            }
            on.add(code);
        }

        public void remove(Program p, AddressSetView code) {
            AddressSetPropertyMap on = p.getAddressSetPropertyMap(map);
            if (on != null) for (AddressRange r : code) on.remove(r.getMinAddress(), r.getMaxAddress());
        }
    }

    private JsonObject at(Address a) {
        return JsonParser.parseString(was.getString(a)).getAsJsonObject();
    }

    /** The code `range` lies in: its instructions, each with its delay
     *  slots, and what an earlier write left as none. */
    private AddressSet code(AddressSet range) throws CancelledException {
        AddressSet out = new AddressSet();
        for (Address a : new Address[] {range.getMinAddress(), range.getMaxAddress()}) {
            Instruction in = l.getInstructionContaining(a);
            AddressRange had = before(was, a);
            if (in != null) out.add(in.getMinAddress(), tail(in));
            if (had != null) out.add(left(had));
            Address start = in != null ? in.getMinAddress() : a;
            if (had != null && had.getMinAddress().compareTo(start) < 0) start = had.getMinAddress();
            Instruction slotted = branch(start);
            if (slotted != null) out.add(slotted.getMinAddress(), slotted.getMaxAddress());
            else if (unread(p, start) instanceof AddressRange before) out.add(left(before));
        }
        for (Instruction in : l.getInstructions(range, true)) {
            m.checkCancelled();
            out.add(in.getMinAddress(), tail(in));
        }
        for (AddressIterator it = was.getPropertyIterator(range); it.hasNext(); ) {
            m.checkCancelled();
            out.add(left(before(was, it.next())));
        }
        return out;
    }

    /** What of code written over is none, though the code before it leads
     *  there. */
    private AddressSetView left(AddressRange had) throws CancelledException {
        return at(had.getMinAddress()).has("cut") ? new AddressSet() : l.getUndefinedRanges(new AddressSet(had), false, m);
    }

    /** Read `code` as instructions; it grows by what they run on over. Those
     *  nothing was said of: `anew`. */
    private void read(AddressSet code, AddressSet anew) throws Exception {
        grow(code);
        Disassembler.clearBadInstructionErrors(p, code, m);
        Disassembler.clearUnimplementedPcodeWarnings(p, code, m);
        for (AddressRange r : code) {
            for (Address a = r.getMinAddress(); a != null && a.compareTo(r.getMaxAddress()) <= 0; ) {
                m.checkCancelled();
                boolean none = none(a);
                if (!none && l.getInstructionAt(a) == null) new DisassembleCommand(a, code, true).applyTo(p, m);
                Instruction in = l.getInstructionAt(a);
                if (none && in != null) l.clearCodeUnits(a, in.getMaxAddress(), false); // the code before runs on
                a = none || in == null ? past(a) : in.getMaxAddress().next();
            }
        }
        for (Address a : l.getUndefinedRanges(code, true, m).getAddresses(true)) {
            if (!none(a)) continue;
            was.remove(a);
            code.delete(a, a);
        }
        for (Instruction in : l.getInstructions(code, true)) {
            if (!was.hasProperty(in.getMinAddress())) anew.add(in.getMinAddress(), in.getMaxAddress());
            back(in);
        }
    }

    /** `code` with what it runs on over by its bytes now, cleared. */
    private void grow(AddressSet code) throws Exception {
        for (Address lo = code.getMinAddress(); lo != null; ) {
            Address hi = code.getRangeContaining(lo).getMaxAddress();
            for (Address to; (to = runsOn(lo, hi)) != null; hi = code.getRangeContaining(lo).getMaxAddress()) {
                AddressRange more = new AddressRangeImpl(hi.next(), to);
                clear(more);
                code.add(more);
            }
            AddressRangeIterator next = hi.next() == null ? null : code.getAddressRanges(hi.next(), true);
            lo = next == null || !next.hasNext() ? null : next.next().getMinAddress();
        }
    }

    /** Where the last instruction read from `lo` on ends, by the code units
     *  there are, when that is past `hi`; null where it isn't, or data or
     *  another function is in the way: the code ends before it then. */
    private Address runsOn(Address lo, Address hi) throws CancelledException {
        PseudoDisassembler dis = new PseudoDisassembler(p);
        Address end = null;
        int slots = 0;
        for (Address a = lo; a != null && (a.compareTo(hi) <= 0 || slots > 0); ) {
            m.checkCancelled();
            Instruction in = null;
            try {
                if (!none(a)) in = dis.disassemble(a);
            } catch (Exception e) {
                // no instruction there
            }
            slots = in == null ? 0 : slots > 0 ? slots - 1 : in.getDelaySlotDepth();
            a = in == null ? past(a) : in.getMaxAddress().next();
            end = in != null ? in.getMaxAddress() : a == null || a.compareTo(hi) > 0 ? hi : a.previous();
        }
        if (end == null || end.compareTo(hi) <= 0) return null;
        AddressSet more = new AddressSet(hi.next(), end);
        if (l.getDefinedData(more, true).hasNext() || p.getFunctionManager().getFunctions(more, true).hasNext()) return null;
        Instruction over = l.getInstructionContaining(end);
        return over == null ? end : tail(over);
    }

    /** Where an instruction may be next, after none at `a`. */
    private Address past(Address a) {
        int step = Unread.alignment(p, a);
        try {
            return a.addNoWrap(step - Long.remainderUnsigned(a.getOffset(), step));
        } catch (AddressOverflowException e) {
            return null;
        }
    }

    /** No code was at `a`, which has the byte it had then. */
    private boolean none(Address a) throws MemoryAccessException {
        String said = was.getString(a);
        JsonObject o = said == null ? null : JsonParser.parseString(said).getAsJsonObject();
        return o != null && o.has("none") && o.get("bytes").getAsString().equals(hex(p.getMemory().getByte(a)));
    }

    private static String hex(byte b) {
        return Bytes.toHex(new byte[] {b});
    }

    /** Clear the instructions in `range`. */
    private void clear(AddressRange range) throws Exception {
        for (Instruction in : l.getInstructions(new AddressSet(range), true)) {
            m.checkCancelled();
            Address a = in.getMinAddress();
            if (before(was, a) != null || led.contains(a) || Patches.any(p, new AddressRangeImpl(a, in.getMaxAddress()))) continue;
            was.add(a, said(in).toString());
        }
        for (Address a : l.getUndefinedRanges(new AddressSet(range), true, m).getAddresses(true)) {
            if (before(was, a) == null) was.add(a, Json.obj("bytes", hex(Patches.original(p, a)), "none", true).toString());
        }
        l.clearCodeUnits(range.getMinAddress(), range.getMaxAddress(), false);
    }

    /** The branch in whose delay slot what starts at `a` is, or was before
     *  it was written over; null for none. The two are read as one. */
    private Instruction branch(Address a) {
        Instruction b = a.previous() == null ? null : l.getInstructionContaining(a.previous());
        for (int n = 1; b != null; n++, b = b.getPrevious()) {
            if (b.getDelaySlotDepth() >= n) return b;
            if (!b.isInDelaySlot()) return null;
        }
        return null;
    }

    /** The branch that was before `a`, its delay slot, and is no code since
     *  that has what can't be in one; null for none. */
    public static AddressRange unread(Program p, Address a) {
        AddressRange had = a.previous() == null || p.getListing().getInstructionContaining(a.previous()) != null ? null : before(p, a.previous());
        if (had == null) return null;
        JsonObject o = JsonParser.parseString(p.getUsrPropertyManager().getStringPropertyMap(WAS).getString(had.getMinAddress())).getAsJsonObject();
        if (o.has("none")) return null;
        try {
            byte[] own = Bytes.fromHex(o.get("bytes").getAsString()), all = Arrays.copyOf(own, own.length * 2);
            for (int i = own.length; i < all.length; i++) all[i] = Patches.original(p, a.add(i - own.length)); // it is read with its slot
            Instruction in = new PseudoDisassembler(p).disassemble(had.getMinAddress(), all);
            return in != null && in.getDelaySlotDepth() > 0 ? had : null;
        } catch (Exception e) {
            return null;
        }
    }

    /** The end of `in`, or of its delay slots. */
    private static Address tail(Instruction in) {
        for (Instruction n = in.getNext(); n != null && n.isInDelaySlot(); n = n.getNext()) in = n;
        return in.getMaxAddress();
    }

    // ── what it was ───────────────────────────────────────────────────────

    /** The range of the instruction that was at `a` before it was written
     *  over; null where none was. */
    public static AddressRange before(Program p, Address a) {
        StringPropertyMap was = p.getUsrPropertyManager().getStringPropertyMap(WAS);
        return was == null ? null : before(was, a);
    }

    private static AddressRange before(StringPropertyMap was, Address a) {
        Address at = was.hasProperty(a) ? a : was.getPreviousPropertyAddress(a);
        if (at == null || !at.hasSameAddressSpace(a)) return null;
        int size = JsonParser.parseString(was.getString(at)).getAsJsonObject().get("bytes").getAsString().length() / 2;
        return a.subtract(at) < size ? new AddressRangeImpl(at, at.add(size - 1)) : null;
    }

    /** What disassembly alone doesn't say of `in`. */
    private JsonObject said(Instruction in) {
        JsonObject o = Json.obj("bytes", Bytes.toHex(bytes(in)));
        if (in.getFlowOverride() != FlowOverride.NONE) o.addProperty("flow", in.getFlowOverride().name());
        if (never(in)) o.addProperty(in.getFlowOverride() == FlowOverride.CALL_RETURN ? "never" : "on", true);
        AddressMap map = ((ProgramDB) p).getAddressMap();
        if (in.isFallThroughOverridden()) {
            // to nowhere: the instruction ends its function there
            o.addProperty("falls", in.getFallThrough() == null ? "" : String.valueOf(map.getKey(in.getFallThrough(), true)));
        }
        JsonArray refs = new JsonArray(), equates = new JsonArray();
        for (Reference r : in.getReferencesFrom()) {
            if (r.getSource() == SourceType.DEFAULT) continue;
            JsonObject to = Json.obj("to", map.getKey(r.getToAddress(), true), "type", r.getReferenceType().getValue(),
                "source", r.getSource().name(), "op", r.getOperandIndex(), "primary", r.isPrimary());
            if (r instanceof OffsetReference off) Json.putAll(to, "base", map.getKey(off.getBaseAddress(), true), "offset", off.getOffset());
            if (r instanceof ShiftedReference s) to.addProperty("shift", s.getShift());
            refs.add(to);
        }
        for (Equate e : p.getEquateTable().getEquates(in.getMinAddress())) {
            for (EquateReference r : e.getReferences(in.getMinAddress())) {
                equates.add(Json.obj("name", e.getName(), "value", e.getValue(), "op", r.getOpIndex(), "hash", r.getDynamicHashValue()));
            }
        }
        if (!refs.isEmpty()) o.add("refs", refs);
        if (!equates.isEmpty()) o.add("equates", equates);
        return o;
    }

    /** It calls what never returns. */
    private boolean never(Instruction in) {
        for (Address to : in.getFlows()) if (p.getFunctionManager().getFunctionAt(to) instanceof Function f && f.hasNoReturn()) return true;
        return false;
    }

    /** What was said of `in` again, if its bytes are what they were. */
    private void back(Instruction in) throws Exception {
        Address at = in.getMinAddress();
        String said = was.getString(at);
        JsonObject o = said == null ? null : JsonParser.parseString(said).getAsJsonObject();
        if (o == null || !Bytes.toHex(bytes(in)).equals(o.get("bytes").getAsString())) return;
        was.remove(at);
        AddressMap map = ((ProgramDB) p).getAddressMap();
        if (o.has("falls")) {
            String to = o.get("falls").getAsString();
            in.setFallThrough(to.isEmpty() ? null : map.decodeAddress(Long.parseLong(to)));
        }
        if (o.has("refs")) for (JsonElement e : o.getAsJsonArray("refs")) refer(at, e.getAsJsonObject(), map);
        // what it calls, by the references too, may be said to return since
        if (o.has("never") && !never(in)) {
            ended.add(at);
        } else if (o.has("flow")) {
            in.setFlowOverride(FlowOverride.valueOf(o.get("flow").getAsString()));
            // which gives its calls another type
            if (o.has("refs")) for (JsonElement e : o.getAsJsonArray("refs")) {
                JsonObject to = e.getAsJsonObject();
                Reference r = p.getReferenceManager().getReference(at, map.decodeAddress(to.get("to").getAsLong()), to.get("op").getAsInt());
                if (r != null) p.getReferenceManager().updateRefType(r, RefTypeFactory.get(to.get("type").getAsByte()));
            }
        }
        // as Ghidra reads it now, but for one it goes on behind all the same;
        // by a register it can't tell
        if (!o.has("flow") && !o.has("on") && in.getPrototype().getFlowType(in.getInstructionContext()).isCall()
            && (in.getFlowOverride() == FlowOverride.CALL_RETURN || never(in))) since.add(at);
        if (o.has("equates")) for (JsonElement e : o.getAsJsonArray("equates")) name(at, e.getAsJsonObject());
    }

    private void refer(Address at, JsonObject o, AddressMap map) throws Exception {
        ReferenceManager refs = p.getReferenceManager();
        Address to = map.decodeAddress(o.get("to").getAsLong());
        RefType type = RefTypeFactory.get(o.get("type").getAsByte());
        SourceType source = SourceType.valueOf(o.get("source").getAsString());
        int op = o.get("op").getAsInt();
        Reference r;
        if (to.isExternalAddress()) {
            ExternalLocation there = p.getExternalManager().getExternalLocation(p.getSymbolTable().getPrimarySymbol(to));
            if (there == null) return; // deleted since
            r = refs.addExternalReference(at, op, there, source, type);
        } else if (to.isStackAddress()) {
            if (p.getFunctionManager().getFunctionContaining(at) == null) return; // removed since, and its stack with it
            r = refs.addStackReference(at, op, (int) to.getOffset(), type, source);
        } else if (to.isRegisterAddress()) {
            r = refs.addRegisterReference(at, op, p.getRegister(to), type, source);
        } else if (o.has("offset")) {
            r = refs.addOffsetMemReference(at, map.decodeAddress(o.get("base").getAsLong()), true, o.get("offset").getAsLong(), type, source, op);
        } else if (o.has("shift")) {
            r = refs.addShiftedMemReference(at, to, o.get("shift").getAsInt(), type, source, op);
        } else {
            r = refs.addMemoryReference(at, to, type, source, op);
        }
        if (r != null && r.isPrimary() != o.get("primary").getAsBoolean()) refs.setPrimary(r, !r.isPrimary());
    }

    private void name(Address at, JsonObject o) throws Exception {
        String name = o.get("name").getAsString();
        Equate e = p.getEquateTable().getEquate(name);
        if (e == null) e = p.getEquateTable().createEquate(name, o.get("value").getAsLong());
        long hash = o.get("hash").getAsLong();
        if (hash != 0) e.addReference(hash, at);
        else e.addReference(at, o.get("op").getAsInt());
    }

    private static byte[] bytes(Instruction in) {
        try {
            return in.getParsedBytes();
        } catch (MemoryAccessException e) {
            throw Err.internal(in.getMinAddress() + ": " + e.getMessage());
        }
    }
}
