package bridge.program;

import java.io.IOException;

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
import ghidra.program.database.mem.FileBytes;
import ghidra.program.disassemble.Disassembler;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressIterator;
import ghidra.program.model.address.AddressOverflowException;
import ghidra.program.model.address.AddressRange;
import ghidra.program.model.address.AddressRangeImpl;
import ghidra.program.model.address.AddressRangeIterator;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.listing.FlowOverride;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Listing;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.MemoryAccessException;
import ghidra.program.model.mem.MemoryBlockSourceInfo;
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
import ghidra.program.model.util.StringPropertyMap;
import ghidra.util.exception.CancelledException;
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
    private final Listing l;
    private final TaskMonitor m;
    private final StringPropertyMap was;

    private Rewritten(Program p, TaskMonitor m) throws Exception {
        this.p = p;
        this.m = m;
        l = p.getListing();
        StringPropertyMap map = p.getUsrPropertyManager().getStringPropertyMap(WAS);
        was = map != null ? map : p.getUsrPropertyManager().createStringPropertyMap(WAS);
    }

    /** Write `bytes` at `at` (caller holds a transaction), and read the code
     *  there again, up to where the old and the new have an instruction's
     *  start in common. Data keeps its type. What was code and is none now. */
    public static AddressSetView write(Program p, Address at, byte[] bytes, TaskMonitor m) throws Exception {
        Rewritten w = new Rewritten(p, m);
        AddressSet code = w.code(new AddressSet(at, at.add(bytes.length - 1)));
        for (AddressRange r : code) w.clear(r);
        p.getMemory().setBytes(at, bytes);
        if (!code.isEmpty()) w.read(code);
        return code.intersect(w.l.getUndefinedRanges(code, false, m));
    }

    /** The code `range` lies in: its instructions, each with its delay
     *  slots, and what an earlier write left as none. */
    private AddressSet code(AddressSet range) throws CancelledException {
        AddressSet out = new AddressSet();
        for (Address a : new Address[] {range.getMinAddress(), range.getMaxAddress()}) {
            Instruction in = l.getInstructionContaining(a);
            AddressRange had = before(was, a);
            if (in != null) out.add(in.getMinAddress(), tail(in));
            if (had != null) out.add(l.getUndefinedRanges(new AddressSet(had), false, m));
            Address start = in != null ? in.getMinAddress() : a;
            Instruction slotted = branch(had != null && had.getMinAddress().compareTo(start) < 0 ? had.getMinAddress() : start);
            if (slotted != null) out.add(slotted.getMinAddress(), slotted.getMaxAddress());
        }
        for (Instruction in : l.getInstructions(range, true)) {
            m.checkCancelled();
            out.add(in.getMinAddress(), tail(in));
        }
        for (AddressIterator it = was.getPropertyIterator(range); it.hasNext(); ) {
            m.checkCancelled();
            out.add(l.getUndefinedRanges(new AddressSet(before(was, it.next())), false, m));
        }
        return out;
    }

    /** Read `code` as instructions; it grows by what they run on over. */
    private void read(AddressSet code) throws Exception {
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
        Disassembler.clearBadInstructionErrors(p, code, m);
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
        for (Instruction in : l.getInstructions(code, true)) back(in);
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

    /** The byte the file has at `a`, patched or not. */
    private byte original(Address a) throws IOException, MemoryAccessException {
        for (MemoryBlockSourceInfo from : p.getMemory().getBlock(a).getSourceInfos()) {
            if (from.contains(a) && from.getFileBytes().orElse(null) instanceof FileBytes file) return file.getOriginalByte(from.getFileBytesOffset(a));
        }
        return p.getMemory().getByte(a);
    }

    private static String hex(byte b) {
        return Bytes.toHex(new byte[] {b});
    }

    /** Clear the instructions in `range`. */
    private void clear(AddressRange range) throws Exception {
        for (Instruction in : l.getInstructions(new AddressSet(range), true)) {
            m.checkCancelled();
            if (before(was, in.getMinAddress()) == null) was.add(in.getMinAddress(), said(in).toString());
        }
        for (Address a : l.getUndefinedRanges(new AddressSet(range), true, m).getAddresses(true)) {
            if (before(was, a) == null) was.add(a, Json.obj("bytes", hex(original(a)), "none", true).toString());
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
        if (in.getFlowOverride() == FlowOverride.CALL_RETURN && never(in)) o.addProperty("never", true);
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
        if (o.has("flow") && (!o.has("never") || never(in))) in.setFlowOverride(FlowOverride.valueOf(o.get("flow").getAsString()));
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
