package bridge.cmd;

import java.util.*;

import com.google.gson.JsonArray;
import com.google.gson.JsonObject;

import bridge.Err;
import bridge.Json;
import bridge.Page;
import bridge.Registry;
import bridge.Req;
import bridge.program.Bytes;
import bridge.program.Names;
import bridge.program.Prog;
import bridge.program.Resolve;
import bridge.recover.Relocations;

import ghidra.program.database.mem.AddressSourceInfo;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.data.StringDataInstance;
import ghidra.program.model.listing.CodeUnitFormat;
import ghidra.program.model.listing.CommentType;
import ghidra.program.model.listing.Data;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Listing;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.Memory;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.scalar.Scalar;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.SourceType;
import ghidra.program.model.symbol.Symbol;
import ghidra.program.model.symbol.SymbolTable;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

/** The listing: disassembly, strings, defined data, addresses. */
public final class ListingCmds {
    private ListingCmds() {}

    public static void register(Registry r) {
        r.prog("disasm", "Disassemble from an address or function", ListingCmds::disasm);
        r.prog("strings", "List strings (refs: each one's references, up to 16)", ListingCmds::strings);
        r.prog("defined_data", "List defined data items", ListingCmds::definedData);
        r.prog("addr_info", "Describe addresses: nearest symbol+offset, block, function, data, value", ListingCmds::addrInfo);
    }

    private static JsonObject disasm(Req r) throws Exception {
        Program p = r.p;
        String target = r.str("target");
        Integer countArg = r.integerOrNull("count"), context = r.integerOrNull("context");
        String endS = r.opt("end");
        // A function by name, with no count or end: all of its body.
        Function whole = countArg == null && endS == null && !Resolve.isAddr(p, target) ? Resolve.function(p, target) : null;
        if (whole != null && whole.isExternal()) whole = Prog.containing(p, Resolve.codeAddr(whole));
        Address addr = r.codeAt(r.inMemory(Resolve.addrOrFunctionStart(p, target)));
        r.oneOf(target, addr);
        Listing l = p.getListing();
        List<Instruction> before = new ArrayList<>();
        Address from = whole != null ? whole.getEntryPoint() : addr;
        if (context != null) {
            // N instructions before: the function's start, or ADDR.
            Instruction it = l.getInstructionContaining(from);
            if (it == null) it = l.getInstructionAfter(from);
            for (int i = 0; i < context && it != null; i++) {
                it = l.getInstructionBefore(it.getMinAddress());
                if (it != null) before.add(0, it);
            }
        }
        int count = whole != null ? Integer.MAX_VALUE : countArg != null ? countArg : context != null ? context + 1 : 20;
        Address stop = endS != null ? r.addr("end") : null;
        AddressSetView span = whole != null ? whole.getBody() : new AddressSet(addr, stop == null ? Prog.highest(p, addr.getAddressSpace()) : stop);
        JsonArray rows = new JsonArray();
        for (Instruction it : before) rows.add(row(p, it, null));
        int n = 0;
        Instruction last = null;
        for (var iit = l.getInstructions(span, true); iit.hasNext() && n < count; n++) {
            last = iit.next();
            r.checkCancelled();
            rows.add(row(p, last, whole == null && context != null && last.contains(addr) ? true : null));
        }
        // A function's: N after it too.
        for (int i = 0; whole != null && context != null && last != null && i < context; i++) {
            last = l.getInstructionAfter(last.getMaxAddress());
            if (last == null) break;
            rows.add(row(p, last, null));
        }
        return Json.rows(rows);
    }

    /** One instruction: `label` where a symbol starts, its bytes, mnemonic
     *  and operands, the named places it refers to, `at` on the one asked
     *  about. */
    private static JsonObject row(Program p, Instruction it, Boolean at) {
        byte[] bb = new byte[it.getLength()];
        try { p.getMemory().getBytes(it.getMinAddress(), bb); } catch (Exception ignored) {}
        JsonObject row = new JsonObject();
        Symbol s = p.getSymbolTable().getPrimarySymbol(it.getMinAddress());
        if (s != null && s.getSource() != SourceType.DEFAULT && !Names.signature(s)) row.addProperty("label", Names.qn(s));
        Json.put(row, "address", it.getMinAddress());
        row.addProperty("bytes", Bytes.toHex(bb));
        row.addProperty("mnemonic", it.getMnemonicString());
        row.add("operands", operands(it));
        JsonArray refs = namedRefs(it, p);
        if (refs.size() > 0) row.add("refs", refs);
        String c = it.getComment(CommentType.EOL);
        if (c != null && !c.isEmpty()) row.addProperty("comment", c);
        Json.put(row, "relocation", Relocations.in(p, it.getMinAddress(), it.getMaxAddress()));
        if (at != null) row.addProperty("at", true);
        return row;
    }

    /** Operands as the listing shows them ("dword ptr [RBP + -0x4]", symbol
     *  names for known addresses). */
    private static JsonArray operands(Instruction it) {
        JsonArray ops = new JsonArray();
        for (int i = 0; i < it.getNumOperands(); i++) {
            String s;
            try {
                s = CodeUnitFormat.DEFAULT.getOperandRepresentationString(it, i);
            } catch (Exception e) {
                s = "?";
            }
            ops.add(s);
        }
        return ops;
    }

    /** Memory references of an instruction that land on a named location
     *  (literal pools, globals, call targets): [{to, name}]. */
    private static JsonArray namedRefs(Instruction it, Program p) {
        JsonArray out = new JsonArray();
        try {
            for (Reference ref : it.getReferencesFrom()) {
                Address to = ref.getToAddress();
                if (!to.isMemoryAddress() || p.getMemory().getBlock(to) == null) continue;
                Symbol sym = p.getSymbolTable().getPrimarySymbol(to);
                if (sym == null) continue;
                // a switch's case has a label for the decompiler alone
                out.add(Json.obj("to", to, "name", Names.signature(sym) ? Names.locOf(p, to) : Names.qn(sym)));
            }
        } catch (Exception ignored) {}
        return out;
    }

    private static JsonObject strings(Req r) throws Exception {
        Page pg = r.page(1000);
        boolean all = r.bool("all", false), refs = r.bool("refs", false);
        Memory mem = r.p.getMemory();
        for (Data d : r.p.getListing().getDefinedData(true)) {
            r.checkCancelled();
            String v = Prog.stringDataValue(d);
            if (v == null || !pg.matches(v) || (!all && Prog.metaBlock(mem.getBlock(d.getMinAddress())))) continue;
            if (!pg.add(() -> {
                JsonObject row = Json.obj("address", d.getMinAddress(), "value", v, "size", d.getLength(),
                    "encoding", encoding(d));
                // References may land anywhere inside the string (a pointer
                // to a suffix).
                if (refs) row.add("refs", XrefCmds.refsInto(r.p, d.getMinAddress(), d.getLength(), 16, r.m));
                return row;
            })) break;
        }
        return pg.done();
    }

    /** A string's encoding when it is not 8-bit text: utf-16, utf-32. */
    static String encoding(Data d) {
        String cs = StringDataInstance.getStringDataInstance(d).getCharsetName();
        return cs == null ? null : cs.startsWith("UTF-16") ? "utf-16" : cs.startsWith("UTF-32") ? "utf-32" : null;
    }

    /** Defined data with values (`value`, pointer `target`, composite `bytes`
     *  preview). `expand` lists the leaves of arrays/structures instead (one
     *  row per element/field, `path` = component path) — with a range, only
     *  the leaves inside it, even when the item starts before the range (a
     *  table dump from the middle of a vtable). */
    private static JsonObject definedData(Req r) throws Exception {
        Program p = r.p;
        Page pg = r.page(1000);
        AddressSetView range = r.range();
        boolean expand = r.bool("expand", false);
        Listing l = p.getListing();
        // Defined data only (getData() also yields every undefined byte), and
        // only inside the requested range.
        List<Data> items = new ArrayList<>();
        if (expand && range != null) {
            Data first = l.getDefinedDataContaining(range.getMinAddress());
            if (first != null && first.getMinAddress().compareTo(range.getMinAddress()) < 0) items.add(first);
        }
        Iterator<Data> it = range == null ? l.getDefinedData(true) : l.getDefinedData(range, true);
        for (Data d : (Iterable<Data>) () -> items.isEmpty() ? it : Prog.concat(items.iterator(), it)) {
            r.checkCancelled();
            String nm;
            try {
                Address addr = d.getMinAddress();
                if (range != null && !range.contains(addr) && !items.contains(d)) continue;
                Symbol sym = p.getSymbolTable().getPrimarySymbol(addr);
                nm = sym == null ? "" : Names.qn(sym);
                if (!pg.matches(nm, d.getDataType().getDisplayName(), Prog.stringDataValue(d))) continue;
            } catch (Exception e) {
                continue; // skip broken data item
            }
            if (expand && d.getNumComponents() > 0 && !d.hasStringValue()) {
                if (!addLeaves(p, d, nm, range, pg, r.m)) break;
            } else if (!pg.add(() -> dataRow(p, d, nm))) {
                break;
            }
        }
        return pg.done();
    }

    /** Leaves (primitive components; strings count as one) of `d`,
     *  depth-first, restricted to `range`. False once the page is full. */
    private static boolean addLeaves(Program p, Data d, String root, AddressSetView range, Page pg, TaskMonitor m)
            throws CancelledException {
        int n = d.getNumComponents();
        if (n <= 0 || d.hasStringValue()) {
            if (range != null && !range.contains(d.getMinAddress())) return true;
            return pg.add(() -> dataRow(p, d, root));
        }
        for (int i = 0; i < n; i++) {
            if ((i & 0xff) == 0) m.checkCancelled();
            Data c = d.getComponent(i);
            if (c == null) continue;
            if (range != null) {
                if (c.getMaxAddress().compareTo(range.getMinAddress()) < 0) continue;
                if (c.getMinAddress().compareTo(range.getMaxAddress()) > 0) break;
            }
            if (!addLeaves(p, c, root, range, pg, m)) return false;
        }
        return true;
    }

    /** One data row: address, name (the item's label), size, type, path
     *  (component path, for leaves) and value fields. */
    private static JsonObject dataRow(Program p, Data d, String name) {
        JsonObject r = Json.obj("address", d.getMinAddress(), "name", name == null || name.isEmpty() ? null : name, "size", d.getLength(),
            "type", d.getDataType().getDisplayName());
        if (d.getParent() != null) Json.put(r, "path", d.getComponentPathName());
        putValue(p, d, r);
        return r;
    }

    /** Value fields of a data item: strings → `value` text; pointers →
     *  `value` (target address) + `target` (its location, name+offset);
     *  arrays/structures → `bytes` (hex preview); anything else → `value` as
     *  the listing shows it (enum, char, float), a number as `0x2a`. */
    private static void putValue(Program p, Data d, JsonObject r) {
        try {
            if (d.hasStringValue()) {
                Json.put(r, "value", Prog.stringDataValue(d));
            } else if (d.isPointer()) {
                if (d.getValue() instanceof Address t) Json.putAll(r, "value", t, "target", Names.pointerTarget(p, d.getMinAddress(), t));
            } else if (d.getNumComponents() > 0) {
                Json.put(r, "bytes", Prog.preview(p, d.getMinAddress(), d.getLength(), 16));
            } else {
                String shown = d.getDefaultValueRepresentation();
                // Ghidra's 0000002Ah
                Json.put(r, "value", d.getValue() instanceof Scalar s && shown.matches("[0-9A-F]+h") ? Bytes.hex(s.getUnsignedValue()) : shown);
            }
        } catch (Exception ignored) {
            // undecodable value: row without it
        }
    }

    static JsonObject blockRow(MemoryBlock b) {
        return Json.obj("name", b.getName(), "start", b.getStart(), "end", b.getEnd(), "size", b.getSize(),
            "perms", perms(b), "volatile", b.isVolatile() ? true : null);
    }

    /** `r-x` style permissions. */
    static String perms(MemoryBlock b) {
        return (b.isRead() ? "r" : "-") + (b.isWrite() ? "w" : "-") + (b.isExecute() ? "x" : "-");
    }

    private static JsonObject addrInfo(Req r) throws Exception {
        Set<Address> exports = SymbolCmds.exported(r.p, r.m);
        String[] targets = r.strs("targets");
        if (targets == null || targets.length == 0) throw Err.badArgs("targets required");
        JsonArray rows = new JsonArray();
        for (String t : targets) {
            r.checkCancelled();
            try {
                Address at = r.addrOf(t);
                JsonObject row = addrRow(r.p, at, exports);
                // but one the program refers to, as to a device's register
                if (at.isLoadedMemoryAddress() && !r.p.getMemory().contains(at) && !row.has("symbol") && !row.has("refs_to")) {
                    row = addrRow(r.p, r.inMemory(at), exports);
                }
                rows.add(row);
            } catch (Err e) {
                if (targets.length == 1) throw e;
                rows.add(e.row("input", t));
            }
        }
        return Json.rows(rows);
    }

    /** Everything about one address: loc (nearest meaningful symbol +
     *  offset), block/offsets/permissions, the labels at it, the containing
     *  function, the instruction or data item covering it (with the
     *  component path and value at the address), and refs to it. An undefined
     *  pointer-sized slot that holds a mapped address gets `points_to` — a
     *  vtable slot reads the same defined or not. */
    private static JsonObject addrRow(Program p, Address at, Set<Address> exports) {
        Memory mem = p.getMemory();
        JsonObject r = Json.obj("address", at, "loc", Names.locOf(p, at));
        MemoryBlock b = mem.getBlock(at);
        if (b != null) {
            Json.putAll(r, "block", b.getName(), "block_offset", Bytes.hex(at.subtract(b.getStart())));
            Json.put(r, "perms", perms(b));
            try {
                AddressSourceInfo si = mem.getAddressSourceInfo(at);
                if (si != null && si.getFileOffset() >= 0) Json.put(r, "file_offset", Bytes.hex(si.getFileOffset()));
            } catch (Exception ignored) {}
        }
        Names.putSlot(p, at, r);
        SymbolTable st = p.getSymbolTable();
        Symbol prim = st.getPrimarySymbol(at);
        if (prim != null) {
            Json.put(r, "symbol", Names.qn(prim));
            SymbolCmds.facts(r, prim, exports);
        }
        Names.putLabels(r, st.getSymbols(at));
        Function f = Prog.containing(p, at);
        if (f != null) Json.putAll(r, "function", Names.qn(f), "function_offset", Bytes.hex(at.subtract(f.getEntryPoint())));
        Listing l = p.getListing();
        Instruction ins = l.getInstructionContaining(at);
        if (ins != null) {
            Json.put(r, "code", CodeUnitFormat.DEFAULT.getRepresentationString(ins));
            if (!ins.getMinAddress().equals(at)) Json.put(r, "code_address", ins.getMinAddress());
        }
        Data d = ins == null ? l.getDefinedDataContaining(at) : null;
        if (d != null) {
            Json.putAll(r, "data", d.getDataType().getDisplayName(), "data_address", d.getMinAddress());
            Data leaf = d.getPrimitiveAt((int) at.subtract(d.getMinAddress()));
            if (leaf != null) {
                if (leaf.getParent() != null) Json.put(r, "data_path", leaf.getComponentPathName());
                if (!leaf.getMinAddress().equals(at)) Json.put(r, "value_address", leaf.getMinAddress());
                putValue(p, leaf, r);
            }
        } else if (ins == null && b != null && b.isInitialized()) {
            int w = p.getDefaultPointerSize();
            byte[] buf = new byte[w];
            try {
                if (mem.getBytes(at, buf) == w) {
                    Address t = at.getAddressSpace().getAddress(Bytes.rd(buf, 0, w, p.getLanguage().isBigEndian()));
                    if (mem.contains(t)) Json.putAll(r, "points_to", t, "target", Names.pointerTarget(p, at, t));
                }
            } catch (Exception ignored) {
                // not an address
            }
        }
        int refs = 0;
        for (Reference ref : p.getReferenceManager().getReferencesTo(at)) if (!Prog.fromMetadata(p, ref)) refs++;
        if (refs > 0) r.addProperty("refs_to", refs);
        return r;
    }
}
