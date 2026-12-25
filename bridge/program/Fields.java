package bridge.program;

import java.math.BigInteger;
import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.Charset;
import java.nio.charset.StandardCharsets;
import java.util.*;

import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;

import bridge.Json;
import bridge.Req;

import ghidra.pcode.floatformat.BigFloat;
import ghidra.program.model.address.Address;
import ghidra.program.model.data.*;
import ghidra.program.model.data.Enum;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.ByteMemBufferImpl;
import ghidra.program.model.scalar.Scalar;

/** Bytes read as a type says: one value field by field, each by its path
 *  (`hdr.size`, `ring[2].head`), or a table one row per record. */
public final class Fields {
    /** Fields of one value; past them it is cut, with a note. */
    private static final int MAX_FIELDS = 4096;
    /** Bytes of the text a `char *` points at. */
    private static final int MAX_TEXT = 4096;

    /** A field with a value of its own: `value` holds the row's `value`,
     *  `dec`, `target`, `text` or `bytes`. */
    private record Leaf(int offset, String path, DataType type, JsonObject value) {}

    private final Req r;
    private final Program p;
    private final Address base;
    private final byte[] bytes;
    private final boolean big;
    private final Set<String> pointers = new LinkedHashSet<>();
    private boolean cut;
    /** The same, of the record being read. */
    private boolean full;

    /** `bytes` as they are at `base`. */
    public Fields(Req r, Address base, byte[] bytes) {
        this.r = r;
        this.p = r.p;
        this.base = base;
        this.bytes = bytes;
        this.big = p.getLanguage().isBigEndian();
    }

    /** `n` values of `t`, `stride` bytes apart: `address`, `offset`, `field`
     *  and `type` with each value, or for a table `index`, `address` and
     *  each field by its path. `pointers`: the fields that are ones. */
    public JsonObject read(DataType t, int n, int stride) throws Exception {
        boolean table = n > 1 && (plain(t) instanceof Composite || plain(t) instanceof Array a && spread(plain(a.getDataType())));
        JsonArray rows = new JsonArray();
        int got = 0;
        for (int i = 0; i < n && (i + 1L) * stride - (stride - t.getLength()) <= bytes.length || i == 0; i++, got++) {
            r.checkCancelled();
            int at = i * stride;
            List<Leaf> leaves = new ArrayList<>();
            full = false;
            walk(t, at, t.getLength(), "", leaves);
            if (table) {
                rows.add(record(i, at, leaves));
                continue;
            }
            for (Leaf l : leaves) {
                boolean whole = l.path.isEmpty();
                JsonObject row = Json.obj("address", base.add(l.offset), "offset", Bytes.hex(l.offset));
                if (!whole) Json.putAll(row, "field", l.path, "type", l.type.getDisplayName());
                rows.add(Json.merge(row, l.value));
            }
        }
        if (cut) r.notes.add("a value has over " + MAX_FIELDS + " fields: the first " + MAX_FIELDS + " are shown");
        String end = "the bytes end at " + base.add(bytes.length - 1);
        if (got < n) r.notes.add(got + " of " + n + (table ? " records: " : " values: ") + end);
        else if (bytes.length < t.getLength()) r.notes.add("the first " + bytes.length + " of its " + t.getLength() + " bytes: " + end);
        JsonArray ptrs = new JsonArray();
        pointers.forEach(ptrs::add);
        return Json.put(Json.rows(rows), "pointers", ptrs);
    }

    /** One record's row: text, what a pointer points at, or the value; a
     *  null pointer says nothing. */
    private JsonObject record(int index, int at, List<Leaf> leaves) {
        JsonObject row = Json.obj("index", index, "address", base.add(at));
        for (Leaf l : leaves) {
            JsonElement v = null;
            for (String k : new String[] {"text", "target", "value", "bytes"}) if (v == null) v = l.value.get(k);
            if (v == null || plain(l.type) instanceof Pointer && zero(l.offset, l.type.getLength())) continue;
            String key = l.path.equals("index") || l.path.equals("address") ? "_" + l.path : l.path;
            row.add(key, v);
        }
        return row;
    }

    private boolean zero(int off, int len) {
        for (int i = off; i < off + len; i++) if (bytes[i] != 0) return false;
        return true;
    }

    /** `t` without the typedefs around it. */
    static DataType plain(DataType t) {
        return t instanceof TypeDef d ? d.getBaseDataType() : t;
    }

    /** The bytes of one letter when `t` is a character type, else 0. */
    static int unit(DataType t) {
        t = plain(t);
        return t instanceof CharDataType || t instanceof WideCharDataType || t instanceof WideChar16DataType
            || t instanceof WideChar32DataType ? t.getLength() : 0;
    }

    /** An array's elements are fields of their own. */
    private static boolean spread(DataType element) {
        return element instanceof Composite || element instanceof Array || element instanceof Pointer;
    }

    private void walk(DataType t, int off, int size, String path, List<Leaf> out) {
        DataType d = plain(t);
        if (d instanceof Composite c) {
            for (DataTypeComponent m : c.getDefinedComponents()) {
                if (m.getLength() == 0) continue; // a flexible array, `int :0`
                String name = m.getFieldName();
                boolean inside = name == null && plain(m.getDataType()) instanceof Composite; // its members are this one's
                if (name == null) name = m.getDefaultFieldName();
                walk(m.getDataType(), off + m.getOffset(), m.getLength(), inside ? path : path.isEmpty() ? name : path + "." + name, out);
            }
            return;
        }
        if (d instanceof Array a && spread(plain(a.getDataType()))) {
            int w = a.getElementLength();
            for (int i = 0; i < a.getNumElements() && !full; i++) walk(a.getDataType(), off + i * w, w, path + "[" + i + "]", out);
            return;
        }
        if (out.size() == MAX_FIELDS) cut = full = true;
        if (full || off + size > bytes.length) return;
        if (d instanceof Pointer) pointers.add(path);
        out.add(new Leaf(off, path, t, d instanceof Array a ? array(a, off) : value(t, d, off, size)));
    }

    /** An array of scalars in one field: text, `bytes` or the values. */
    private JsonObject array(Array a, int off) {
        DataType e = a.getDataType(), d = plain(e);
        int n = a.getNumElements(), w = a.getElementLength(), unit = unit(e);
        if (unit > 0) {
            String s = text(bytes, off, n * w, unit, big);
            if (s != null) return Json.obj("value", s.isEmpty() ? null : s);
        }
        boolean raw = d instanceof AbstractIntegerDataType i && !i.isSigned() && !(d instanceof BooleanDataType);
        if (w == 1 && (unit > 0 || raw || d instanceof Undefined || d == DataType.DEFAULT)) {
            return Json.obj("bytes", Bytes.toHex(Arrays.copyOfRange(bytes, off, off + n)));
        }
        JsonArray all = new JsonArray();
        for (int i = 0; i < n; i++) {
            JsonObject v = value(e, d, off + i * w, e.getLength());
            all.add(v.has("text") ? v.get("text") : v.get("value"));
        }
        return Json.obj("value", all);
    }

    private JsonObject value(DataType t, DataType d, int off, int size) {
        Address at = base.add(off);
        var mem = new ByteMemBufferImpl(p.getMemory(), at, Arrays.copyOfRange(bytes, off, off + size), big);
        Object v;
        try {
            v = t.getValue(mem, t.getDefaultSettings(), size);
        } catch (Exception e) {
            v = null; // not a value of its type
        }
        JsonObject o = new JsonObject();
        DataType in = d instanceof BitFieldDataType b ? plain(b.getBaseDataType()) : d;
        switch (v) {
            case Address a -> pointer((Pointer) (d instanceof Pointer ? d : null), at, a, o);
            case Scalar s when in instanceof Enum e -> Json.putAll(o, "value", Bytes.hex(s.getUnsignedValue()), "text", member(e, s));
            case Scalar s when s.isSigned() && !(d instanceof Undefined) && d != DataType.DEFAULT -> Json.put(o, "value", s.getSignedValue());
            case Scalar s -> Json.putAll(o, "value", Bytes.hex(s.getUnsignedValue()), "dec", Long.toUnsignedString(s.getUnsignedValue()));
            case Character c -> Json.putAll(o, "value", Bytes.hex(c), "text", c < ' ' || Character.isISOControl(c) || c > 0x7e && size == 1 ? null : c);
            case Boolean b -> Json.put(o, "value", b);
            case BigInteger n -> Json.put(o, "value", n.signum() < 0 ? n.toString() : "0x" + n.toString(16));
            case BigFloat f -> number(o, size == 4 ? Float.intBitsToFloat((int) Bytes.rd(bytes, off, 4, big))
                : size == 8 ? Double.longBitsToDouble(Bytes.rd(bytes, off, 8, big)) : Double.parseDouble(f.toString()), size);
            case null -> Json.put(o, "bytes", Bytes.toHex(Arrays.copyOfRange(bytes, off, off + size)));
            default -> Json.put(o, "value", v);
        }
        return o;
    }

    /** A float's `value`, as short as it reads back; JSON has no NaN or
     *  infinity, so those are text. */
    public static void number(JsonObject o, double v, int size) {
        if (Double.isFinite(v)) Json.put(o, "value", size == 4 ? (Number) (float) v : v);
        else Json.put(o, "value", String.valueOf(v));
    }

    /** `value` (where it points), `target` (that place's name) and, of a
     *  `char *`, `text`. */
    private void pointer(Pointer t, Address slot, Address to, JsonObject o) {
        Json.put(o, "value", to);
        if (!p.getMemory().contains(to)) return;
        Json.put(o, "target", Names.pointerTarget(p, slot, to));
        DataType d = t == null ? null : t.getDataType();
        int unit = d == null ? 0 : unit(d);
        if (unit == 0) return;
        byte[] b = new byte[MAX_TEXT];
        int n;
        try {
            n = p.getMemory().getBytes(to, b);
        } catch (Exception e) {
            return; // no bytes there
        }
        String s = text(b, 0, n, unit, big);
        if (s != null && !s.isEmpty()) Json.put(o, "text", s);
    }

    /** An enum value's name, or the names of its bits (`A | B`). */
    private static String member(Enum e, Scalar s) {
        String name = e.getName(s.getSignedValue());
        if (name == null) name = e.getName(s.getUnsignedValue());
        if (name != null) return name;
        String bits = e.getRepresentation(BigInteger.valueOf(s.getUnsignedValue()), null, 0);
        return bits != null && Arrays.stream(bits.split(" \\| ")).anyMatch(b -> e.contains(b)) ? bits : null;
    }

    /** The text at `off`, up to its NUL or `len` bytes, `unit` bytes a
     *  letter; null when it is none. */
    static String text(byte[] b, int off, int len, int unit, boolean big) {
        int end = off;
        while (end + unit <= off + len && Bytes.rd(b, end, unit, big) != 0) end += unit;
        Charset cs = switch (unit) {
            case 1 -> StandardCharsets.UTF_8;
            case 2 -> big ? StandardCharsets.UTF_16BE : StandardCharsets.UTF_16LE;
            default -> Charset.forName(big ? "UTF-32BE" : "UTF-32LE");
        };
        try {
            String s = cs.newDecoder().decode(ByteBuffer.wrap(b, off, end - off)).toString();
            return s.chars().allMatch(c -> !Character.isISOControl(c) || c == '\t' || c == '\n' || c == '\r') ? s : null;
        } catch (CharacterCodingException e) {
            return null;
        }
    }
}
