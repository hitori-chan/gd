package bridge.cmd;

import java.util.Arrays;
import java.util.List;
import java.util.Locale;

import com.google.gson.JsonArray;
import com.google.gson.JsonObject;

import bridge.Err;
import bridge.Json;
import bridge.Registry;
import bridge.Req;
import bridge.program.Bytes;
import bridge.program.Fields;
import bridge.program.InputFile;
import bridge.program.Layout;
import bridge.program.Names;

import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.MemoryBlock;

/** Memory: its blocks, and what is at an address as bytes, values or the
 *  fields of a type. */
public final class MemCmds {
    private MemCmds() {}

    private static final int MAX = 16 << 20;
    private static final List<String> SCALARS =
        List.of("u8", "u16", "u32", "u64", "i8", "i16", "i32", "i64", "f32", "f64", "ptr");

    public static void register(Registry r) {
        r.prog("memory_map", "List memory blocks", MemCmds::map);
        r.prog("memory_read", "Read memory: raw bytes, or `as` a type (u8..u64|i8..i64|f32|f64|ptr, C, a layout)", MemCmds::read);
    }

    private static JsonObject map(Req r) {
        JsonArray rows = new JsonArray();
        for (MemoryBlock b : r.p.getMemory().getBlocks()) {
            JsonObject row = ListingCmds.blockRow(b);
            long at = InputFile.offset(r.p, b.getStart());
            rows.add(Json.put(row, "file_offset", at < 0 ? null : Bytes.hex(at)));
        }
        return Json.rows(rows);
    }

    /** The address read: `address`, or the one `file_offset` is loaded at. */
    private static Address at(Req r) {
        String off = r.opt("file_offset");
        return off == null ? r.memAddr("address") : InputFile.address(r, Long.parseLong(off));
    }

    private static JsonObject read(Req r) throws Exception {
        String as = r.opt("as");
        if (as != null) return typed(r, as.strip());
        int size = r.integer("size", 16);
        if (size < 1 || size > MAX) throw Err.badArgs("size must be 1..16 MiB");
        Address addr = at(r);
        byte[] buf = bytes(r, addr, size);
        StringBuilder asc = new StringBuilder();
        for (byte b : buf) asc.append(b >= 32 && b < 127 ? (char) b : '.');
        JsonObject d = Json.obj("address", addr, "size", buf.length, "hex", Bytes.toHex(buf), "ascii", asc.toString());
        if (buf.length < size) r.notes.add(buf.length + " of " + size + " bytes: they end at " + addr.add(buf.length - 1));
        return d;
    }

    /** Up to `n` bytes at `at`, fewer where they end; at least one. `file_bytes`:
     *  the input file's. */
    private static byte[] bytes(Req r, Address at, int n) throws Exception {
        if (r.bool("file_bytes", false)) return InputFile.bytes(r, at, n);
        byte[] buf = new byte[n];
        int got;
        try {
            got = r.p.getMemory().getBytes(at, buf, 0, n);
        } catch (Exception e) {
            throw Err.badArgs("read failed: " + e.getMessage());
        }
        if (got <= 0) throw Err.badArgs("read failed: no initialized bytes at " + at);
        return got == n ? buf : Arrays.copyOf(buf, got);
    }

    /** `as`: values of a scalar type, or the fields of any other. */
    private static JsonObject typed(Req r, String as) throws Exception {
        String base = Layout.element(as), scalar = base.toLowerCase(Locale.ROOT);
        if (!SCALARS.contains(scalar) || Layout.dims(as).length > 1) return fields(r, as);
        int w = switch (scalar) {
            case "ptr" -> r.p.getDefaultPointerSize();
            default -> Integer.parseInt(scalar.substring(1)) / 8;
        };
        int[] dims = Layout.dims(as);
        int n = count(r, as, dims.length == 0 ? 0 : dims[0], w, MAX / w);
        Address addr = at(r);
        byte[] buf = bytes(r, addr, n * w);
        if (buf.length < w) throw Err.badArgs("read failed: " + buf.length + " of " + w + " bytes at " + addr);
        return scalars(r, scalar, addr, buf, n, w);
    }

    /** How many values to read: `T[N]`'s, -n's, what SIZE holds, or 1. */
    private static int count(Req r, String as, int said, int width, int max) {
        Integer count = r.integerOrNull("count"), size = r.integerOrNull("size");
        if (count != null && size != null) throw Err.badArgs("SIZE (bytes) or -n N (values), not both");
        if (said > 0 && (count != null || size != null)) {
            throw Err.badArgs("--as " + as + " says how many already: drop " + (count != null ? "-n" : "SIZE"));
        }
        int n = said > 0 ? said : count != null ? count : size != null ? Math.max(1, size / width) : 1;
        if (n < 1 || n > max) throw Err.badArgs(n + " values: 1.." + max + " at a time");
        return n;
    }

    /** `n` values of a scalar type `as` in the program's byte order.
     *  Unsigned → hex `value` plus `dec`; signed/float → numeric `value`;
     *  ptr → `value` as an address plus `target` (the pointee's location,
     *  name+offset) when it is mapped. */
    private static JsonObject scalars(Req r, String as, Address addr, byte[] buf, int n, int w) throws Exception {
        Program p = r.p;
        boolean big = p.getLanguage().isBigEndian();
        JsonArray rows = new JsonArray();
        for (int off = 0; off + w <= buf.length; off += w) {
            if ((off & 0xfff) == 0) r.checkCancelled();
            long raw = Bytes.rd(buf, off, w, big);
            JsonObject row = Json.obj("address", addr.add(off), "offset", Bytes.hex(off));
            switch (as.charAt(0)) {
                case 'i' -> Json.put(row, "value", (raw << (64 - 8 * w)) >> (64 - 8 * w));
                case 'f' -> Fields.number(row, w == 4 ? Float.intBitsToFloat((int) raw) : Double.longBitsToDouble(raw), w);
                case 'u' -> Json.putAll(row, "value", Bytes.hex(raw), "dec", Long.toUnsignedString(raw));
                default -> {
                    Address t = null;
                    try {
                        t = addr.getAddressSpace().getAddress(raw);
                    } catch (Exception ignored) {
                        // not an address in this space
                    }
                    Json.put(row, "value", t != null ? t.toString() : Bytes.hex(raw));
                    if (t != null && p.getMemory().contains(t)) Json.put(row, "target", Names.pointerTarget(p, addr.add(off), t));
                    Names.putSlot(p, addr.add(off), row);
                }
            }
            rows.add(row);
        }
        if (rows.size() < n) r.notes.add(rows.size() + " of " + n + " values: the bytes end at " + addr.add(buf.length - 1));
        return Json.put(Json.rows(rows), "as", as);
    }

    /** Values of a program's type or of a layout given inline, by field. */
    private static JsonObject fields(Req r, String as) throws Exception {
        try (Layout t = Layout.of(r.p, as)) {
            int w = t.type.getAlignedLength(), size = t.type.getLength();
            int n = count(r, as, t.count, w, Math.min(MAX / w, 1 << 16));
            Address addr = at(r);
            byte[] buf = bytes(r, addr, (n - 1) * w + size);
            JsonObject d = new Fields(r, addr, buf).read(t.type, n, w);
            return Json.put(d, "as", as);
        }
    }
}
