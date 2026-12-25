package bridge.cmd;

import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.Charset;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;

import bridge.Err;
import bridge.Json;
import bridge.Registry;
import bridge.Req;
import bridge.program.Bytes;
import bridge.program.Names;
import bridge.program.Prog;
import bridge.program.Scan;

import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.listing.Data;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.MemoryBlock;

/** What is found in a program's bytes (Scan): patterns, and text. */
public final class SearchCmds {
    private SearchCmds() {}

    public static void register(Registry r) {
        r.prog("find_bytes", "Search memory for byte patterns: patterns=[{value,mask}] in hex; code=PROCESSOR: its whole instructions", SearchCmds::bytes);
        r.prog("find_string", "Find strings containing a value, and that text in raw memory", SearchCmds::string);
    }

    static JsonObject truncated(JsonArray rows, boolean truncated) {
        JsonObject d = Json.rows(rows);
        if (truncated) d.addProperty("truncated", true);
        return d;
    }

    /** Where `patterns` match; rows carry the bytes found. `code`: only
     *  where one is a whole instruction, with its `text`, of a program for
     *  that processor. */
    private static JsonObject bytes(Req r) throws Exception {
        Program p = r.p;
        List<Scan.Pattern> patterns = new ArrayList<>();
        JsonElement said = r.a.get("patterns");
        if (said == null || !said.isJsonArray()) throw Err.badArgs("patterns required");
        for (JsonElement e : said.getAsJsonArray()) {
            JsonObject o = e.getAsJsonObject();
            byte[] value = Bytes.fromHex(o.get("value").getAsString()), mask = Bytes.fromHex(o.get("mask").getAsString());
            if (value.length == 0 || value.length != mask.length) throw Err.badArgs("a pattern: value and mask of one length");
            for (int i = 0; i < value.length; i++) value[i] &= mask[i];
            patterns.add(new Scan.Pattern(value, mask));
        }
        String code = r.opt("code");
        if (code != null && !code.equals(p.getLanguage().getProcessor().toString())) {
            throw Err.badArgs("this reads " + code + " instructions; " + p.getName() + " is " + p.getLanguageID())
                .hint("`gd find insn` searches the text of any");
        }
        int limit = r.limit(1000);
        JsonArray rows = new JsonArray();
        boolean[] more = {false};
        Scan.run(p, patterns, r.m, (which, at) -> {
            Instruction in = code == null ? null : p.getListing().getInstructionAt(at);
            if (code != null && (in == null || in.getLength() != patterns.get(which).length())) return true;
            if (rows.size() >= limit) {
                more[0] = true;
                return false;
            }
            byte[] found = new byte[patterns.get(which).length()];
            p.getMemory().getBytes(at, found);
            rows.add(Json.obj("address", at, "bytes", Bytes.toHex(found), "function", Prog.fnName(p, at), "loc", Names.locOf(p, at),
                "text", in == null ? null : in.toString()));
            return true;
        });
        return truncated(rows, more[0]);
    }

    // ── text ───────────────────────────────────────────────────────────────

    /** Text of `unit` bytes a letter, in the program's byte order. */
    private record Encoding(String name, int unit, Charset charset) {}

    private static List<Encoding> encodings(boolean big) {
        return List.of(new Encoding(null, 1, StandardCharsets.UTF_8),
            new Encoding("utf-16", 2, big ? StandardCharsets.UTF_16BE : StandardCharsets.UTF_16LE),
            new Encoding("utf-32", 4, Charset.forName(big ? "UTF-32BE" : "UTF-32LE")));
    }

    /** The defined strings holding the text, then the text in raw memory
     *  outside them (never defined, or defined at the wrong start): in 8
     *  bits, UTF-16 and UTF-32, any case. */
    private static JsonObject string(Req r) throws Exception {
        Program p = r.p;
        String text = r.str("pattern"), low = text.toLowerCase(Locale.ROOT);
        if (text.isEmpty()) throw Err.badArgs("no text to look for");
        int limit = r.limit(1000);
        JsonArray rows = new JsonArray();
        AddressSet covered = new AddressSet();
        for (Data d : p.getListing().getDefinedData(true)) {
            r.checkCancelled();
            String v = Prog.stringDataValue(d);
            if (v != null && v.toLowerCase(Locale.ROOT).contains(low)) {
                rows.add(Json.obj("address", d.getMinAddress(), "value", v, "size", d.getLength(), "encoding", ListingCmds.encoding(d)));
                covered.add(d.getMinAddress(), d.getMaxAddress());
            }
        }
        List<Encoding> all = encodings(p.getLanguage().isBigEndian());
        // One letter in a wide encoding is any 8-bit string that ends (or
        // starts) with it.
        List<Encoding> as = text.codePointCount(0, text.length()) == 1 ? all.subList(0, 1) : all;
        boolean[] more = {rows.size() > limit};
        if (!more[0]) {
            Scan.run(p, as.stream().map(e -> anyCase(text, e.charset)).toList(), r.m, (which, at) -> {
                if (covered.contains(at)) return true;
                Encoding e = as.get(which);
                Run run = run(p, at, anyCase(text, e.charset).length(), e);
                if (run == null || !run.text.toLowerCase(Locale.ROOT).contains(low)) return true;
                if (rows.size() >= limit) {
                    more[0] = true;
                    return false;
                }
                rows.add(Json.obj("address", run.at, "value", run.text, "size", run.size, "encoding", e.name, "undefined", true));
                covered.add(run.at, run.at.add(run.size - 1));
                return true;
            });
        }
        while (rows.size() > limit) rows.remove(rows.size() - 1);
        if (r.bool("refs", false)) {
            for (JsonElement e : rows) {
                r.checkCancelled();
                JsonObject row = e.getAsJsonObject();
                Address lo = p.getAddressFactory().getAddress(row.get("address").getAsString());
                JsonArray refs = lo == null ? new JsonArray() : XrefCmds.refsInto(p, lo, Math.max(1, row.get("size").getAsInt()), 16, r.m);
                if (!refs.isEmpty()) row.add("refs", refs);
            }
        }
        return truncated(rows, more[0]);
    }

    /** `text` in any case: the bits its cases differ in are left out of the
     *  mask, so a match is still to be read. */
    private static Scan.Pattern anyCase(String text, Charset cs) {
        var value = new java.io.ByteArrayOutputStream();
        var mask = new java.io.ByteArrayOutputStream();
        text.codePoints().forEach(c -> {
            byte[] said = Character.toString(c).getBytes(cs);
            byte[] a = Character.toString(Character.toLowerCase(c)).getBytes(cs), b = Character.toString(Character.toUpperCase(c)).getBytes(cs);
            for (int i = 0; i < said.length; i++) {
                int same = a.length == said.length && b.length == said.length ? ~(a[i] ^ b[i]) & ~(a[i] ^ said[i]) : 0xff;
                mask.write(same);
                value.write(said[i] & same);
            }
        });
        return new Scan.Pattern(value.toByteArray(), mask.toByteArray());
    }

    private record Run(Address at, int size, String text) {}

    /** The text around the `len` bytes at `hit`: up to 256 letters before,
     *  1024 in all; null when those bytes are none. 8-bit text runs over
     *  other than ASCII only where all of it is UTF-8. */
    private static Run run(Program p, Address hit, int len, Encoding e) throws Exception {
        MemoryBlock b = p.getMemory().getBlock(hit);
        int before = (int) Math.min(256L * e.unit, hit.subtract(b.getStart()));
        byte[] w = new byte[(int) Math.min(before + Math.max(len, 1024L * e.unit), before + b.getEnd().subtract(hit) + 1)];
        int got = p.getMemory().getBytes(hit.subtract(before), w);
        if (got < before + len) return null;
        for (boolean ascii : e.unit == 1 ? new boolean[] {false, true} : new boolean[] {false}) {
            int lo = before, hi = before + len;
            while (lo - e.unit >= 0 && letter(w, lo - e.unit, e, ascii)) lo -= e.unit;
            while (hi + e.unit <= got && hi - lo < 1024 * e.unit && letter(w, hi, e, ascii)) hi += e.unit;
            try {
                String s = e.charset.newDecoder().decode(ByteBuffer.wrap(w, lo, hi - lo)).toString();
                return new Run(hit.subtract(before - lo), hi - lo, s);
            } catch (CharacterCodingException bad) {
                // not all UTF-8: its ASCII, then
            }
        }
        return null;
    }

    private static boolean letter(byte[] b, int at, Encoding e, boolean ascii) {
        if (e.unit == 1) return Bytes.printable(b[at]) || !ascii && b[at] < 0;
        long c = Bytes.rd(b, at, e.unit, e.charset.name().endsWith("BE"));
        return c == '\t' || c >= ' ' && c <= Character.MAX_CODE_POINT && Character.isDefined((int) c)
            && !Character.isISOControl((int) c) && !(c >= Character.MIN_SURROGATE && c <= Character.MAX_SURROGATE);
    }
}
