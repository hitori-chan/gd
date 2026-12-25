package bridge.cmd;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashSet;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;
import java.util.TreeMap;
import java.util.function.Predicate;

import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;

import bridge.Err;
import bridge.Json;
import bridge.Registry;
import bridge.Req;
import bridge.program.Constants;
import bridge.program.Names;
import bridge.program.Prog;
import bridge.program.Scan;

import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Program;

/** `find const`: where code and data hold a constant. */
public final class ConstCmds {
    private ConstCmds() {}

    private static final Set<String> KINDS =
        new LinkedHashSet<>(List.of("operand", "displacement", "built", "address", "case", "data"));

    public static void register(Registry r) {
        r.prog("find_constant", "Find constants: values=[{value,half,near}] of size bytes, in the kinds of place asked", ConstCmds::constant);
    }

    /** One value looked for: `half` of a 64-bit one (`low`, `high`; else
     *  null), counted only `near` the others when it is everywhere. */
    private record Value(long value, String half, boolean near) {}

    /** Each value's uses. In code (Constants): `kind` `operand`,
     *  `displacement`, `built` in a `register`, `address`, or a switch's
     *  `case` at its jump, `to` the case's code. In data: its bytes in the
     *  program's byte order, where a value of that size is aligned or data
     *  is defined, with the references into each hit (ARM's literal pools).
     *  Bytes inside instructions are not matched: an immediate's encoding
     *  is not its value on every architecture. */
    private static JsonObject constant(Req r) throws Exception {
        int size = r.integer("size", 4), limit = r.limit(1000);
        if (size != 1 && size != 2 && size != 4 && size != 8) throw Err.badArgs("size must be 1, 2, 4 or 8");
        List<Value> values = values(r, size);
        Set<String> kinds = new HashSet<>(KINDS);
        String[] only = r.strs("kinds");
        if (only != null) {
            kinds.retainAll(Arrays.asList(only));
            if (kinds.isEmpty()) r.notes.add("no row has kind " + String.join(" or ", only) + ": they are " + String.join(", ", KINDS));
        }
        TreeMap<Address, JsonObject> hits = new TreeMap<>();
        boolean[] more = {false};
        Places places = new Places();
        for (Value v : values) {
            if (!v.near) search(r, v, size, kinds, limit, more, hits, places, values.stream().anyMatch(Value::near));
        }
        for (Value v : values) {
            if (v.near) search(r, v, size, kinds, limit, more, hits, places, false);
        }
        JsonArray rows = new JsonArray();
        for (JsonObject row : hits.values()) {
            if (rows.size() >= limit) {
                more[0] = true;
                break;
            }
            rows.add(row);
        }
        return SearchCmds.truncated(rows, more[0]);
    }

    private static List<Value> values(Req r, int size) throws Err {
        List<Value> out = new ArrayList<>();
        JsonElement said = r.a.get("values");
        if (said == null || !said.isJsonArray()) throw Err.badArgs("values required");
        for (JsonElement e : said.getAsJsonArray()) {
            JsonObject o = e.getAsJsonObject();
            String s = o.get("value").getAsString().trim();
            long v;
            try {
                v = s.startsWith("0x") || s.startsWith("0X") ? Long.parseUnsignedLong(s.substring(2), 16) : Long.parseLong(s);
            } catch (NumberFormatException bad) {
                throw Err.badArgs("bad value: " + s);
            }
            long lim = size < 8 ? 1L << (8 * size) : 0;
            if (size < 8 && (v >= lim || v < -(lim >> 1))) throw Err.badArgs("value " + s + " does not fit in " + size + " bytes");
            out.add(new Value(v, o.has("half") ? o.get("half").getAsString() : null, o.has("near") && o.get("near").getAsBoolean()));
        }
        return out;
    }

    /** Where the values that count anywhere are: the functions using them,
     *  and their addresses in data. */
    private static final class Places {
        final Set<Address> functions = new HashSet<>(), data = new HashSet<>();
    }

    /** `v`'s uses into `hits`, `limit` in code and as many in data.
     *  `places`: what a `near` value is held to, and what another adds to
     *  when one follows (`noted`: past the limit too, and in every kind of
     *  place). */
    private static void search(Req r, Value v, int size, Set<String> kinds, int limit, boolean[] more,
            TreeMap<Address, JsonObject> hits, Places places, boolean noted) throws Exception {
        Program p = r.p;
        Constants.Want w = new Constants.Want(v.value, size);
        Set<String> look = noted ? KINDS : kinds;
        int[] n = {0};
        Predicate<Address> nearby = at -> {
            Function f = v.near || noted ? p.getFunctionManager().getFunctionContaining(at) : null;
            if (noted && f != null) places.functions.add(f.getEntryPoint());
            return !v.near || (f != null && places.functions.contains(f.getEntryPoint()));
        };
        if (look.contains("case")) {
            for (Constants.Case c : Constants.cases(p, w)) {
                if (!nearby.test(c.jump()) || !kinds.contains("case")) continue;
                hits.putIfAbsent(c.jump(), row(p, c.jump(), "case", v.half, null, c.to()));
            }
        }
        Constants.find(p, w, look, r.m, h -> {
            Address at = h.in().getMinAddress();
            if (!nearby.test(at) || !kinds.contains(h.kind())) return true;
            if (n[0]++ >= limit) {
                more[0] = true;
                return noted;
            }
            JsonObject row = row(p, at, h.kind(), v.half, h.register(), null);
            // a constant in two instructions: both
            if (h.first() != null) row.addProperty("text", h.first() + "; " + row.get("text").getAsString());
            hits.putIfAbsent(at, row);
            return true;
        });
        if (!look.contains("data")) return;
        byte[] needle = new byte[size]; // in the program's byte order
        boolean be = p.getLanguage().isBigEndian(), refs = r.bool("refs", true);
        for (int i = 0; i < size; i++) needle[be ? size - 1 - i : i] = (byte) (v.value >>> (8 * i));
        int step = Math.min(size, 4);
        int[] found = {0};
        boolean[] unaligned = {false};
        Scan.run(p, List.of(Scan.Pattern.exact(needle)), r.m, (which, at) -> {
            if (p.getListing().getInstructionContaining(at) != null) return true;
            if (at.getOffset() % step != 0 && p.getListing().getDefinedDataAt(at) == null) {
                unaligned[0] |= !v.near;
                return true;
            }
            if (noted) places.data.add(at);
            if (v.near && !beside(places.data, at)) return true;
            if (!kinds.contains("data")) return true;
            if (found[0]++ >= limit) {
                more[0] = true;
                return noted;
            }
            JsonObject row = row(p, at, "data", v.half, null, null);
            JsonArray into = refs ? XrefCmds.refsInto(p, at, size, 5, r.m) : new JsonArray();
            if (!into.isEmpty()) row.add("refs", into);
            hits.putIfAbsent(at, row);
            return true;
        });
        String note = "its bytes at unaligned addresses in data are left out (`gd find bytes` finds bytes anywhere)";
        if (unaligned[0] && kinds.contains("data") && !r.notes.contains(note)) r.notes.add(note);
    }

    /** One of `data` is the word before or after `at`. */
    private static boolean beside(Set<Address> data, Address at) {
        for (int off : new int[] {-4, 4}) {
            Address a = at.addWrap(off);
            if (data.contains(a)) return true;
        }
        return false;
    }

    private static JsonObject row(Program p, Address at, String kind, String half, String register, Address to) {
        Instruction in = kind.equals("data") ? null : p.getListing().getInstructionAt(at);
        return Json.obj("address", at, "function", Prog.fnName(p, at), "loc", Names.locOf(p, at), "kind", kind, "half", half,
            "register", register, "to", to, "text", in == null ? null : in.toString());
    }
}
