package bridge.cmd;

import java.util.*;

import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;

import bridge.Err;
import bridge.Json;
import bridge.Registry;
import bridge.Req;
import bridge.cxx.Ptrauth;
import bridge.program.Names;
import bridge.program.Prog;
import bridge.program.Resolve;

import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Data;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Program;
import ghidra.program.model.symbol.SourceType;
import ghidra.program.model.symbol.Symbol;

/** Addresses as another build is asked about them (`gd diff addr`, `gd
 *  export --for`): the function or the data each is in here (`places`), and
 *  what is at the ones found there (`placed`). */
public final class PlaceCmds {
    public static void register(Registry r) {
        r.prog("places", "What each of `targets` is in: a function, or data and its symbol", PlaceCmds::places);
        r.prog("placed", "Where each of `places` (an address, or a symbol and an offset) is", PlaceCmds::placed);
    }

    /** Per target: `address`, `loc`; in a function its entry (`function`),
     *  else where the data it is in starts (`item`) and the file's symbol
     *  for it with the offset from there (`symbol`, `offset`). A target
     *  that is none has its `error`. */
    private static JsonObject places(Req r) throws Exception {
        JsonArray rows = new JsonArray();
        for (String t : Objects.requireNonNullElse(r.strs("targets"), new String[0])) {
            r.checkCancelled();
            JsonObject o = new JsonObject();
            rows.add(o);
            Address a;
            try {
                a = Resolve.addr(r.p, t);
                if (!r.p.getMemory().contains(a)) throw Resolve.notInMemory(r.p, a);
            } catch (Err e) {
                o.addProperty("error", e.getMessage());
                continue;
            }
            Json.putAll(o, "address", a, "loc", Names.locOf(r.p, a));
            Function f = Prog.containing(r.p, a);
            if (f != null && !Prog.inExternalBlock(f)) {
                o.addProperty("function", f.getEntryPoint().toString());
                continue;
            }
            Data d = r.p.getListing().getDefinedDataContaining(a);
            Address item = d == null ? a : d.getMinAddress();
            o.addProperty("item", item.toString());
            Symbol s = named(r.p, a, item);
            if (s != null) Json.putAll(o, "symbol", raw(r.p, s), "offset", a.subtract(s.getAddress()));
        }
        return Json.rows(rows);
    }

    /** The file's symbol nearest before `a` in the data that starts at
     *  `item`. */
    private static Symbol named(Program p, Address a, Address item) {
        for (Symbol s : p.getSymbolTable().getSymbolIterator(a, false)) {
            if (s.getAddress().getAddressSpace() != a.getAddressSpace() || s.getAddress().compareTo(item) < 0) return null;
            if (!s.isDynamic() && s.getSource() != SourceType.DEFAULT && s.getSource() != SourceType.ANALYSIS) {
                Symbol first = p.getSymbolTable().getPrimarySymbol(s.getAddress());
                return first == null ? s : first;
            }
        }
        return null;
    }

    private static String raw(Program p, Symbol s) {
        String mangled = Ptrauth.mangledAt(p, s.getAddress());
        return mangled != null ? mangled : Names.qn(s);
    }

    /** Per place: `address` and `loc`, found by its symbol (`by`: name) or
     *  as given; nothing, when it has none here. */
    private static JsonObject placed(Req r) throws Exception {
        JsonArray places = r.a.getAsJsonArray("places");
        if (places == null) throw Err.badArgs("places required");
        JsonArray rows = new JsonArray();
        for (JsonElement e : places) {
            r.checkCancelled();
            JsonObject at = e.getAsJsonObject(), o = new JsonObject();
            rows.add(o);
            Address a = byName(r.p, at);
            boolean named = a != null;
            if (a == null && given(at, "address")) a = Resolve.addr(r.p, at.get("address").getAsString());
            if (a == null || !r.p.getMemory().contains(a)) continue;
            Json.putAll(o, "address", a, "loc", Names.locOf(r.p, a), "by", named ? "name" : null);
        }
        return Json.rows(rows);
    }

    private static boolean given(JsonObject o, String key) {
        return o.has(key) && !o.get(key).isJsonNull();
    }

    /** Where the one symbol of that name is, the offset added. */
    private static Address byName(Program p, JsonObject at) {
        if (!given(at, "symbol")) return null;
        Set<Address> here = new HashSet<>();
        for (Symbol s : Resolve.symbolsNamed(p, at.get("symbol").getAsString())) {
            if (s.getAddress().isMemoryAddress()) here.add(s.getAddress());
        }
        return here.size() == 1 ? here.iterator().next().addWrap(given(at, "offset") ? at.get("offset").getAsLong() : 0) : null;
    }
}
