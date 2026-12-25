package bridge;

import com.google.gson.Gson;
import com.google.gson.GsonBuilder;
import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;

/** JSON building. Rows and replies are Gson trees; null values are dropped on
 *  the wire. */
public final class Json {
    private Json() {}

    static final Gson GSON = new GsonBuilder().disableHtmlEscaping().create();

    /** An object from key/value pairs: String/Number/Boolean/JsonElement,
     *  anything else via toString(). */
    public static JsonObject obj(Object... kv) {
        return putAll(new JsonObject(), kv);
    }

    /** Null takes `k` out, as it would be on the wire, so that `has` says
     *  whether it has a value. */
    public static JsonObject put(JsonObject o, String k, Object v) {
        if (v == null) o.remove(k);
        else if (v instanceof JsonElement e) o.add(k, e);
        else if (v instanceof Number n) o.addProperty(k, n);
        else if (v instanceof Boolean b) o.addProperty(k, b);
        else o.addProperty(k, v.toString());
        return o;
    }

    /** `put` for each key/value pair. */
    public static JsonObject putAll(JsonObject o, Object... kv) {
        for (int i = 0; i < kv.length; i += 2) put(o, (String) kv[i], kv[i + 1]);
        return o;
    }

    /** `b`'s members added to `a` (b wins), returning `a`. */
    public static JsonObject merge(JsonObject a, JsonObject b) {
        b.entrySet().forEach(e -> a.add(e.getKey(), e.getValue()));
        return a;
    }

    /** The list envelope: {rows, count}. */
    public static JsonObject rows(JsonArray rows) {
        return obj("rows", rows, "count", rows.size());
    }

    static JsonObject okResp(long id, JsonObject data) {
        return obj("v", 1, "id", id, "ok", true, "data", data);
    }

    static JsonObject errResp(long id, String code, String msg) {
        return obj("v", 1, "id", id, "ok", false, "err", obj("code", code, "msg", msg));
    }

    /** An Err's reply: its hints as `hints`; `at` and `output` when code of
     *  the user's failed. */
    static JsonObject errResp(long id, Err e) {
        return errResp(id, e, e.getMessage());
    }

    static JsonObject errResp(long id, Err e, String msg) {
        JsonObject err = obj("code", e.code.wire, "msg", msg);
        if (!e.hints.isEmpty()) err.add("hints", GSON.toJsonTree(e.hints));
        if (e.at != null) err.add("at", e.at);
        if (e.output != null) err.addProperty("output", e.output);
        return obj("v", 1, "id", id, "ok", false, "err", err);
    }
}
