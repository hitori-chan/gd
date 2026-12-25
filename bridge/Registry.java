package bridge;

import java.util.HashMap;
import java.util.Map;
import java.util.TreeMap;

import com.google.gson.JsonArray;
import com.google.gson.JsonObject;

/** The command table: control commands (connection thread, snapshots only)
 *  and lane commands (program access). The source of truth for `help`. */
public final class Registry {
    /** A control command: sees `Status` (snapshots), never a program. */
    @FunctionalInterface
    interface Control {
        JsonObject handle(Status s, JsonObject args) throws Exception;
    }

    /** A lane command. */
    @FunctionalInterface
    public interface Handler {
        JsonObject handle(Req r) throws Exception;
    }

    record Cmd<H>(String desc, H handler) {}

    final Map<String, Cmd<Control>> controls = new HashMap<>();
    final Map<String, Cmd<Handler>> lane = new HashMap<>();

    void control(String name, String desc, Control h) {
        controls.put(name, new Cmd<>(desc, h));
    }

    /** A lane command that needs no program (project level). */
    public void project(String name, String desc, Handler h) {
        lane.put(name, new Cmd<>(desc, h));
    }

    /** A lane command on a program: the request's `prog`, else the current
     *  one, resolved (and probed) before the handler runs. */
    public void prog(String name, String desc, Handler h) {
        project(name, desc, r -> {
            r.bind();
            return h.handle(r);
        });
    }

    /** `help`: every command with its description, by name. */
    JsonObject help() {
        TreeMap<String, String> all = new TreeMap<>();
        controls.forEach((name, c) -> all.put(name, c.desc()));
        lane.forEach((name, c) -> all.put(name, c.desc()));
        JsonArray rows = new JsonArray();
        all.forEach((name, desc) -> rows.add(Json.obj("cmd", name, "desc", desc)));
        return Json.rows(rows);
    }
}
