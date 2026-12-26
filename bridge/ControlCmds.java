package bridge;

import com.google.gson.JsonObject;

/** Control commands: run on the connection thread, see only `Status`. */
public final class ControlCmds {
    private ControlCmds() {}

    static final String BRIDGE_VERSION = "gd-bridge/0.16.0";

    static void register(Registry r) {
        r.control("ping", "Liveness probe and version handshake", ControlCmds::ping);
        r.control("help", "Command table with descriptions", (s, a) -> s.registry.help());
        r.control("status", "Bridge, program and lane status", ControlCmds::status);
        r.control("jobs", "Queued, running and recent jobs (or one job by id)", (s, a) -> s.lane.jobs(a));
        r.control("cancel", "Cancel the running job, or a queued/running job by id", (s, a) -> s.lane.cancel(a));
        r.control("shutdown", "Save the programs, then shut the bridge down (save: false, without saving)", (s, a) -> {
            boolean save = !a.has("save") || a.get("save").getAsBoolean();
            s.stop(save);
            return Json.obj("saved", save);
        });
    }

    private static JsonObject ping(Status s, JsonObject a) {
        Programs.Snap p = s.program();
        return Json.obj("api", s.api, "build", s.build, "bridge", BRIDGE_VERSION, "project", s.project,
            "program", p.name(), "program_path", p.path(), "ghidra", s.ghidraVersion,
            "java", Runtime.version().feature(), "gui", s.gui ? true : null);
    }

    private static JsonObject status(Status s, JsonObject a) {
        Programs.Snap p = s.program();
        // Lean: the path only when the program is in a folder, the queue
        // only when something waits.
        String path = p.path() != null && !p.path().equals("/" + p.name()) ? p.path() : null;
        JsonObject d = Json.obj("ghidra_version", s.ghidraVersion, "project", s.project, "program", p.name(),
            "program_path", path, "language", p.language(), "uptime_secs", (System.currentTimeMillis() - s.startedAt) / 1000);
        if (s.gui) d.addProperty("gui", true);
        if (!s.others().isEmpty()) d.add("cached_programs", Json.GSON.toJsonTree(s.others()));
        Lane.Job aj = s.lane.active();
        if (aj != null) d.add("active_job", s.lane.view(aj));
        if (s.lane.queued() > 0) d.addProperty("queued", s.lane.queued());
        return d;
    }
}
