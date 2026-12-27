package bridge;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.util.List;
import java.util.TreeMap;

import com.google.gson.JsonArray;
import com.google.gson.JsonObject;

/** The writes of the open programs that no save has, in a file of the
 *  project's state: a bridge that is killed can't say what goes with it, so
 *  the next gd names them (src/bridge/unsaved.rs). They are Ghidra's undo
 *  history, which each save empties. */
final class Unsaved {
    private final Path file;
    /** What the file holds; empty: there is none of this bridge's. */
    private JsonObject written = new JsonObject();
    private boolean over;

    /** `file` null: there is none (a GUI asks about its programs itself). */
    Unsaved(Path file) {
        this.file = file;
    }

    /** Write what is unsaved in the programs open now (the lane). */
    synchronized void keep(Iterable<Open> open) {
        if (file == null || over) return;
        TreeMap<String, List<String>> writes = new TreeMap<>();
        for (Open o : open) {
            if (o.p.isClosed() || !o.p.isChanged()) continue;
            List<String> last = o.p.getAllUndoNames();
            if (!last.isEmpty()) writes.put(o.df.getPathname(), last.reversed());
        }
        JsonObject now = new JsonObject();
        writes.forEach((path, names) -> {
            JsonArray a = new JsonArray();
            names.forEach(a::add);
            now.add(path, a);
        });
        if (now.equals(written)) return;
        try {
            if (now.isEmpty()) {
                Files.deleteIfExists(file);
            } else {
                Path part = file.resolveSibling(file.getFileName() + ".part");
                Files.writeString(part, Json.GSON.toJson(now));
                Files.move(part, file, StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING);
            }
            written = now;
        } catch (IOException e) {
            System.err.println("bridge: cannot write " + file + ": " + e);
        }
    }

    /** All is saved, or goes on purpose. */
    synchronized void forget() {
        over = true;
        if (file == null) return;
        try {
            Files.deleteIfExists(file);
        } catch (IOException e) {
            System.err.println("bridge: cannot delete " + file + ": " + e);
        }
    }
}
