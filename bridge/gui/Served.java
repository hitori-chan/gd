package bridge.gui;

import java.io.Reader;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.util.HexFormat;
import java.util.Properties;

import bridge.Bridge;

import ghidra.framework.model.Project;
import ghidra.framework.model.ProjectLocator;

/** gd's bridge on a project some other program in this process opened: the
 *  GUI, or a test's. It leaves that project and its programs as they are
 *  when it goes. */
public final class Served {
    private static final long TIDY_MS = 2_000;

    private final Bridge bridge;
    private volatile boolean closed;

    public Served(Project project) throws Exception {
        Properties gd = installed();
        Path dir = Path.of(gd.getProperty("state"), "bridge", hash(project.getProjectLocator()));
        bridge = new Bridge(project, dir, gd.getProperty("build"), true);
        bridge.publish();
        Thread tidy = new Thread(this::tidy, "bridge-tidy");
        tidy.setDaemon(true);
        tidy.start();
    }

    /** What `gd gui install` wrote (src/bridge/gui.rs): `build`, of these
     *  classes; `state`, the directory gd looks for bridges in. */
    private static Properties installed() throws Exception {
        Path jar = Path.of(Served.class.getProtectionDomain().getCodeSource().getLocation().toURI()); // gd/lib/gd.jar
        Properties out = new Properties();
        try (Reader in = Files.newBufferedReader(jar.getParent().resolveSibling("gd.properties"))) {
            out.load(in);
        }
        return out;
    }

    /** The project's directory in gd's state: `project_hash` in
     *  src/bridge/state.rs. */
    private static String hash(ProjectLocator at) throws Exception {
        Path project = Path.of(at.getLocation()).toRealPath().resolve(at.getName());
        byte[] sha = MessageDigest.getInstance("SHA-256").digest(project.toString().getBytes(StandardCharsets.UTF_8));
        return HexFormat.of().formatHex(sha, 0, 8);
    }

    private void tidy() {
        while (!closed) {
            try {
                Thread.sleep(TIDY_MS);
                bridge.tidy();
            } catch (InterruptedException e) {
                return;
            } catch (Exception e) { // the next one may do better
                System.err.println("bridge: " + e);
            }
        }
    }

    /** gd finds no bridge here once this returns, which is at once: this
     *  may be the Swing thread. */
    public void close() {
        closed = true;
        bridge.leave();
    }
}
