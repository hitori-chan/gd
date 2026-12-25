package bridge;

import java.io.File;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;

import ghidra.GhidraApplicationLayout;
import ghidra.GhidraLaunchable;
import ghidra.base.project.GhidraProject;
import ghidra.framework.Application;
import ghidra.framework.ShutdownHookRegistry;
import ghidra.framework.ShutdownPriority;
import ghidra.framework.model.DomainFile;

/**
 * The gd bridge: a query server inside a headless Ghidra JVM, one per
 * project. A Ghidra module that gd compiles and launches the way
 * analyzeHeadless launches (LaunchSupport VM args, Ghidra's class loader):
 *
 *   java … -Dghidra.external.modules=<module> -cp Utility.jar ghidra.Ghidra
 *     bridge.Main <endpoint-dir> <project-path> [--create] [--program NAME] [--build ID]
 *
 * It opens (or creates) the project itself, so an empty project serves too.
 * Threading: control commands run on connection threads and read snapshots
 * (Status); every program access runs on the lane (Req). Linux only.
 */
public final class Main implements GhidraLaunchable {
    static final int API_V = 11;

    private GhidraProject ghidraProject;
    private Bridge bridge;
    private boolean finished;

    @Override
    public void launch(GhidraApplicationLayout layout, String[] args) {
        String program = null, build = "";
        boolean create = false;
        List<String> pos = new ArrayList<>();
        for (int i = 0; i < args.length; i++) {
            switch (args[i]) {
                case "--create" -> create = true;
                case "--program" -> program = i + 1 < args.length ? args[++i] : null;
                case "--build" -> build = i + 1 < args.length ? args[++i] : "";
                default -> pos.add(args[i]);
            }
        }
        if (pos.size() != 2) {
            System.err.println("usage: bridge.Main <endpoint-dir> <project-path> [--create] [--program NAME] [--build ID]");
            System.exit(2);
        }
        int code = 0;
        try {
            serve(layout, Path.of(pos.get(0)).toAbsolutePath(), Path.of(pos.get(1)).toAbsolutePath(), program, create, build);
        } catch (Throwable t) {
            t.printStackTrace();
            code = 1;
        }
        finish();
        System.exit(code);
    }

    private void serve(GhidraApplicationLayout layout, Path endpointDir, Path projectPath, String initial,
                       boolean create, String build) throws Exception {
        String name = projectPath.getFileName().toString();
        String parent = projectPath.getParent() == null ? "." : projectPath.getParent().toString();
        ClassSearch search = new ClassSearch(Path.of(System.getProperty("ghidra.external.modules")));
        Application.initializeApplication(layout, search.configuration());
        search.keep();
        Memory.watch();
        // The only handle on the project: a second one would overwrite the
        // store on close, losing imports.
        if (new File(parent, name + ".gpr").exists()) {
            ghidraProject = GhidraProject.openProject(parent, name, false);
        } else if (create) {
            ghidraProject = GhidraProject.createProject(parent, name, false);
        } else {
            throw new IllegalStateException("bridge: no project " + projectPath);
        }

        bridge = new Bridge(ghidraProject.getProject(), endpointDir, build, false);
        // Before Ghidra's own hook closes the databases (its FIRST sorts
        // last: the priorities are compared by subtraction).
        ShutdownHookRegistry.addShutdownHook(this::terminated, ShutdownPriority.DISPOSE_DATABASES.before());

        // The program named, else the project's first, opened on the lane
        // like every program access.
        try {
            bridge.lane.call(() -> {
                Programs programs = bridge.programs;
                DomainFile df = initial != null && !initial.isEmpty() ? programs.resolve(initial) : programs.first();
                return df == null ? null : programs.use(df);
            }, 0);
        } catch (Exception e) {
            System.err.println("bridge: initial program open failed: " + (e.getCause() != null ? e.getCause() : e));
        }
        bridge.publish();
        bridge.status.awaitExit();
    }

    /** SIGTERM (a logout, a shutdown of the machine, `kill`): save, as
     *  `gd close` does. The JVM halts when this returns. */
    private void terminated() {
        synchronized (this) {
            if (finished) return;
        }
        try {
            bridge.status.stop(true);
        } catch (Throwable t) {
            System.err.println("bridge: not everything is saved: " + t.getMessage());
        }
        finish();
    }

    /** Close the programs and the project, and remove the endpoint. */
    private synchronized void finish() {
        if (finished) return;
        finished = true;
        if (bridge != null) bridge.close();
        if (ghidraProject != null) {
            try { ghidraProject.close(); } catch (Throwable t) { System.err.println("bridge: project close failed: " + t); }
        }
        if (bridge != null) bridge.server.deletePublishedFiles();
    }
}
