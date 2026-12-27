package bridge;

import java.util.List;
import java.util.concurrent.CountDownLatch;

import ghidra.util.task.TaskMonitor;

/** What control commands may see: bridge facts, program snapshots, the job
 *  views, and the shutdown switch. Never a Program or DomainFile. */
public final class Status {
    final int api;
    final String build, project, ghidraVersion;
    final long startedAt = System.currentTimeMillis();
    final Registry registry;
    final Lane lane;
    /** The process is Ghidra's GUI: never gd's to stop. */
    final boolean gui;
    private final Programs programs;
    private volatile boolean stopped;
    private final CountDownLatch exit = new CountDownLatch(1);

    Status(int api, String build, String project, String ghidraVersion, Registry registry, Lane lane, Programs programs,
           boolean gui) {
        this.api = api;
        this.build = build;
        this.project = project;
        this.ghidraVersion = ghidraVersion;
        this.registry = registry;
        this.lane = lane;
        this.programs = programs;
        this.gui = gui;
    }

    Programs.Snap program() { return programs.snap(); }

    List<String> others() { return programs.others(); }

    /** Nothing runs any more; the bridge exits once this is answered. */
    boolean stopped() { return stopped; }

    /** Stop the lane, its running job cancelled if it takes long, and save
     *  the open programs (or not). A program that can't be saved, or a job
     *  that won't stop, keeps the bridge up: what it holds is nowhere
     *  else. */
    synchronized void stop(boolean save) throws Exception {
        if (gui) {
            throw Err.badState(project + " is open in Ghidra's GUI, which gd does not stop")
                .hint("`gd save` saves a program; close the project there to end it");
        }
        if (stopped) return;
        try {
            Lane.Job running = lane.active();
            boolean idle = lane.close(save ? 15_000 : 0);
            if (save && !idle) {
                throw Err.badState("nothing is saved: job " + (running == null ? "?" : running.id
                    + " (" + running.cmd + ")") + " does not stop").hint(NO_SAVE);
            }
            if (save) {
                List<String> failed = lane.call(() -> programs.saveAll(TaskMonitor.DUMMY), 0);
                if (!failed.isEmpty()) throw Err.io("cannot save " + String.join("; ", failed)).hint(NO_SAVE);
            }
            programs.unsaved.forget();
            stopped = true;
        } finally {
            if (!stopped) lane.reopen();
        }
    }

    /** Stop the lane and drop its jobs, nothing saved. */
    synchronized void leave() throws InterruptedException {
        stopped = true;
        lane.close(0);
    }

    private static final String NO_SAVE = "`gd close --no-save` stops the bridge and drops what is not saved";

    /** A request was answered: the last one lets the bridge exit. */
    void answered() {
        if (stopped) exit.countDown();
    }

    void awaitExit() throws InterruptedException {
        exit.await();
    }
}
