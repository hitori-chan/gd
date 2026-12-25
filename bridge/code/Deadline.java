package bridge.code;

import ghidra.util.task.CancelledListener;
import ghidra.util.task.TaskMonitor;
import ghidra.util.task.TaskMonitorAdapter;
import ghidra.util.timer.GTimer;
import ghidra.util.timer.GTimerMonitor;

/** A command's monitor for the part of it that may take so long: cancelled
 *  with the command, or, that alone, when the time is up. */
public final class Deadline extends TaskMonitorAdapter implements AutoCloseable {
    private final TaskMonitor of;
    private final GTimerMonitor timer;
    private final CancelledListener with = this::cancel;

    public Deadline(TaskMonitor of, long ms) {
        super(true);
        this.of = of;
        of.addCancelledListener(with);
        if (of.isCancelled()) cancel();
        timer = GTimer.scheduleRunnable(Math.max(1, ms), this::cancel);
    }

    @Override
    public void close() {
        timer.cancel();
        of.removeCancelledListener(with);
    }

    // what it does shows as the command's

    @Override
    public void setMessage(String message) {
        of.setMessage(message);
    }

    @Override
    public void initialize(long max) {
        of.initialize(max);
    }

    @Override
    public void setMaximum(long max) {
        of.setMaximum(max);
    }

    @Override
    public long getMaximum() {
        return of.getMaximum();
    }

    @Override
    public void setProgress(long value) {
        of.setProgress(value);
    }

    @Override
    public void incrementProgress(long by) {
        of.incrementProgress(by);
    }

    @Override
    public long getProgress() {
        return of.getProgress();
    }
}
