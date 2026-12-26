package bridge;

import java.io.PrintWriter;
import java.io.StringWriter;
import java.util.*;
import java.util.concurrent.*;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.atomic.AtomicReference;

import com.google.gson.JsonArray;
import com.google.gson.JsonObject;

import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitorAdapter;

/** The program lane: one worker fed by a bounded FIFO. Every Ghidra program
 *  access runs here as a job; a full queue answers "busy". The job views
 *  (`status`, `jobs`, `cancel`) are thread-safe snapshots. */
public final class Lane {
    static final int CAPACITY = 256, HISTORY_CAP = 100, QUICK_CAP = 10;

    /** One job's work. */
    @FunctionalInterface
    interface Task {
        JsonObject run(Monitor m) throws Exception;
    }

    /** Job-scoped monitor. Cancel always works and is sticky (a task can
     *  neither disable nor clear a job-level cancel); progress, maximum and
     *  message are recorded so `jobs` can report them. */
    static final class Monitor extends TaskMonitorAdapter implements Req.Keeps {
        private final AtomicLong progress = new AtomicLong();
        private volatile long maximum;
        private volatile String message;
        /** What the job changed is kept: a cancel is too late. */
        private boolean kept;
        /** An import has read its file, which may be its client's copy. */
        private volatile boolean loaded;

        Monitor() { super(true); }

        @Override public void kept() { kept = true; }

        @Override public void loaded() { loaded = true; }

        @Override public void setCancelEnabled(boolean enable) {}

        @Override public void clearCancelled() {}

        @Override public String getMessage() { return message; }

        @Override public void setMessage(String m) { message = m; }

        @Override public long getProgress() { return progress.get(); }

        @Override public void setProgress(long value) { progress.set(value); }

        @Override public void incrementProgress(long by) { progress.getAndAdd(by); }

        @Override public long getMaximum() { return maximum; }

        /** As Ghidra has it, the progress is never beyond a new maximum. */
        @Override public void setMaximum(long max) {
            maximum = max;
            progress.accumulateAndGet(max, Math::min);
        }

        @Override public void initialize(long max) {
            progress.set(0); // first, or a reader could see the old progress of the new maximum
            maximum = max;
        }
    }

    static final class Job {
        final long id;
        final String cmd, prog;
        /** Who asked, as the request names itself (its `from`). */
        final String from;
        final Monitor monitor = new Monitor();
        final long queuedMs = System.currentTimeMillis();
        private volatile String state = "queued"; // queued → running → done | failed | cancelled
        volatile long startedMs = -1, durationMs = -1;
        volatile String error;
        volatile Future<JsonObject> future;

        Job(long id, String cmd, String prog, String from) {
            this.id = id;
            this.cmd = cmd;
            this.prog = prog == null || prog.isBlank() ? null : prog;
            this.from = from;
        }

        /** Out of the queue, to run or cancelled there: whoever is first. */
        synchronized boolean leaveQueue(String to) {
            if (!state.equals("queued")) return false;
            state = to;
            return true;
        }

        boolean finished() { return state.equals("done") || state.equals("failed") || state.equals("cancelled"); }

        /** Worth keeping in the history: cancelled, or long. A quick
         *  request, answered either way, is not. */
        boolean notable() { return state.equals("cancelled") || durationMs >= 1000; }
    }

    private final LinkedBlockingQueue<Runnable> queue = new LinkedBlockingQueue<>(CAPACITY);
    private final ThreadPoolExecutor exec = new ThreadPoolExecutor(1, 1, 0L, TimeUnit.MILLISECONDS, queue, r -> {
        Thread t = new Thread(r, "bridge-lane");
        t.setDaemon(true);
        return t;
    });
    private final AtomicLong nextJob = new AtomicLong(1);
    // Live (queued/running) jobs plus the finished ones kept: the last
    // HISTORY_CAP notable ones, and the last QUICK_CAP quick requests (kept
    // apart, so a stream of requests never evicts a long job's outcome).
    private final Map<Long, Job> jobs = new ConcurrentHashMap<>();
    private final Deque<Job> history = new ArrayDeque<>(); // guarded by itself
    private final Deque<Job> quick = new ArrayDeque<>(); // guarded by history
    private final AtomicReference<Job> active = new AtomicReference<>();
    /** No new jobs: the bridge is shutting down. Guarded by this. */
    private boolean closed;

    /** Run `task` as job `cmd` (request `id`) and wait for its reply. */
    JsonObject submit(long id, String cmd, String prog, String from, Task task) {
        Job job = new Job(nextJob.getAndIncrement(), cmd, prog, from);
        FutureTask<JsonObject> ft = new FutureTask<>(() -> runJob(id, job, task));
        job.future = ft;
        synchronized (this) {
            if (closed) {
                return Json.errResp(id, Err.badState("the bridge is shutting down")
                    .hint("it saves its programs and exits; run the command again"));
            }
            jobs.put(job.id, job);
            try {
                exec.execute(ft);
            } catch (RejectedExecutionException e) {
                jobs.remove(job.id);
                return Json.errResp(id, Err.Code.BUSY.wire, "program lane queue is full (" + CAPACITY
                    + " jobs); retry shortly");
            }
        }
        String dropped = "job " + job.id + " (" + cmd + ") cancelled before it started";
        try {
            JsonObject reply = ft.get();
            return reply != null ? reply : Json.errResp(id, Err.Code.CANCELLED.wire, dropped);
        } catch (CancellationException e) {
            return Json.errResp(id, Err.Code.CANCELLED.wire, dropped);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return Json.errResp(id, Err.Code.INTERNAL.wire, "interrupted");
        } catch (ExecutionException e) {
            return Json.errResp(id, Err.Code.INTERNAL.wire, String.valueOf(e.getCause()));
        }
    }

    /** Run `c` on the lane (outside the job table: startup and shutdown). */
    <T> T call(Callable<T> c, long timeoutSecs) throws Exception {
        Future<T> f = exec.submit(c);
        return timeoutSecs > 0 ? f.get(timeoutSecs, TimeUnit.SECONDS) : f.get();
    }

    private JsonObject runJob(long id, Job job, Task task) {
        if (!job.leaveQueue("running")) return null; // nobody waits for it
        job.startedMs = System.currentTimeMillis();
        active.set(job);
        String state = "failed";
        String error = null;
        try {
            Memory.start();
            JsonObject d = task.run(job.monitor);
            // Ghidra ends some work early without a word when it is cancelled.
            if (!job.monitor.kept) job.monitor.checkCancelled();
            if (d != null && Memory.ranOut(null)) {
                JsonArray notes = d.has("notes") ? d.getAsJsonArray("notes") : new JsonArray();
                notes.add(Memory.said() + ", so this isn't all there is: " + Memory.more());
                d.add("notes", notes);
            }
            state = "done";
            return Json.okResp(id, d);
        } catch (Throwable t) {
            Throwable root = unwrap(t);
            String code, msg;
            if (root instanceof CancelledException || job.monitor.isCancelled()) {
                code = Err.Code.CANCELLED.wire;
                msg = "job " + job.id + " (" + job.cmd + ") cancelled";
                // A handler may say what the cancel left behind.
                if (root instanceof Err e && e.code == Err.Code.CANCELLED) msg += ": " + e.getMessage();
                else if (job.monitor.kept) msg += ", but what it had changed by then stays";
                state = "cancelled";
            } else if (Memory.ranOut(root) && !(root instanceof Err)) {
                System.err.println("bridge: out of memory in " + job.cmd + ": " + root);
                code = Err.Code.INTERNAL.wire;
                msg = Memory.said();
                root = Err.internal(msg).hint(Memory.more());
            } else if (root instanceof Err e) {
                code = e.code.wire;
                msg = e.getMessage();
                if (Memory.ranOut(null)) e.hint(Memory.more());
            } else {
                Err.Code c = Err.codeFor(root);
                code = c.wire;
                msg = String.valueOf(root.getMessage() != null ? root.getMessage() : root);
                if (c == Err.Code.INTERNAL) {
                    StringWriter sw = new StringWriter();
                    root.printStackTrace(new PrintWriter(sw));
                    System.err.println(sw);
                    msg = String.valueOf(root);
                }
            }
            if (!state.equals("cancelled")) error = code + ": " + msg;
            if (root instanceof Err e && e.code.wire.equals(code)) return Json.errResp(id, e, msg);
            return Json.errResp(id, code, msg);
        } finally {
            active.set(null);
            finish(job, state, error);
        }
    }

    /** Strip reflection / RuntimeException wrappers added around handler code. */
    private static Throwable unwrap(Throwable t) {
        Throwable cur = t;
        for (int i = 0; i < 8 && cur.getCause() != null; i++) {
            if (!(cur instanceof java.lang.reflect.InvocationTargetException
                    || cur instanceof ExecutionException || cur.getClass() == RuntimeException.class)) break;
            cur = cur.getCause();
        }
        return cur;
    }

    private void finish(Job job, String state, String error) {
        job.error = error;
        job.durationMs = job.startedMs > 0 ? System.currentTimeMillis() - job.startedMs : 0;
        job.state = state;
        synchronized (history) {
            Deque<Job> kept = job.notable() ? history : quick;
            kept.addFirst(job);
            while (kept.size() > (kept == history ? HISTORY_CAP : QUICK_CAP)) jobs.remove(kept.removeLast().id);
        }
    }

    /** Take no new jobs and empty the lane: jobs get `patience` ms to
     *  finish, then the queued ones are dropped and the running one is
     *  cancelled. Whether that left the lane idle. */
    boolean close(long patience) throws InterruptedException {
        synchronized (this) { closed = true; }
        if (idle(patience)) return true;
        for (Job j : jobs.values()) {
            if (j.leaveQueue("cancelled")) {
                j.future.cancel(false);
                finish(j, "cancelled", "bridge shutdown");
            }
        }
        exec.purge();
        Job a = active.get();
        if (a != null) a.monitor.cancel();
        return idle(30_000);
    }

    /** Take jobs again after a close. */
    synchronized void reopen() { closed = false; }

    /** Wait until nothing runs or waits, `ms` at most. */
    private boolean idle(long ms) throws InterruptedException {
        long deadline = System.currentTimeMillis() + ms;
        while (exec.getActiveCount() > 0 || !queue.isEmpty()) {
            if (System.currentTimeMillis() >= deadline) return false;
            Thread.sleep(20);
        }
        return true;
    }

    void shutdown() {
        exec.shutdown();
        try { exec.awaitTermination(5, TimeUnit.SECONDS); } catch (InterruptedException ignored) {}
    }

    // ── control-plane views (snapshots; never Program objects) ─────────────

    Job active() { return active.get(); }

    long queued() { return jobs.values().stream().filter(j -> j.state.equals("queued")).count(); }

    JsonObject jobs(JsonObject args) {
        if (args.has("job_id") && args.get("job_id").isJsonPrimitive()) {
            Job j = jobs.get(args.get("job_id").getAsLong());
            if (j == null) {
                throw Err.notFound("no such job id (kept are the last " + HISTORY_CAP + " long or cancelled jobs, and the last " + QUICK_CAP + " quick ones)");
            }
            return view(j);
        }
        JsonObject d = new JsonObject();
        Job a = active.get();
        if (a != null) d.add("active", view(a));
        JsonArray q = new JsonArray();
        new TreeMap<>(jobs).values().forEach(j -> {
            if (j.state.equals("queued")) q.add(view(j));
        });
        d.addProperty("queued", q.size());
        d.add("queue", q);
        JsonArray recent = new JsonArray();
        synchronized (history) {
            List<Job> done = new ArrayList<>(history.stream().limit(20).toList());
            done.addAll(quick);
            done.sort(Comparator.comparingLong((Job j) -> j.id).reversed());
            done.forEach(j -> recent.add(view(j)));
        }
        d.add("recent", recent);
        return d;
    }

    JsonObject view(Job j) {
        JsonObject o = Json.obj("id", j.id, "cmd", j.cmd, "state", j.state, "program", j.prog, "from", j.from);
        if (j.startedMs > 0) {
            o.addProperty("started_ms", j.startedMs);
            if (j.state.equals("running")) o.addProperty("elapsed_ms", System.currentTimeMillis() - j.startedMs);
        } else {
            o.addProperty("waiting_ms", System.currentTimeMillis() - j.queuedMs);
        }
        if (j.durationMs >= 0) o.addProperty("duration_ms", j.durationMs);
        long max = j.monitor.getMaximum();
        if (max > 0) Json.putAll(o, "progress", j.monitor.getProgress(), "maximum", max);
        if (j.monitor.getMessage() != null) o.addProperty("message", j.monitor.getMessage());
        if (j.monitor.loaded) o.addProperty("loaded", true);
        if (j.monitor.isCancelled() && !j.finished()) o.addProperty("cancel_requested", true);
        if (j.error != null) o.addProperty("error", j.error);
        return o;
    }

    JsonObject cancel(JsonObject args) {
        Job target;
        if (args.has("job_id") && args.get("job_id").isJsonPrimitive()) {
            target = jobs.get(args.get("job_id").getAsLong());
            if (target == null) throw Err.notFound("no such job id");
        } else {
            target = active.get();
            if (target == null) throw Err.notFound("no running job");
        }
        String what = "job " + target.id + " (" + target.cmd + ")", msg;
        if (target.finished()) {
            msg = what + " already finished: " + target.state;
        } else if (target.leaveQueue("cancelled")) {
            target.future.cancel(false);
            finish(target, "cancelled", null);
            exec.purge();
            msg = "cancelled queued " + what;
        } else {
            target.monitor.cancel();
            msg = "cancel requested for running " + what + "; it stops at its next cancellation check";
        }
        return Json.obj("job_id", target.id, "cancelled", target.id, "message", msg);
    }
}
