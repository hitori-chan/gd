package bridge;

import ghidra.framework.Log4jErrorLogger;
import ghidra.util.ErrorLogger;
import ghidra.util.Msg;

/** Whether memory ran out. Ghidra's analyzers work in threads of their own,
 *  which log that and end; the analysis goes on without what they would
 *  have found, or fails later on a program they left half changed, with an
 *  error that says nothing of it. */
final class Memory implements ErrorLogger {
    private static volatile boolean out;
    private final ErrorLogger log = new Log4jErrorLogger();

    static void watch() {
        Msg.setErrorLogger(new Memory());
    }

    /** A job starts. */
    static void start() {
        out = false;
    }

    /** It ran out in this job, or in what `t` (maybe null) comes from. */
    static boolean ranOut(Throwable t) {
        note(t);
        return out;
    }

    static String said() {
        return "the bridge ran out of memory (its heap is " + heap() + " MB)";
    }

    /** How to have twice what it has. */
    static String more() {
        long gb = Math.max(2, Math.ceilDiv(heap(), 1024) * 2);
        return "`gd close`, then GHIDRA_HEADLESS_MAXMEM=" + gb + "G in gd's environment: the next bridge takes up to " + gb + " GB";
    }

    private static long heap() {
        return Runtime.getRuntime().maxMemory() >> 20;
    }

    private static void note(Object message) {
        int n = 0;
        for (Throwable t = message instanceof Throwable x ? x : null; t != null && n++ < 16; t = t.getCause()) {
            if (t instanceof OutOfMemoryError) out = true;
        }
    }

    @Override public void trace(Object from, Object message) { log.trace(from, message); }
    @Override public void trace(Object from, Object message, Throwable t) { log.trace(from, message, t); }
    @Override public void debug(Object from, Object message) { log.debug(from, message); }
    @Override public void debug(Object from, Object message, Throwable t) { log.debug(from, message, t); }
    @Override public void info(Object from, Object message) { log.info(from, message); }
    @Override public void info(Object from, Object message, Throwable t) { log.info(from, message, t); }
    @Override public void warn(Object from, Object message) { log.warn(from, message); }

    @Override
    public void warn(Object from, Object message, Throwable t) {
        note(t);
        log.warn(from, message, t);
    }

    @Override
    public void error(Object from, Object message) {
        note(message);
        log.error(from, message);
    }

    @Override
    public void error(Object from, Object message, Throwable t) {
        note(t);
        log.error(from, message, t);
    }
}
