package bridge.code;

import java.io.IOException;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Proxy;
import java.util.Collection;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.WeakHashMap;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.Semaphore;
import java.util.concurrent.TimeUnit;
import java.util.function.Consumer;

import bridge.Err;
import bridge.Programs;
import bridge.Req;
import bridge.cmd.DecompileCmds;

import generic.cache.CachingPool;
import generic.cache.BasicFactory;
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileOptions;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.decompiler.parallel.DecompilerCallback;
import ghidra.app.decompiler.parallel.ParallelDecompiler;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Program;
import ghidra.program.model.pcode.AttributeId;
import ghidra.program.model.pcode.ElementId;
import ghidra.program.model.pcode.Encoder;
import ghidra.util.task.TaskMonitor;
import ghidra.util.timer.GTimer;
import ghidra.util.timer.GTimerMonitor;

/** Ghidra's decompiler on a program, and a second one for the functions the
 *  first never ends with. Ghidra (12.2) may read a function twice, and the
 *  second time it still has the mark that the types didn't settle
 *  (`typerecovery_exceeded`, which `Funcdata::clear` leaves): its rule
 *  `ptrarith` then makes `&p->field + (i - 16)` of `p + i`, its rule
 *  `ptrsubundo` makes that `p + i` again, and so on for ever. The second
 *  decompiler has no `ptrsubundo`. It starts when the first has taken
 *  PATIENCE, beside it: whichever is done first gives the C. */
public final class Decompiler {
    private static final int PATIENCE = 5, KNOWN = 1; // seconds; for a function that only the second was done with before
    private static final String RULE = "ptrsubundo";
    /** How many run beside the first at once: each may take as much memory. */
    private static final Semaphore TURNS = new Semaphore(Math.max(1, Runtime.getRuntime().availableProcessors() / 4));
    /** Of each program, the functions only the second was done with, and the
     *  modification number the program had: changed since, the first may be. */
    private static final Map<Program, Map<Address, Long>> ENDLESS = Collections.synchronizedMap(new WeakHashMap<>());
    /** What the second gave, while anyone has it. */
    private static final Set<DecompileResults> ITS = Collections.synchronizedSet(Collections.newSetFromMap(new WeakHashMap<>()));

    private final Program p;
    private final Map<Address, Long> endless;
    private volatile DecompInterface first, second;

    public Decompiler(Program p) {
        this.p = p;
        endless = ENDLESS.computeIfAbsent(p, x -> new ConcurrentHashMap<>());
    }

    public void dispose() {
        if (first != null) first.dispose();
        if (second != null) second.dispose();
    }

    /** `dr` is what the second made: an answer that rests on it says so
     *  (`Req.second`). */
    public static boolean second(DecompileResults dr) {
        return ITS.contains(dr);
    }

    /** What to say of an answer with the second's C of `functions`. */
    public static String note(Collection<String> functions) {
        boolean one = functions.size() == 1;
        return "Ghidra's decompiler doesn't seem to end with " + Req.few(List.copyOf(functions)) + " as " + (one ? "it is" : "they are")
            + " typed: " + (one ? "its" : "their") + " C is made without its rule `" + RULE
            + "`, and may give an address as some member's plus or minus a number";
    }

    /** The names that settings of data and of types go by are read, before
     *  two decompilers ask for one at once. Ghidra (12.2) reads them at the
     *  first question, after an undo again, and lets another thread have
     *  them half read: that one fails, or doesn't see a `volatile`. */
    static void ready(Program p) {
        var data = p.getListing().getDefinedData(true);
        if (data.hasNext()) data.next().getLong("gd"); // its own, there is none, so its type's too
    }

    /** `f` decompiled, in at most `secs`; 0: however long it takes. */
    public DecompileResults decompile(Function f, int secs, TaskMonitor m) {
        DecompileResults dr = once(f, secs, m);
        // Java's fault or a dead process, not what the decompiler says of the function: it may do now
        boolean again = !DecompileCmds.completed(dr) && !dr.isTimedOut() && !m.isCancelled()
            && dr.getErrorMessage() != null && dr.getErrorMessage().startsWith("Exception while decompiling");
        return again ? once(f, secs, m) : dr;
    }

    private DecompileResults once(Function f, int secs, TaskMonitor m) {
        ready(p);
        Address at = f.getEntryPoint();
        long mod = p.getModificationNumber();
        if (endless.getOrDefault(at, -1L) == mod) return its(second().decompileFunction(f, secs, m));
        DecompInterface first = first(); // before the timer: it may be stopped from then on
        int patience = endless.containsKey(at) ? KNOWN : PATIENCE;
        Beside beside = new Beside(f, secs, m);
        GTimerMonitor timer = secs == 0 || secs > patience ? GTimer.scheduleRunnable(patience * 1000L, beside::begin) : null;
        DecompileResults dr;
        try {
            dr = first.decompileFunction(f, secs, m);
        } finally {
            if (timer != null) timer.cancel();
            beside.end();
        }
        if (DecompileCmds.completed(dr) || beside.dr == null) {
            endless.remove(at);
            return dr;
        }
        endless.put(at, mod);
        return its(beside.dr);
    }

    private static DecompileResults its(DecompileResults dr) {
        if (DecompileCmds.completed(dr)) ITS.add(dr);
        return dr;
    }

    /** The second decompiler at work, while the first is. */
    private final class Beside extends Thread {
        private final Function f;
        private final int secs;
        private final TaskMonitor m;
        private final long since = System.nanoTime(); // the first's start
        private boolean working; // its process is there, and can be stopped
        private volatile boolean over; // the first has ended
        private volatile DecompileResults dr;

        Beside(Function f, int secs, TaskMonitor m) {
            super("gd decompiler, without " + RULE);
            this.f = f;
            this.secs = secs;
            this.m = m;
            setDaemon(true);
        }

        synchronized void begin() {
            if (!over) start();
        }

        @Override
        public void run() {
            try {
                while (!TURNS.tryAcquire(20, TimeUnit.MILLISECONDS)) if (over) return;
            } catch (InterruptedException e) {
                return;
            }
            try {
                work();
            } finally {
                TURNS.release();
            }
        }

        private void work() {
            DecompInterface d = second();
            synchronized (this) {
                if (over) return;
                working = true;
            }
            long from = System.nanoTime();
            int left = secs == 0 ? 0 : secs - (int) TimeUnit.NANOSECONDS.toSeconds(from - since);
            DecompileResults got = secs != 0 && left <= 0 ? null : d.decompileFunction(f, left, m);
            if (!DecompileCmds.completed(got)) { // perhaps stopped, and one that starts again can't be: a stop then is lost
                second = null;
                d.dispose();
                return;
            }
            dr = got;
            // One done sooner than PATIENCE (KNOWN) may only be the faster of the two.
            long now = System.nanoTime(), until = Math.min(since + PATIENCE * 1_000_000_000L, now + 3 * (now - from));
            while (!over) {
                if (System.nanoTime() - until >= 0) first.stopProcess();
                pause(this);
            }
        }

        /** Until it no longer reads the program. */
        void end() {
            synchronized (this) {
                over = true;
            }
            while (isAlive()) {
                DecompInterface d = second;
                synchronized (this) {
                    if (working && dr == null && d != null) d.stopProcess();
                }
                pause(this);
            }
        }

        private static void pause(Thread of) {
            try {
                if (Thread.currentThread() == of) sleep(20);
                else of.join(20);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt(); // it is asked for by a cancelled job, whose monitor stops both
            }
        }
    }

    private DecompInterface first() {
        if (first == null) first = open(new DecompileOptions());
        return first;
    }

    private DecompInterface second() {
        if (second == null) second = open(new Without());
        return second;
    }

    private DecompInterface open(DecompileOptions options) {
        DecompInterface d = new DecompInterface();
        Programs.configure(d, p, options);
        if (d.openProgram(p)) return d;
        String err = d.getLastMessage();
        d.dispose();
        throw Err.internal("decompiler failed to start: " + err);
    }

    /** The options, and one Ghidra has no field for: a rule that is off. */
    private static final class Without extends DecompileOptions {
        @Override
        public void encode(Encoder to, DecompInterface of) throws IOException {
            super.encode((Encoder) Proxy.newProxyInstance(Encoder.class.getClassLoader(), new Class<?>[] {Encoder.class}, (self, call, args) -> {
                if (call.getName().equals("closeElement") && args[0] == ElementId.ELEM_OPTIONSLIST) {
                    to.openElement(ElementId.ELEM_TOGGLERULE);
                    parameter(to, ElementId.ELEM_PARAM1, RULE);
                    parameter(to, ElementId.ELEM_PARAM2, "off");
                    to.closeElement(ElementId.ELEM_TOGGLERULE);
                }
                try {
                    return call.invoke(to, args);
                } catch (InvocationTargetException e) {
                    throw e.getCause();
                }
            }), of);
        }

        private static void parameter(Encoder to, ElementId is, String value) throws IOException {
            to.openElement(is);
            to.writeString(AttributeId.ATTRIB_CONTENT, value);
            to.closeElement(is);
        }
    }

    /** `functions` decompiled side by side, each in at most `secs`, and given
     *  to `use`, unless `m` is cancelled by then. */
    public static void each(Program p, Collection<Function> functions, int secs, TaskMonitor m, Consumer<DecompileResults> use) throws Exception {
        CachingPool<Decompiler> pool = new CachingPool<>(new BasicFactory<Decompiler>() {
            @Override
            public Decompiler create() {
                return new Decompiler(p);
            }

            @Override
            public void dispose(Decompiler d) {
                d.dispose();
            }
        });
        DecompilerCallback<Void> each = new DecompilerCallback<>(p, d -> {}) {
            /** The queue has a monitor of its own, which hears of a cancel
             *  only while it runs, not of one before. */
            @Override
            public Void process(Function f, TaskMonitor own) throws Exception {
                if (m.isCancelled()) return null;
                Decompiler d = pool.get();
                try {
                    DecompileResults dr = d.decompile(f, secs, own);
                    if (dr != null && !own.isCancelled() && !m.isCancelled()) use.accept(dr);
                } finally {
                    pool.release(d);
                }
                return null;
            }

            @Override
            public Void process(DecompileResults dr, TaskMonitor own) {
                return null; // the one above has done it
            }
        };
        ready(p);
        try {
            ParallelDecompiler.decompileFunctions(each, functions, m);
        } finally {
            each.dispose();
            pool.dispose();
        }
    }
}
