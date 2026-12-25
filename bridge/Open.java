package bridge;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import bridge.code.CIndex;
import bridge.code.KeptC;

import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.plugin.assembler.Assembler;
import ghidra.app.plugin.core.analysis.AutoAnalysisManager;
import ghidra.framework.model.DomainFile;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Program;
import ghidra.util.task.TaskMonitor;

/** One of the open Programs, and what serves it. In Ghidra's GUI it is the
 *  very program the tools show: gd has it for a request when they do, and
 *  gives it up after. Lane only. */
final class Open {
    /** Recent decompilations of a program by entry, valid while its
     *  modification number is the one they were made at (any edit
     *  invalidates them). Access order: the eldest goes past the cap. */
    private record Decompiled(long mod, DecompileResults dr) {}
    private static final int DECOMPILED_CAP = 32;

    /** gd among those who have a program open (its consumer). */
    static final class Hold {}

    final DomainFile df;
    final Program p;
    private final Hold hold;
    /** Ours is among the holds that keep the program open: always, but for
     *  a program a GUI shows. */
    private boolean held = true;
    /** Others had the program open when we took it last. */
    private boolean lent;
    /** Its state then. */
    private long taken;
    /** A request is using it; else when the last one was done. */
    private boolean busy = true;
    private long used;
    /** The file it was opened as. */
    private final String path;
    private final LinkedHashMap<Address, Decompiled> decompiled = new LinkedHashMap<>(16, 0.75f, true) {
        @Override protected boolean removeEldestEntry(Map.Entry<Address, Decompiled> e) {
            return size() > DECOMPILED_CAP;
        }
    };
    private DecompInterface decompiler;
    Assembler assembler;
    final KeptC disk;
    CIndex c;

    Open(DomainFile df, Program p, Hold hold, String build) {
        this.df = df;
        this.p = p;
        this.hold = hold;
        lent = shown();
        taken = p.getModificationNumber();
        path = p.getDomainFile().getPathname();
        disk = new KeptC(df, p, build);
        if (disk.exists()) c = new CIndex(p, disk); // it sees every change from here on
    }

    /** Something other than gd has the program open. */
    boolean shown() {
        return shown(p.getConsumerList());
    }

    static boolean shown(List<?> consumers) {
        return consumers.stream().anyMatch(c -> !(c instanceof Hold));
    }

    /** Have the program for a request. False: it closed since, or is
     *  another file's now (saved as one). */
    boolean take() {
        busy = true;
        taken = p.getModificationNumber();
        if (!held) {
            held = p.addConsumer(hold);
            lent = held;
        }
        return held && p.getDomainFile().getPathname().equals(path);
    }

    /** A request is over: give up a program that others had open when it
     *  was taken, or have now. One they closed meanwhile stays open with what
     *  the request wrote, which nobody else would save. */
    void giveBack() {
        if (busy) used = System.nanoTime();
        busy = false;
        if (!held || p.isClosed()) return;
        boolean wrote = p.isChanged() && p.getModificationNumber() != taken;
        if (!shown() && (!lent || wrote)) {
            lent = false; // nor is it anybody else's at the next request
            return;
        }
        held = false;
        p.release(hold);
    }

    /** Of no more use in a GUI: closed there; or open for gd alone, with
     *  nothing unsaved, and not used for a minute, so that the GUI can
     *  rename or delete it. */
    boolean done() {
        return p.isClosed() || held && !p.isChanged() && System.nanoTime() - used > IDLE_NS;
    }

    private static final long IDLE_NS = 60_000_000_000L;

    DecompileResults decompile(Function f, int timeoutSecs, TaskMonitor m) {
        long mod = p.getModificationNumber();
        Decompiled hit = decompiled.get(f.getEntryPoint());
        if (hit != null && hit.mod() == mod) return hit.dr();
        DecompileResults dr = decompiler().decompileFunction(f, timeoutSecs, m);
        if (dr != null && dr.decompileCompleted()) decompiled.put(f.getEntryPoint(), new Decompiled(mod, dr));
        return dr;
    }

    /** The program's own decompiler process. */
    private DecompInterface decompiler() {
        if (decompiler != null) return decompiler;
        DecompInterface d = new DecompInterface();
        Programs.configure(d, p);
        if (!d.openProgram(p)) {
            String err = d.getLastMessage();
            d.dispose();
            throw Err.internal("decompiler failed to start: " + err);
        }
        return decompiler = d;
    }

    /** Unsaved changes are dropped. */
    void close() {
        if (decompiler != null) try { decompiler.dispose(); } catch (Exception ignored) {}
        if (c != null) c.close();
        if (!held) return;
        try {
            // Our release closes the program: its analysis manager goes first.
            if (p.getConsumerList().size() <= 1 && AutoAnalysisManager.hasAutoAnalysisManager(p)) {
                try { AutoAnalysisManager.getAnalysisManager(p).dispose(); } catch (Exception ignored) {}
            }
            p.release(hold);
        } catch (Exception e) {
            System.err.println("bridge: release of " + df.getPathname() + " failed: " + e);
        }
    }
}
