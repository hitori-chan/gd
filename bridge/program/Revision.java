package bridge.program;

import java.util.Collections;
import java.util.Map;
import java.util.WeakHashMap;

import ghidra.program.model.listing.Program;
import ghidra.util.SystemUtilities;

/** Which state of a program what is worked out from its code, references
 *  and names (vtables, calls through them, Objective-C's sends) belongs to.
 *  Ghidra counts every change; most of what gd writes while someone reads a
 *  program is a comment or a variable's name, which none of that depends
 *  on, and to read a kext's functions again takes seconds. */
public final class Revision {
    private long seen = -1;
    private long code = -1;

    private static final Map<Program, Revision> ALL = Collections.synchronizedMap(new WeakHashMap<>());

    private Revision() {}

    /** The program's state: another after any change but a {@link #note}. */
    public static long of(Program p) {
        Revision r = ALL.computeIfAbsent(p, x -> new Revision());
        synchronized (r) {
            long now = p.getModificationNumber();
            if (r.seen != now) r.seen = r.code = now;
            return r.code;
        }
    }

    /** All that changed since the state was `before` is a note: no code, no
     *  reference, and no name others go by. In a GUI someone may have
     *  changed more meanwhile. */
    public static void note(Program p, long before) {
        if (!SystemUtilities.isInHeadlessMode()) return;
        Revision r = ALL.get(p);
        if (r == null) return;
        synchronized (r) {
            if (r.code == before) r.seen = p.getModificationNumber();
        }
    }
}
