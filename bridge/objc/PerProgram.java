package bridge.objc;

import java.util.*;

import ghidra.program.model.listing.Program;

/** What is worked out once of each open program. The values here hold their
 *  program, so a weak map alone would keep both for as long as the bridge
 *  lives, which is days in a GUI: an entry goes when its program closes. */
final class PerProgram<V> {
    private final Map<Program, V> values = Collections.synchronizedMap(new WeakHashMap<>());
    /** Those with a listener: a program gets a new value after every change. */
    private final Set<Program> watched = Collections.synchronizedSet(Collections.newSetFromMap(new WeakHashMap<>()));

    /** Null when there is none. */
    V get(Program p) {
        return values.get(p);
    }

    V put(Program p, V v) {
        if (watched.add(p)) p.addCloseListener(closed -> values.remove(p));
        values.put(p, v);
        if (p.isClosed()) values.remove(p); // it closed meanwhile
        return v;
    }

    void remove(Program p) {
        values.remove(p);
    }
}
