package bridge.cxx;

import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.function.Predicate;

import ghidra.program.model.address.Address;

/** Which base of a class a secondary vtable is for: what the type information
 *  says starts at that place in an object. An empty base may be at the same
 *  place as another, and has no vtable; a virtual one's place only the whole
 *  object says. */
final class Places {
    /** A class: its type information here, or null, and its name. */
    record Type(Address info, String name) {}

    /** A direct base and where in the class it starts; null: a virtual one. */
    record Base(Type type, Long at) {}

    /** The direct bases of the classes whose type information is here. */
    private final Map<Type, List<Base>> bases = new HashMap<>();
    /** Those with a vtable. */
    private final Set<Type> tabled = new HashSet<>();
    private final boolean itanium;

    /** `itanium`: that ABI puts an empty base where the object starts,
     *  unless another of its type is there; Microsoft's behind the one
     *  before it. */
    Places(boolean itanium) {
        this.itanium = itanium;
    }

    void add(Type t, List<Base> direct) {
        bases.putIfAbsent(t, direct);
    }

    void tabled(Type t) {
        tabled.add(t);
    }

    /** The base of `t`, or of its bases, the outermost, that has a vtable
     *  `at` bytes into an object; null where that isn't known. */
    String at(Type t, long at) {
        Set<Type> found = new LinkedHashSet<>();
        find(t, at, found, 0);
        Type one = only(found, b -> polymorphic(b, 0));
        if (one == null && found.stream().noneMatch(b -> polymorphic(b, 0))) {
            one = only(found, b -> itanium && !again(t, b, 0));
            if (one == null && !virtual(t, 0)) one = only(found, b -> true);
        }
        return one == null ? null : one.name();
    }

    private static Type only(Set<Type> of, Predicate<Type> what) {
        List<Type> those = of.stream().filter(what).toList();
        return those.size() == 1 ? those.get(0) : null;
    }

    private static final int DEEP = 32;

    private void find(Type t, long at, Set<Type> found, int depth) {
        for (Base b : depth > DEEP ? List.<Base>of() : direct(t)) {
            if (b.at() == null || b.at() > at) continue;
            if (b.at() == at) found.add(b.type());
            else find(b.type(), at - b.at(), found, depth + 1);
        }
    }

    private List<Base> direct(Type t) {
        return bases.getOrDefault(t, List.of());
    }

    /** `t` has virtual functions or bases. One whose type information is
     *  another library's does: that is kept with the vtable, while a class
     *  without one has it wherever it is used. */
    private boolean polymorphic(Type t, int depth) {
        return t.info() == null || tabled.contains(t)
            || depth <= DEEP && direct(t).stream().anyMatch(b -> b.at() == null || polymorphic(b.type(), depth + 1));
    }

    private boolean virtual(Type t, int depth) {
        return t.info() == null || depth <= DEEP && direct(t).stream().anyMatch(b -> b.at() == null || virtual(b.type(), depth + 1));
    }

    /** `b` or a base of it is in `t` twice: it may be empty. */
    private boolean again(Type t, Type b, int depth) {
        return count(t, b, 0) > 1 || depth <= DEEP && direct(b).stream().anyMatch(under -> again(t, under.type(), depth + 1));
    }

    private int count(Type t, Type b, int depth) {
        int n = 0;
        for (Base d : depth > DEEP ? List.<Base>of() : direct(t)) n += (d.type().equals(b) ? 1 : 0) + count(d.type(), b, depth + 1);
        return n;
    }
}
