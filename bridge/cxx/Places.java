package bridge.cxx;

import java.util.ArrayDeque;
import java.util.Deque;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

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
        find(new Spot(t, at), found, new HashSet<>(), 0);
        List<Type> tabled = found.stream().filter(this::polymorphic).toList();
        Type one = only(tabled);
        if (tabled.isEmpty()) {
            Map<Type, Integer> times = itanium ? times(t) : Map.of();
            one = itanium ? only(found.stream().filter(b -> !again(b, times)).toList()) : null;
            if (one == null && !virtual(t)) one = only(List.copyOf(found));
        }
        return one == null ? null : one.name();
    }

    private static Type only(List<Type> of) {
        return of.size() == 1 ? of.get(0) : null;
    }

    /** `at` bytes into a `type`. */
    private record Spot(Type type, long at) {}

    /** No hierarchy is deeper, nor has more to look at. */
    private static final int DEEP = 32, MANY = 1 << 16;

    private void find(Spot s, Set<Type> found, Set<Spot> seen, int depth) {
        if (depth > DEEP || seen.size() > MANY || !seen.add(s)) return;
        for (Base b : direct(s.type)) {
            if (b.at() == null || b.at() > s.at) continue;
            if (b.at() == s.at) found.add(b.type());
            else find(new Spot(b.type(), s.at - b.at()), found, seen, depth + 1);
        }
    }

    private List<Base> direct(Type t) {
        return bases.getOrDefault(t, List.of());
    }

    /** `t` has virtual functions or bases. One whose type information is
     *  another library's does: that is kept with the vtable, while a class
     *  without one has it wherever it is used. */
    private boolean polymorphic(Type t) {
        return all(t).stream().anyMatch(b -> b.info() == null || tabled.contains(b) || direct(b).stream().anyMatch(d -> d.at() == null));
    }

    /** It has a virtual base, or may have. */
    private boolean virtual(Type t) {
        return all(t).stream().anyMatch(b -> b.info() == null || direct(b).stream().anyMatch(d -> d.at() == null));
    }

    /** `t` and its bases, theirs too. */
    private Set<Type> all(Type t) {
        Set<Type> out = new LinkedHashSet<>(Set.of(t));
        Deque<Type> todo = new ArrayDeque<>(out);
        while (!todo.isEmpty()) for (Base b : direct(todo.pop())) if (out.add(b.type())) todo.push(b.type());
        return out;
    }

    /** `b` or a base of it is more than once in what `times` is of: it may
     *  be empty. */
    private boolean again(Type b, Map<Type, Integer> times) {
        return all(b).stream().anyMatch(x -> times.getOrDefault(x, 0) > 1);
    }

    /** How often each base is in `t`; past twice it doesn't matter. */
    private Map<Type, Integer> times(Type t) {
        Map<Type, Integer> out = new HashMap<>();
        Deque<Type> todo = new ArrayDeque<>(List.of(t));
        while (!todo.isEmpty()) {
            for (Base b : direct(todo.pop())) if (out.merge(b.type(), 1, Integer::sum) <= 2) todo.push(b.type());
        }
        return out;
    }
}
