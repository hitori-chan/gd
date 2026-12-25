package bridge.cxx;

import java.util.*;

/** A method's Itanium mangled name in another class. A mangled name refers
 *  back to a name or type it already spelled (`S_`, `S0_`, … in order of
 *  appearance; ABI 5.1.10): the class's prefixes, then each parameter type
 *  that is not a builtin. In another class the same parameters refer back
 *  differently, so renaming reads the parameters into trees (references
 *  resolved) and writes them again. A tree is a record: equal trees are the
 *  same candidate. */
public final class Substitutions {
    private Substitutions() {}

    /** `m`'s name in class `cls` (nested-name components), its parameters'
     *  back-references written again for that class
     *  (`_ZN3Drv5startEP9IOService` in `9IOService` is
     *  `_ZN9IOService5startEPS_`); null for a form not read here. */
    static String renamed(Mangled.Method m, String cls) {
        try {
            List<Node> params = new Reader(m.name()).method(m.head().length());
            Writer w = new Writer();
            if (!w.prefix(new Reader(cls).prefix()).equals(cls)) return null;
            StringBuilder b = new StringBuilder(m.head()).append(cls).append(m.own()).append('E');
            for (Node t : params) b.append(w.type(t));
            return b.toString();
        } catch (Unread | IndexOutOfBoundsException | NumberFormatException e) {
            return null;
        }
    }

    private static final String BUILTIN = "vwbcahstijlmxynofdegz";
    private static final Set<String> BUILTIN_D = Set.of("Dn", "Da", "Dc", "Dd", "De", "Df", "Dh", "Di", "Ds", "Du");
    private static final Set<String> ABBREVIATIONS = Set.of("Sa", "Sb", "Ss", "Si", "So", "Sd"); // std::allocator, …

    /** A form not read here: template parameters, expressions, ABI tags… */
    private static final class Unread extends RuntimeException {
        Unread() {
            super(null, null, false, false);
        }
    }

    private sealed interface Node permits Builtin, Name, Ptr, Cv, Fn, Arr, Member, Literal {}

    private record Builtin(String code) implements Node {}

    /** A name: its levels, each a component and its template args (null: none). */
    private record Name(List<Level> levels) implements Node {}

    private record Level(String text, List<Node> args) {}

    private record Ptr(char kind, Node of) implements Node {} // P, R, O

    private record Cv(String quals, Node of) implements Node {}

    private record Fn(boolean externC, Node ret, List<Node> params, String ref) implements Node {}

    private record Arr(String dim, Node of) implements Node {}

    private record Member(Node cls, Node of) implements Node {}

    private record Literal(Node type, String value) implements Node {}

    private static String seq(int n) {
        return n == 0 ? "S_" : "S" + Integer.toString(n - 1, 36).toUpperCase(Locale.ROOT) + "_";
    }

    /** `St` or an abbreviation by itself: never a candidate. */
    private static boolean alone(List<Level> levels) {
        if (levels.size() != 1 || levels.get(0).args() != null) return false;
        String t = levels.get(0).text();
        return t.equals("St") || ABBREVIATIONS.contains(t);
    }

    private static List<Level> plus(List<Level> levels, Level l) {
        List<Level> out = new ArrayList<>(levels);
        out.add(l);
        return List.copyOf(out);
    }

    private static List<Level> withArgs(List<Level> levels, List<Node> args) {
        List<Level> out = new ArrayList<>(levels.subList(0, levels.size() - 1));
        out.add(new Level(levels.get(levels.size() - 1).text(), args));
        return List.copyOf(out);
    }

    private static final int LONGEST = 4096;

    /** Reads names and types, keeping the candidates a reference names. */
    private static final class Reader {
        final String s;
        int i;
        final List<Node> table = new ArrayList<>();

        Reader(String s) {
            if (s.length() > LONGEST) throw new Unread(); // a type can be a pointer to one, and so on
            this.s = s;
        }

        char peek() {
            return i < s.length() ? s.charAt(i) : '\0';
        }

        String peek2() {
            return i + 2 <= s.length() ? s.substring(i, i + 2) : "";
        }

        /** A method's name from past its head: its class's levels as
         *  candidates, its own name, `E`, and the parameter types. */
        List<Node> method(int head) {
            i = head;
            List<Level> levels = List.of();
            while (!own()) levels = level(levels);
            i = nameEnd();
            if (peek() != 'E') throw new Unread();
            i++;
            List<Node> params = new ArrayList<>();
            while (i < s.length()) params.add(type());
            return params;
        }

        /** The whole string as a class's nested-name components. */
        List<Level> prefix() {
            List<Level> levels = List.of();
            while (i < s.length()) levels = level(levels);
            if (levels.isEmpty()) throw new Unread();
            return levels;
        }

        /** At the method's own name: a plain name followed by `E`. */
        private boolean own() {
            char c = peek();
            if (!(Character.isDigit(c) || c == 'C' || c == 'D' || Character.isLowerCase(c)) || peek2().equals("St")) return false;
            int e = nameEnd();
            return e < s.length() && s.charAt(e) == 'E';
        }

        /** Past the unqualified name at `i`, before any template args. */
        private int nameEnd() {
            char c = s.charAt(i);
            if (Character.isDigit(c)) {
                int j = i;
                while (Character.isDigit(s.charAt(j))) j++;
                return j + Integer.parseInt(s.substring(i, j));
            }
            char d = s.charAt(i + 1);
            if ((c == 'C' || c == 'D') && Character.isDigit(d) || Character.isLowerCase(c) && Character.isLowerCase(d) && !peek2().equals("cv")) {
                return i + 2;
            }
            throw new Unread();
        }

        /** `prefix` and the nested-name component at `i`. */
        List<Level> level(List<Level> prefix) {
            if (peek2().equals("St")) {
                i += 2;
                return plus(prefix, new Level("St", null));
            }
            List<Level> out;
            boolean added;
            if (peek() == 'S') {
                if (!prefix.isEmpty()) throw new Unread();
                if (!(substitution() instanceof Name n)) throw new Unread();
                out = n.levels();
                added = false;
            } else {
                int j = nameEnd();
                out = plus(prefix, new Level(s.substring(i, j), null));
                added = true;
                i = j;
                if (peek() == 'B') throw new Unread(); // an ABI tag
            }
            if (peek() == 'I') {
                if (out.get(out.size() - 1).args() != null) throw new Unread();
                if (added && !alone(out)) table.add(new Name(out)); // the template's name
                out = withArgs(out, args());
                added = true;
            }
            if (added && !alone(out)) table.add(new Name(out));
            return out;
        }

        Node substitution() {
            if (ABBREVIATIONS.contains(peek2())) {
                String code = peek2();
                i += 2;
                return new Name(List.of(new Level(code, null)));
            }
            i++;
            int j = s.indexOf('_', i);
            if (j < 0) throw new Unread();
            String id = s.substring(i, j);
            i = j + 1;
            int n = id.isEmpty() ? 0 : Integer.parseInt(id, 36) + 1;
            if (n >= table.size()) throw new Unread();
            return table.get(n);
        }

        /** Template args `I…E`. */
        List<Node> args() {
            i++;
            List<Node> out = new ArrayList<>();
            while (peek() != 'E') {
                char c = peek();
                if (c == 'L') { // a literal: its type and value
                    i++;
                    if (peek2().equals("_Z")) throw new Unread();
                    Node t = type();
                    int j = s.indexOf('E', i);
                    if (j < 0) throw new Unread();
                    out.add(new Literal(t, s.substring(i, j)));
                    i = j + 1;
                } else if (c == 'X' || c == 'J' || c == 'T' || c == '\0') {
                    throw new Unread();
                } else {
                    out.add(type());
                }
            }
            i++;
            return List.copyOf(out);
        }

        Node type() {
            char c = peek();
            if (c != '\0' && BUILTIN.indexOf(c) >= 0) {
                i++;
                return new Builtin(String.valueOf(c));
            }
            if (c == 'D') {
                String code = peek2();
                if (!BUILTIN_D.contains(code)) throw new Unread();
                i += 2;
                return new Builtin(code);
            }
            if (c == 'N') {
                i++;
                List<Level> levels = List.of();
                while (peek() != 'E') {
                    if (peek() == '\0') throw new Unread();
                    levels = level(levels);
                }
                i++;
                return new Name(levels);
            }
            if (Character.isDigit(c) || peek2().equals("St") || ABBREVIATIONS.contains(peek2())) {
                List<Level> levels = level(List.of());
                return new Name(levels.equals(List.of(new Level("St", null))) ? level(levels) : levels);
            }
            if (c == 'S') {
                Node n = substitution();
                if (peek() == 'I') { // a template, instantiated
                    if (!(n instanceof Name name) || name.levels().get(name.levels().size() - 1).args() != null) throw new Unread();
                    n = new Name(withArgs(name.levels(), args()));
                    table.add(n);
                }
                return n;
            }
            i++;
            Node node;
            switch (c) {
                case 'P', 'R', 'O' -> node = new Ptr(c, type());
                case 'r', 'V', 'K' -> {
                    StringBuilder q = new StringBuilder().append(c);
                    while (peek() == 'r' || peek() == 'V' || peek() == 'K') q.append(s.charAt(i++));
                    node = new Cv(q.toString(), type());
                }
                case 'F' -> {
                    boolean externC = peek() == 'Y';
                    if (externC) i++;
                    Node ret = type();
                    List<Node> params = new ArrayList<>();
                    while (peek() != 'E' && !((peek() == 'R' || peek() == 'O') && i + 1 < s.length() && s.charAt(i + 1) == 'E')) {
                        if (peek() == '\0') throw new Unread();
                        params.add(type());
                    }
                    String ref = peek() == 'E' ? "" : String.valueOf(s.charAt(i++));
                    i++;
                    node = new Fn(externC, ret, List.copyOf(params), ref);
                }
                case 'A' -> {
                    int j = s.indexOf('_', i);
                    if (j < 0) throw new Unread();
                    String dim = s.substring(i, j);
                    if (!dim.chars().allMatch(Character::isDigit)) throw new Unread();
                    i = j + 1;
                    node = new Arr(dim, type());
                }
                case 'M' -> {
                    Node cls = type();
                    node = new Member(cls, type());
                }
                default -> throw new Unread();
            }
            table.add(node);
            return node;
        }
    }

    /** Writes names and types, referring to the candidates it wrote. */
    private static final class Writer {
        final Map<Node, Integer> table = new HashMap<>();

        void add(Node n) {
            table.putIfAbsent(n, table.size());
        }

        /** `levels` as a nested-name prefix, adding each as a candidate. */
        String prefix(List<Level> levels) {
            if (levels.isEmpty()) return "";
            Name key = new Name(levels);
            if (table.containsKey(key)) return seq(table.get(key));
            Level last = levels.get(levels.size() - 1);
            List<Level> parent = levels.subList(0, levels.size() - 1);
            StringBuilder out = new StringBuilder();
            if (last.args() == null) {
                out.append(prefix(parent)).append(last.text());
            } else {
                Name template = new Name(plus(parent, new Level(last.text(), null)));
                if (table.containsKey(template)) {
                    out.append(seq(table.get(template)));
                } else {
                    out.append(prefix(parent)).append(last.text());
                    if (!alone(template.levels())) add(template);
                }
                out.append('I');
                for (Node a : last.args()) out.append(arg(a));
                out.append('E');
            }
            if (!alone(levels)) add(key);
            return out.toString();
        }

        String arg(Node a) {
            return a instanceof Literal l ? "L" + type(l.type()) + l.value() + "E" : type(a);
        }

        String type(Node t) {
            if (t instanceof Builtin b) return b.code();
            if (table.containsKey(t)) return seq(table.get(t));
            String out;
            switch (t) {
                case Name n -> {
                    List<Level> l = n.levels();
                    String p = prefix(l);
                    return l.size() > (l.get(0).text().equals("St") ? 2 : 1) ? "N" + p + "E" : p;
                }
                case Ptr p -> out = p.kind() + type(p.of());
                case Cv c -> out = c.quals() + type(c.of());
                case Fn f -> {
                    StringBuilder b = new StringBuilder("F").append(f.externC() ? "Y" : "").append(type(f.ret()));
                    for (Node p : f.params()) b.append(type(p));
                    out = b.append(f.ref()).append('E').toString();
                }
                case Arr a -> out = "A" + a.dim() + "_" + type(a.of());
                case Member m -> out = "M" + type(m.cls()) + type(m.of());
                default -> throw new Unread();
            }
            add(t);
            return out;
        }
    }
}
