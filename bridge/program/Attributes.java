package bridge.program;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.function.Function;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import bridge.Err;

import ghidra.program.model.data.Composite;
import ghidra.program.model.data.DataType;

/** What C says of a layout and Ghidra's C parser reads past: that a
 *  structure or union is packed, or aligned (`__attribute__((packed))`,
 *  `[[gnu::packed]]`, `__packed`, `__declspec(align(8))`, `alignas(8)`). It
 *  is taken out of the text, and said of the types that were made of it;
 *  what can't be is refused. Comments go too: the parser stops at `//`. */
public final class Attributes {
    private static final Pattern TOKEN = Pattern.compile("/\\*.*?\\*/|//[^\n]*|\"(?:\\\\.|[^\"\\\\])*\"|'(?:\\\\.|[^'\\\\])*'|\\w+|\\S", Pattern.DOTALL);
    /** They change a layout too, in ways nothing here follows. */
    private static final Set<String> OTHERS = Set.of("mode", "vector_size", "ms_struct", "gcc_struct", "scalar_storage_order");

    private record Token(String text, int from, int to) {}

    /** What the attributes say that go up to the token `end`. */
    private record Said(int end, boolean packed, int align) {
        boolean lays() {
            return packed || align > 0;
        }
    }

    private record Laid(String type, boolean packed, int align) {}

    private final String c;
    private final List<Token> tokens = new ArrayList<>(), comments = new ArrayList<>();
    /** Attributes of what is defined, by where they start: where they end,
     *  and whether the parser is to read them. */
    private final TreeMap<Integer, Integer> taken = new TreeMap<>(), left = new TreeMap<>();
    private final List<Laid> laid = new ArrayList<>();

    public Attributes(String c) {
        this.c = c;
        for (Matcher m = TOKEN.matcher(c); m.find(); ) {
            boolean comment = m.group().startsWith("/*") || m.group().startsWith("//");
            (comment ? comments : tokens).add(new Token(m.group(), m.start(), m.end()));
        }
        for (int i = 0; i < tokens.size(); i++) {
            Integer past = taken.containsKey(i) ? taken.get(i) : left.get(i);
            if (past != null) {
                i = past - 1;
                continue;
            }
            if (Set.of("struct", "union", "enum").contains(at(i))) definition(i);
            Said loose = taken.containsKey(i) ? null : one(i);
            if (loose == null) continue;
            if (loose.lays()) throw past(i, loose.end).hint("give the places: struct __fixed(0x10) NAME { __at(0x0) char c; __at(0x4, 8) long n; };");
            i = loose.end - 1;
        }
    }

    /** The C without them, each character where it was. */
    public String text() {
        StringBuilder out = new StringBuilder(c);
        for (Map.Entry<Integer, Integer> e : taken.entrySet()) blank(out, tokens.get(e.getKey()).from, tokens.get(e.getValue() - 1).to);
        for (Token t : comments) blank(out, t.from, t.to);
        return out.toString();
    }

    private static void blank(StringBuilder s, int from, int to) {
        for (int i = from; i < to; i++) if (s.charAt(i) != '\n') s.setCharAt(i, ' ');
    }

    /** Lay out the types that `made` has by name. */
    public void say(Function<String, DataType> made) {
        for (Laid l : laid) {
            if (!(made.apply(l.type) instanceof Composite t)) throw Err.internal("no " + l.type + " was made");
            if (l.packed) t.setExplicitPackingValue(1);
            if (l.align > 0) t.setExplicitMinimumAlignment(l.align);
        }
    }

    /** The structure, union or enum at `i`, if it is defined there: what is
     *  said before its name and behind its members. */
    private void definition(int i) {
        boolean plain = at(i).equals("enum");
        Said head = all(i + 1);
        int open = head.end;
        String name = word(open) ? at(open++) : null;
        if (plain && at(open).equals(":")) while (open < tokens.size() && !at(open).equals("{")) open++;
        if (!at(open).equals("{")) return;
        int close = closing(open);
        Said tail = all(close);
        boolean packed = head.packed || tail.packed;
        int align = Math.max(head.align, tail.align);
        if (!packed && align == 0) return;
        if (plain && align == 0 && !at(i + 1).equals("__packed") && !at(close).equals("__packed")) {
            if (head.end > i + 1) left.put(i + 1, head.end); // the parser knows that
            if (tail.end > close) left.put(close, tail.end);
            return;
        }
        if (plain) throw past(head.lays() ? i + 1 : close, head.lays() ? head.end : tail.end).hint("give its size: enum __fixed(1) NAME { A = 0, B = 1 };");
        if (name == null && word(tail.end)) {
            int before = i - 1;
            while (at(before).equals("const") || at(before).equals("volatile")) before--;
            if (at(before).equals("typedef")) name = at(tail.end);
        }
        if (name == null) throw past(head.lays() ? i + 1 : close, head.lays() ? head.end : tail.end).hint("give what it is said of a name: " + at(i) + " NAME { … }");
        if (head.end > i + 1) taken.put(i + 1, head.end);
        if (tail.end > close) taken.put(close, tail.end);
        laid.add(new Laid(name, packed, align));
    }

    private Err past(int from, int end) {
        return Err.badArgs("Ghidra's C parser reads past `" + c.substring(tokens.get(from).from, tokens.get(end - 1).to) + "`");
    }

    /** The attributes from the token `i` on. */
    private Said all(int i) {
        Said all = new Said(i, false, 0);
        for (Said one; (one = one(all.end)) != null; ) all = new Said(one.end, all.packed || one.packed, Math.max(all.align, one.align));
        return all;
    }

    /** The attribute at the token `i`; null for none. */
    private Said one(int i) {
        String w = at(i);
        int open = switch (w) {
            case "__packed" -> i;
            case "__attribute__", "__attribute", "__declspec", "alignas", "_Alignas", "__aligned" -> i + 1;
            case "[" -> at(i + 1).equals("[") ? i : -1;
            default -> -1;
        };
        if (open < 0) return null;
        int end = open == i && !w.equals("[") ? i + 1 : closing(open);
        boolean packed = false;
        int align = 0;
        for (int k = i; k < end; k++) {
            String said = at(k).replaceAll("^__|__$", "");
            if (said.equals("packed")) packed = true;
            if (said.equals("aligned") || said.equals("align") || said.equals("alignas") || said.equals("_Alignas")) {
                if (!at(k + 1).equals("(") || !at(k + 2).matches("\\d+|0x\\p{XDigit}+") || !at(k + 3).equals(")") || Integer.bitCount(Integer.decode(at(k + 2))) != 1) {
                    throw past(i, end).hint("an alignment is a number, such as 16");
                }
                align = Math.max(align, Integer.decode(at(k + 2)));
            }
            if (OTHERS.contains(said)) throw past(i, end).hint("give the places: struct __fixed(0x10) NAME { __at(0x0) char c; __at(0x4, 8) long n; };");
        }
        return new Said(end, packed, align);
    }

    private String at(int i) {
        return i >= 0 && i < tokens.size() ? tokens.get(i).text : "";
    }

    private boolean word(int i) {
        return !at(i).isEmpty() && Character.isJavaIdentifierStart(at(i).charAt(0));
    }

    /** The token behind what closes the bracket at `open`. */
    private int closing(int open) {
        int depth = 0;
        for (int i = open; i < tokens.size(); i++) {
            if ("([{".contains(at(i))) depth++;
            if (")]}".contains(at(i)) && --depth == 0) return i + 1;
        }
        return tokens.size();
    }
}
