package bridge.program;

import java.util.ArrayList;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/** Names in C text that aren't C's (`Foo<int, int>`, Go's `struct { … }`)
 *  are between backquotes, with a backslash before a backquote or a
 *  backslash in them. While the C around them is read, a mark without a
 *  space stands for each. */
public final class Quoted {
    private static final String QUOTED = "`((?:[^`\\\\]|\\\\.)+)`";
    private static final Pattern NAME = Pattern.compile(QUOTED, Pattern.DOTALL);
    /** `const `Foo<int, int>` *[4]`: the name, and what follows it. */
    private static final Pattern TYPE = Pattern.compile("(?:(?:struct|union|enum|class|const|volatile)\\s+)*" + QUOTED + "\\s*((?:\\*\\d*|\\[\\d+\\]|\\s)*)", Pattern.DOTALL);
    private static final Pattern PLAIN = Pattern.compile("[\\w./\\\\:$@~-]+");
    private static final char MARK = '\uE000', END = '\uE001';
    private static final Pattern MARKED = Pattern.compile(MARK + "(\\d+)" + END);

    private final List<String> names = new ArrayList<>();

    /** `name` as C text has it. */
    public static String quote(String name) {
        boolean plain = PLAIN.matcher(name).matches() && Resolve.plainC(name).equals(name);
        return plain ? name : "`" + name.replaceAll("[`\\\\]", "\\\\$0") + "`";
    }

    private static String plain(String inside) {
        return inside.replaceAll("(?s)\\\\(.)", "$1");
    }

    /** A type whose name `t` has in backquotes: the name, and the pointers
     *  and dimensions behind it; null for another. */
    static String[] type(String t) {
        Matcher m = TYPE.matcher(t.trim());
        return m.matches() ? new String[] {plain(m.group(1)), m.group(2)} : null;
    }

    /** `c` with a mark for each name in backquotes. */
    public String hide(String c) {
        return NAME.matcher(c).replaceAll(m -> {
            names.add(m.group());
            return "" + MARK + (names.size() - 1) + END;
        });
    }

    /** `c` as it was written. */
    public String shown(String c) {
        return MARKED.matcher(c).replaceAll(m -> Matcher.quoteReplacement(names.get(Integer.parseInt(m.group(1)))));
    }

    /** The name that `c` writes, in backquotes or not. */
    public String name(String c) {
        String s = shown(c);
        Matcher m = NAME.matcher(s);
        return m.matches() ? plain(m.group(1)) : s;
    }
}
