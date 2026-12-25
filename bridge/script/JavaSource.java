package bridge.script;

import java.util.ArrayList;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/** `gd java` code as the class javac takes: its statements in a method, its
 *  own imports before the class, the methods it declares beside. Remembers
 *  which line of the code each line of the class is. */
public final class JavaSource {
    /** The class's name. */
    static final String CLASS = "JavaCode";

    /** What the code needs no import for. java.base's packages come last (a
     *  module import yields to the others: `Function` is Ghidra's), but
     *  java.lang's Enum would tie with Ghidra's. */
    private static final String GHIDRA_ENUM = "import ghidra.program.model.data.Enum;";
    static final List<String> PACKAGES = List.of(
        "ghidra.program.model.address", "ghidra.program.model.block", "ghidra.program.model.data",
        "ghidra.program.model.lang", "ghidra.program.model.listing", "ghidra.program.model.mem",
        "ghidra.program.model.pcode", "ghidra.program.model.reloc", "ghidra.program.model.scalar",
        "ghidra.program.model.symbol", "ghidra.program.model.util", "ghidra.program.util",
        "ghidra.program.flatapi", "ghidra.app.decompiler", "ghidra.app.cmd.disassemble",
        "ghidra.app.cmd.function", "ghidra.app.cmd.label", "ghidra.app.util.demangler",
        "ghidra.util.exception", "ghidra.util.task");

    private static final Pattern IMPORT = Pattern.compile("\\G\\s*(import\\b[^;]*;)");
    /** What stands before a method's body: modifiers, a type, a name, its
     *  parameters. No statement reads so. */
    private static final Pattern METHOD = Pattern.compile("\\s*(?:@\\w+(?:\\([^()]*\\))?\\s+)*"
        + "(?:(?:public|protected|private|static|final|synchronized)\\s+)*(?:<[^(){}]*>\\s*)?"
        + "(?!(?:new|return|else|throw|case|record|class|interface|enum|do|yield|assert)\\b)"
        + "[\\w.]+(?:\\s*<[^(){}]*>)?(?:\\s*\\[\\s*\\])*\\s+\\w+\\s*\\([^{}]*\\)\\s*(?:throws\\s+[\\w.,\\s]+)?");

    /** Some of the code's text and the line it starts at (0-based). */
    private record Part(int line, String text) {}

    private final String[] lines;
    private final List<Part> imports = new ArrayList<>(), methods = new ArrayList<>();
    /** The code without them (blank there: same lines and columns), and the
     *  same with comments and literals masked. */
    private final StringBuilder body, mask;
    /** Where a statement may start: 0, and past each `;` and `}` outside
     *  brackets. */
    private final List<Integer> starts = new ArrayList<>(List.of(0));

    JavaSource(String code) {
        lines = code.split("\n", -1);
        body = new StringBuilder(code);
        mask = new StringBuilder(mask(code));
        for (Matcher m = IMPORT.matcher(mask.toString()); m.find(); ) cut(imports, m.start(1), m.end(1));
        int depth = 0, start = 0;
        boolean method = false;
        for (int i = 0; i < mask.length(); i++) {
            switch (mask.charAt(i)) {
                case '(', '[' -> depth++;
                case ')', ']' -> depth--;
                case '{' -> {
                    if (depth++ == 0) method = METHOD.matcher(mask.substring(start, i)).matches();
                }
                case '}' -> {
                    if (--depth != 0) continue;
                    if (method) cut(methods, start, i + 1);
                    method = false;
                    starts.add(start = i + 1);
                }
                case ';' -> {
                    if (depth == 0) starts.add(start = i + 1);
                }
                default -> {}
            }
        }
    }

    private void cut(List<Part> to, int from, int end) {
        while (Character.isWhitespace(mask.charAt(from))) from++;
        to.add(new Part((int) body.chars().limit(from).filter(c -> c == '\n').count(), body.substring(from, end)));
        for (int i = from; i < end; i++) {
            if (body.charAt(i) != '\n') body.setCharAt(i, ' ');
            if (mask.charAt(i) != '\n') mask.setCharAt(i, ' ');
        }
    }

    /** `s`, its comments blank and its literals quote marks. */
    private static String mask(String s) {
        StringBuilder out = new StringBuilder(s);
        for (int i = 0; i < s.length(); ) {
            char quote = s.charAt(i);
            int end = i + 1;
            if (s.startsWith("//", i)) {
                end = s.indexOf('\n', i);
            } else if (s.startsWith("/*", i)) {
                end = s.indexOf("*/", i + 2);
                if (end >= 0) end += 2;
            } else if (quote == '"' || quote == '\'') {
                String close = s.startsWith("\"\"\"", i) ? "\"\"\"" : String.valueOf(quote);
                end = i + close.length();
                while (end < s.length() && !s.startsWith(close, end)) end += s.charAt(end) == '\\' ? 2 : 1;
                end += close.length();
            } else {
                i = end;
                continue;
            }
            if (end < 0 || end > s.length()) end = s.length();
            for (int j = i; j < end; j++) if (s.charAt(j) != '\n') out.setCharAt(j, quote == '/' ? ' ' : '"');
            i = end;
        }
        return out.toString();
    }

    /** Where the code's last expression may start, the likeliest first: the
     *  last statement, then those before it up to a `;` (what ends in `}`
     *  may be the middle of one: `new T() { … }.f()`). */
    List<Integer> tails() {
        int end = end();
        List<Integer> out = new ArrayList<>();
        for (int i = starts.size() - 1; i >= 0 && out.size() < 4; i--) {
            int at = starts.get(i);
            if (at >= end || mask.substring(at, end).isBlank()) continue;
            out.add(at);
            if (at > 0 && mask.charAt(at - 1) == ';') break;
        }
        return out;
    }

    /** Past the last thing the code says, but for its closing `;`. */
    private int end() {
        int e = mask.length();
        while (e > 0 && (Character.isWhitespace(mask.charAt(e - 1)) || mask.charAt(e - 1) == ';')) e--;
        return e;
    }

    // ── the class ──────────────────────────────────────────────────────────

    /** The class, and the code's line for each of its lines (-1: gd's). */
    static final class Unit {
        private final StringBuilder s = new StringBuilder();
        private final List<Integer> from = new ArrayList<>();

        private void ours(String text) {
            s.append(text).append('\n');
            from.add(-1);
        }

        private void theirs(int line, String text) {
            s.append(text).append('\n');
            for (int i = 0, n = (int) text.chars().filter(c -> c == '\n').count(); i <= n; i++) from.add(line + i);
        }

        String text() { return s.toString(); }
    }

    /** The class, with the expression at `tail` its answer (-1: none). */
    Unit unit(int tail) {
        Unit u = new Unit();
        StringBuilder ours = new StringBuilder("import module java.base; import static bridge.script.JavaScope.*;");
        for (String p : PACKAGES) ours.append(" import ").append(p).append(".*;");
        if (imports.stream().noneMatch(i -> i.text().matches("(?s).*\\bEnum\\s*;"))) ours.append(' ').append(GHIDRA_ENUM);
        u.ours(ours.toString());
        for (Part i : imports) u.theirs(i.line(), i.text());
        // `if (true)`: javac then never finds what follows the code unreachable.
        u.ours("public final class " + CLASS + " implements Callable<Object> { public Object call() throws Exception { if (true) {");
        StringBuilder code = new StringBuilder(body);
        int end = end();
        // The last statement may go without its `;`.
        boolean closed = mask.indexOf(";", end) >= 0 || end == 0 || (tail < 0 && mask.charAt(end - 1) == '}');
        if (!closed) code.insert(end, ';');
        if (tail >= 0) {
            while (Character.isWhitespace(mask.charAt(tail))) tail++;
            code.insert(tail, "return ");
        }
        u.theirs(0, code.toString());
        u.ours("} return null; }");
        for (Part m : methods) u.theirs(m.line(), m.text());
        u.ours("}");
        return u;
    }

    /** The code's line (1-based) that line `n` of the class is; the last one
     *  with text for what comes after it (a `}` that is missing). */
    int line(Unit u, long n) {
        int l = n >= 1 && n <= u.from.size() ? u.from.get((int) n - 1) : -1;
        if (l < 0) {
            l = lines.length - 1;
            while (l > 0 && lines[l].isBlank()) l--;
        }
        return l + 1;
    }
}
