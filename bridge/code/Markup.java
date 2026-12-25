package bridge.code;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.function.Function;
import java.util.function.IntUnaryOperator;

import bridge.cmd.DecompileCmds;
import bridge.objc.Messages;

import ghidra.app.decompiler.ClangCommentToken;
import ghidra.app.decompiler.ClangFuncNameToken;
import ghidra.app.decompiler.ClangLabelToken;
import ghidra.app.decompiler.ClangLine;
import ghidra.app.decompiler.ClangOpToken;
import ghidra.app.decompiler.ClangToken;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.decompiler.component.DecompilerUtils;
import ghidra.program.model.pcode.PcodeOp;

/** A function's C as its tokens: for each, its line, the statement it is
 *  in, and what that statement runs under (`if (…)`, a loop's header, a
 *  switch's `case`). Read from the printed C, whose control structure is
 *  regular: a body is a `{ … }` or one statement. */
public final class Markup {
    /** A condition, and the one it is in. A do-while's text is known only
     *  at its end. */
    private static final class Frame {
        final Frame in;
        String text;

        Frame(Frame in, String text) {
            this.in = in;
            this.text = text;
        }
    }

    /** Conditions nested deeper are not told apart (a parser generator's). */
    private static final int DEEPEST = 200;

    private final List<ClangToken> tokens = new ArrayList<>();
    private final int[] line;
    /** The tokens that are code: no space, no comment. */
    private final int[] code;
    /** By token: its statement's bounds (an `if`'s: its header), and what
     *  it is under. */
    private final int[] from, to;
    private final Frame[] under;
    private final Map<PcodeOp, Integer> first = new HashMap<>(), assigned = new HashMap<>();
    private final Messages messages;
    private int depth;

    Markup(DecompileResults dr) {
        List<ClangLine> lines = DecompilerUtils.toLines(dr.getCCodeMarkup());
        messages = Messages.of(dr, lines);
        List<Integer> at = new ArrayList<>();
        for (ClangLine ln : lines) {
            for (ClangToken t : ln.getAllTokens()) {
                tokens.add(t);
                at.add(ln.getLineNumber());
            }
        }
        int n = tokens.size();
        line = at.stream().mapToInt(Integer::intValue).toArray();
        from = new int[n];
        to = new int[n];
        under = new Frame[n];
        List<Integer> solid = new ArrayList<>(n);
        for (int i = 0; i < n; i++) {
            ClangToken t = tokens.get(i);
            if (t instanceof ClangCommentToken || t.getText() == null || t.getText().isBlank()) continue;
            solid.add(i);
            PcodeOp op = t.getPcodeOp();
            if (op == null) continue;
            first.putIfAbsent(op, i);
            if (t instanceof ClangOpToken && t.getText().equals("=")) assigned.putIfAbsent(op, i);
        }
        code = solid.stream().mapToInt(Integer::intValue).toArray();
        int body = 0;
        while (body < code.length && !is(body, "{")) body++;
        if (body < code.length) {
            for (int i = 0; i < body; i++) place(i, 0, body, null);
            statement(body, null);
        }
    }

    // ── what the C says at a token ─────────────────────────────────────────

    int size() {
        return tokens.size();
    }

    ClangToken token(int i) {
        return tokens.get(i);
    }

    int line(int i) {
        return line[i];
    }

    /** The first token `op` prints, or -1. */
    int of(PcodeOp op) {
        return op == null ? -1 : first.getOrDefault(op, -1);
    }

    /** The `=` `op` prints, or -1. */
    int assignment(PcodeOp op) {
        return op == null ? -1 : assigned.getOrDefault(op, -1);
    }

    /** What the statement of token `i` runs under, outermost first:
     *  `if (a & 1); while (true)`. Null at the top of the function. */
    String condition(int i) {
        List<String> out = new ArrayList<>();
        for (Frame f = under[i]; f != null; f = f.in) out.add(0, f.text);
        return out.isEmpty() ? null : String.join("; ", out);
    }

    /** The statement holding token `i`, or the header (`if (…)`) it is in. */
    String statement(int i) {
        return text(from[i], to[i]);
    }

    /** The assignment at the `=` token `i` is a statement by itself, not
     *  part of a condition or of another expression. */
    boolean isStatement(int i) {
        if (from[i] >= to[i] || !textAt(to[i]).equals(";")) return false;
        int open = 0;
        for (int j = from[i]; j < i; j++) open += nesting(j);
        return open == 0;
    }

    /** The expression right of the `=` at token `i`. */
    String right(int i) {
        int open = 0, j = i + 1;
        for (; j < tokens.size(); j++) {
            open += nesting(j);
            if (open < 0 || textAt(j).equals(";")) break;
        }
        return text(i + 1, j);
    }

    /** The arguments of the call `op` prints, as the C prints them; null
     *  when the C has no such call. The callee's name, or for an indirect
     *  call the parentheses `op` dereferences in, come first; the commas
     *  between the arguments are `op`'s too. */
    List<String> arguments(PcodeOp op) {
        List<String> given = messages.arguments(op);
        if (given != null) return given;
        int i = callee(op);
        if (i < 0) return null;
        if (!(tokens.get(i) instanceof ClangFuncNameToken)) { // (*expr)(…): past its `)`
            for (int open = 0; i < tokens.size(); i++) {
                open += nesting(i);
                if (open < 0) break;
            }
        }
        while (i < tokens.size() && !textAt(i).equals("(")) i++;
        if (i >= tokens.size()) return null;
        List<String> out = new ArrayList<>();
        int open = 0, start = i + 1;
        for (int j = i; j < tokens.size(); j++) {
            open += nesting(j);
            boolean end = open == 0;
            if (!end && !(open == 1 && textAt(j).equals(",") && tokens.get(j).getPcodeOp() == op)) continue;
            String arg = text(start, j);
            if (!arg.isEmpty()) out.add(arg);
            start = j + 1;
            if (end) return out;
        }
        return null;
    }

    /** The token naming what the call `op` calls: a function's name, the
     *  `*` of an indirect call; -1 when the C has no such call. */
    int callee(PcodeOp op) {
        int i = of(op);
        for (; i >= 0 && i < tokens.size(); i++) {
            ClangToken t = tokens.get(i);
            if (t.getPcodeOp() == op && (t instanceof ClangFuncNameToken || t.getText().equals("*"))) return i;
            if (textAt(i).equals(";")) break;
        }
        return -1;
    }

    /** Tokens [a, b) as one line. */
    String text(int a, int b) {
        return text(tokens, i -> line[i], messages::text, a, b);
    }

    /** The same of any tokens, given each one's line and what it prints. */
    public static String text(List<ClangToken> tokens, IntUnaryOperator line, Function<ClangToken, String> prints, int a, int b) {
        StringBuilder sb = new StringBuilder();
        for (int i = a, prev = -1; i < b && i < tokens.size(); i++) {
            String s = tokens.get(i) instanceof ClangCommentToken ? "" : prints.apply(tokens.get(i));
            if (s.isBlank()) s = s.isEmpty() ? "" : " ";
            // a call's arguments on a line of their own: `f` `(a,b)`
            boolean broken = prev >= 0 && line.applyAsInt(i) != line.applyAsInt(prev) && !")(,;".contains(s.isEmpty() ? " " : s.substring(0, 1));
            if (broken && !ends(sb, ' ') && !ends(sb, '(')) sb.append(' ');
            if (!s.equals(" ") || (sb.length() > 0 && !ends(sb, ' ') && !ends(sb, '('))) sb.append(s);
            if (!s.isEmpty()) prev = i;
        }
        return DecompileCmds.plainDigits(sb.toString().trim());
    }

    private static boolean ends(StringBuilder sb, char c) {
        return sb.length() == 0 || sb.charAt(sb.length() - 1) == c;
    }

    private String textAt(int i) {
        return i < tokens.size() ? tokens.get(i).getText() : "";
    }

    private int nesting(int i) {
        if (tokens.get(i) instanceof ClangCommentToken) return 0;
        return switch (textAt(i)) {
            case "(", "[" -> 1;
            case ")", "]" -> -1;
            default -> 0;
        };
    }

    // ── the control structure ──────────────────────────────────────────────
    // `c` is a position in `code`; each reader returns the one after it.

    private boolean is(int c, String s) {
        return c < code.length && textAt(code[c]).equals(s);
    }

    private int statement(int c, Frame f) {
        if (c >= code.length) return c;
        if (++depth > DEEPEST) {
            depth--;
            return simple(c, f);
        }
        try {
            if (tokens.get(code[c]) instanceof ClangLabelToken && is(c + 1, ":")) return c + 2;
            return switch (textAt(code[c])) {
                case "{" -> block(c + 1, f, null);
                case "if" -> {
                    int body = header(c, f);
                    String test = between(c + 1, body);
                    int next = statement(body, new Frame(f, "if " + test));
                    yield is(next, "else") ? statement(next + 1, new Frame(f, "if (!" + test + ")")) : next;
                }
                case "while", "for" -> {
                    int body = header(c, f);
                    yield statement(body, new Frame(f, between(c, body)));
                }
                case "switch" -> {
                    int body = header(c, f);
                    yield is(body, "{") ? block(body + 1, f, between(c, body)) : statement(body, f);
                }
                case "do" -> {
                    Frame loop = new Frame(f, "do while");
                    int next = statement(c + 1, loop);
                    if (!is(next, "while")) yield next;
                    int end = header(next, f);
                    loop.text = "do " + between(next, end);
                    yield is(end, ";") ? end + 1 : end;
                }
                default -> simple(c, f);
            };
        } finally {
            depth--;
        }
    }

    /** Statements up to the block's `}`; in a switch's, each after the
     *  `case` it is under. */
    private int block(int c, Frame f, String of) {
        Frame in = f;
        boolean label = false;
        while (c < code.length && !is(c, "}")) {
            if (of != null && (is(c, "case") || is(c, "default"))) {
                int end = c;
                while (end < code.length && !is(end, ":")) end++;
                String name = between(c, end);
                in = label && in != f ? new Frame(f, in.text + ", " + name.replaceFirst("^case ", ""))
                    : new Frame(f, of + " " + name);
                label = true;
                c = end + 1;
                continue;
            }
            label = false;
            int next = statement(c, in);
            c = Math.max(next, c + 1);
        }
        return c + 1;
    }

    /** The keyword at `c` and its `(…)`; the position after them. */
    private int header(int c, Frame f) {
        int open = 0, end = c + 1;
        for (; end < code.length; end++) {
            open += nesting(code[end]);
            if (open == 0) break;
        }
        end = Math.min(end + 1, code.length);
        for (int i = c; i < end; i++) place(i, c, end, f);
        return end;
    }

    private int simple(int c, Frame f) {
        int open = 0, end = c;
        for (; end < code.length; end++) {
            open += nesting(code[end]);
            if (open <= 0 && (is(end, ";") || is(end, "}"))) break;
        }
        for (int i = c; i <= end && i < code.length; i++) place(i, c, end, f);
        return is(end, ";") ? end + 1 : end;
    }

    /** The token at `c` is in the statement [a, b) of `code`, under `f`. */
    private void place(int c, int a, int b, Frame f) {
        from[code[c]] = code[a];
        to[code[c]] = b < code.length ? code[b] : tokens.size();
        under[code[c]] = f;
    }

    private String between(int a, int b) {
        return a >= code.length ? "" : text(code[a], b < code.length ? code[b] : tokens.size());
    }
}
