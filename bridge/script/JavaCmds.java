package bridge.script;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.OutputStream;
import java.io.PrintStream;
import java.lang.reflect.Array;
import java.lang.reflect.RecordComponent;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.*;
import java.util.concurrent.Callable;
import java.util.stream.BaseStream;

import javax.tools.Diagnostic;

import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.google.gson.JsonNull;
import com.google.gson.JsonObject;
import com.google.gson.JsonPrimitive;
import com.sun.source.tree.AssignmentTree;
import com.sun.source.tree.BlockTree;
import com.sun.source.tree.ClassTree;
import com.sun.source.tree.CompoundAssignmentTree;
import com.sun.source.tree.ExpressionTree;
import com.sun.source.tree.IfTree;
import com.sun.source.tree.MethodInvocationTree;
import com.sun.source.tree.MethodTree;
import com.sun.source.tree.ReturnTree;
import com.sun.source.tree.Tree;
import com.sun.source.tree.UnaryTree;

import bridge.Err;
import bridge.Json;
import bridge.Registry;
import bridge.Req;
import bridge.program.Bytes;
import bridge.program.Names;

import ghidra.framework.model.TransactionInfo;
import ghidra.program.model.data.DataType;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Program;
import ghidra.program.model.symbol.Symbol;
import ghidra.util.exception.CancelledException;

/** `gd java`: Java statements run on the program, compiled in the bridge. */
public final class JavaCmds {
    private JavaCmds() {}

    public static void register(Registry r) {
        r.prog("java", "Run Java statements on the program; the last expression is the answer", JavaCmds::run);
    }

    /** Code as it runs, and its lines. */
    private record Code(Map<String, byte[]> classes, JavaSource source, JavaSource.Unit unit) {}

    /** The last codes that compiled, by their text. */
    private static final Map<String, Code> CACHE = new LinkedHashMap<>(16, 0.75f, true) {
        @Override protected boolean removeEldestEntry(Map.Entry<String, Code> e) { return size() > 64; }
    };

    /** One transaction, one `undo`: what the code wrote stays when it ends,
     *  and none of it when it throws or is cancelled. */
    private static JsonObject run(Req r) throws Exception {
        String text = r.str("code"), title = r.opt("title");
        Code code = CACHE.get(text);
        if (code == null) CACHE.put(text, code = compile(text));
        Output printed = new Output();
        ClassLoader loader = JavaCompile.loader(code.classes);
        PrintStream stdout = System.out, out = new PrintStream(new Own(printed, stdout, Thread.currentThread(), loader), true, StandardCharsets.UTF_8);
        JavaScope.enter(r, out);
        CancelChecks.monitor = r.m;
        System.setOut(out);
        try {
            Callable<?> c = (Callable<?>) loader.loadClass(JavaSource.CLASS)
                .getDeclaredConstructor().newInstance();
            TransactionInfo[] tx = new TransactionInfo[1];
            JsonObject d = r.tx("Run Java" + (title == null ? "" : ": " + title), () -> {
                tx[0] = r.p.getCurrentTransactionInfo();
                int first = r.p.startTransaction("");
                try {
                    JsonObject a = answer(r, c.call());
                    r.checkCancelled(); // the code may have caught it
                    return a;
                } finally {
                    endAll(r.p, first);
                }
            });
            if (tx[0].getStatus() == TransactionInfo.Status.ABORTED) {
                r.notes.add("nothing it wrote is kept: it ended a transaction with false");
            }
            if (printed.cut) r.notes.add("the output is cut at " + Output.LIMIT / (1 << 20) + " MB");
            return printed.size() == 0 ? d : Json.put(d, "output", printed.text());
        } catch (Throwable t) {
            Err e = r.m.isCancelled() ? new Err(Err.Code.CANCELLED, "what it wrote is rolled back") : thrown(code, t);
            e.output = printed.size() == 0 ? null : printed.text();
            throw e;
        } finally {
            System.setOut(stdout);
            JavaScope.leave();
        }
    }

    /** End the transactions from `first` on that are open: one the code
     *  started and left so (it threw) would hold back every later write. */
    private static void endAll(Program p, int first) {
        for (int id = p.startTransaction(""); id >= first; id--) {
            try {
                p.endTransaction(id, true);
            } catch (IllegalStateException e) {
                // the code ended this one
            }
        }
    }

    /** The standard output while code runs, which is the process's. What its
     *  own thread prints is the code's, and what a class of this run's does
     *  in another, be it a pool's of Ghidra's or Java's. The rest, Ghidra's
     *  or an earlier run's, goes on to where it did. */
    private static final class Own extends OutputStream {
        private static final StackWalker STACK =
            StackWalker.getInstance(Set.of(StackWalker.Option.RETAIN_CLASS_REFERENCE, StackWalker.Option.SHOW_HIDDEN_FRAMES));
        private final Output printed;
        private final PrintStream stdout;
        private final Thread lane;
        private final ClassLoader loader;

        Own(Output printed, PrintStream stdout, Thread lane, ClassLoader loader) {
            this.printed = printed;
            this.stdout = stdout;
            this.lane = lane;
            this.loader = loader;
        }

        private OutputStream of() {
            boolean own = Thread.currentThread() == lane
                || STACK.walk(all -> all.anyMatch(f -> f.getDeclaringClass().getClassLoader() == loader));
            return own ? printed : stdout;
        }

        @Override public void write(int b) throws IOException { of().write(b); }

        @Override public void write(byte[] b, int off, int len) throws IOException { of().write(b, off, len); }

        @Override public void flush() throws IOException { of().flush(); }
    }

    /** What the code prints. */
    private static final class Output extends ByteArrayOutputStream {
        static final int LIMIT = 16 << 20;
        boolean cut;

        @Override public synchronized void write(int b) {
            if (count < LIMIT) super.write(b);
            else cut = true;
        }

        @Override public synchronized void write(byte[] b, int off, int len) {
            int n = Math.min(len, LIMIT - count);
            super.write(b, off, n);
            cut |= n < len;
        }

        String text() { return toString(StandardCharsets.UTF_8); }
    }

    // ── compiling ──────────────────────────────────────────────────────────

    /** The code compiled, with its last expression as the answer when it
     *  ends in one that has a value. */
    private static Code compile(String text) throws IOException {
        JavaSource src = new JavaSource(text);
        JavaSource.Unit plain = src.unit(-1), unit = null;
        JavaCompile.Result best = null;
        ExpressionTree answer = null;
        for (int tail : src.tails()) {
            JavaSource.Unit u = src.unit(tail);
            JavaCompile.Result parsed = JavaCompile.parse(JavaSource.CLASS, u.text());
            if (best == null || parsed.errors().size() < best.errors().size()) {
                best = parsed;
                unit = u;
            }
            if (!parsed.ok()) continue;
            answer = answer(parsed);
            break;
        }
        if (answer == null) {
            JavaCompile.Result parsed = JavaCompile.parse(JavaSource.CLASS, plain.text());
            // Neither reads as Java: the reading with the fewest errors.
            if (!parsed.ok() && best != null && best.errors().size() < parsed.errors().size()) throw refused(src, unit, best);
            if (!parsed.ok()) throw refused(src, plain, parsed);
            unit = plain;
        }
        JavaCompile.Result made = JavaCompile.compile(JavaSource.CLASS, unit.text());
        if (!made.ok() && answer instanceof MethodInvocationTree) {
            // A call that returns nothing: a statement like any other.
            unit = plain;
            made = JavaCompile.compile(JavaSource.CLASS, unit.text());
        }
        if (!made.ok()) throw refused(src, unit, made);
        return new Code(JavaCompile.stoppable(made.classes()), src, unit);
    }

    /** The expression the class returns last, if its value is an answer: an
     *  assignment's isn't, nor is there one of a print. */
    private static ExpressionTree answer(JavaCompile.Result parsed) {
        ClassTree c = (ClassTree) parsed.unit().getTypeDecls().getLast();
        MethodTree call = (MethodTree) c.getMembers().stream()
            .filter(m -> m instanceof MethodTree t && t.getName().contentEquals("call")).findFirst().orElseThrow();
        BlockTree body = (BlockTree) ((IfTree) call.getBody().getStatements().getFirst()).getThenStatement();
        ExpressionTree e = ((ReturnTree) body.getStatements().getLast()).getExpression();
        boolean none = e instanceof AssignmentTree || e instanceof CompoundAssignmentTree
            || (e instanceof UnaryTree u && Set.of(Tree.Kind.PREFIX_INCREMENT, Tree.Kind.PREFIX_DECREMENT,
                Tree.Kind.POSTFIX_INCREMENT, Tree.Kind.POSTFIX_DECREMENT).contains(u.getKind()))
            || (e instanceof MethodInvocationTree m && m.getMethodSelect().toString().matches("(?:System\\.out\\.)?print(?:ln|f)?"));
        return none ? null : e;
    }

    // ── errors ─────────────────────────────────────────────────────────────

    /** javac's errors, each with its line of the code. */
    private static Err refused(JavaSource src, JavaSource.Unit unit, JavaCompile.Result made) {
        JsonArray at = new JsonArray();
        // A syntax error may leave the answer read as a statement.
        List<? extends Diagnostic<?>> real = made.errors().stream().filter(d -> !d.getCode().endsWith("not.stmt")).toList();
        for (Diagnostic<?> d : real.isEmpty() ? made.errors() : real) at.add(Json.obj("line", src.line(unit, d.getLineNumber()), "msg", said(d)));
        Err e = Err.badArgs(at.get(0).getAsJsonObject().get("msg").getAsString());
        e.at = at;
        JavaTips.of(made).forEach(e::hint);
        return e;
    }

    /** javac's message on one line: "cannot find symbol: method getNam() in
     *  variable f of type Function". */
    private static String said(Diagnostic<?> d) {
        String[] l = JavaTips.plain(d.getMessage(Locale.ROOT)).strip().split("\\s*\\n\\s*");
        // Which of a method's forms fails how: the tips list what they take.
        if (d.getCode().endsWith("cant.apply.symbols")) return l[0];
        StringBuilder s = new StringBuilder(l[0].replaceFirst("[;:]$", ""));
        for (int i = 1; i < l.length; i++) {
            String x = l[i].replaceAll("\\s+", " ");
            if (x.startsWith("symbol: ")) s.append(": ").append(x.substring(8));
            else if (!x.startsWith("location: ")) s.append("; ").append(x);
            else if (!x.equals("location: class " + JavaSource.CLASS)) s.append(" in ").append(x.substring(10));
        }
        return s.toString();
    }

    /** An exception out of the code, with the innermost of its lines there;
     *  an error of gd's keeps its code and tips. */
    private static Err thrown(Code code, Throwable t) {
        Err e = t instanceof Err own ? own : Err.internal(message(t));
        if (e != t) e.initCause(t);
        for (Throwable x = t; x != null && e.at == null; x = x.getCause()) {
            for (StackTraceElement f : x.getStackTrace()) {
                if (!(JavaSource.CLASS + ".java").equals(f.getFileName()) || f.getLineNumber() <= 0) continue;
                e.at = new JsonArray();
                e.at.add(Json.obj("line", code.source.line(code.unit, f.getLineNumber()), "msg", e.getMessage()));
                break;
            }
        }
        return e;
    }

    /** "NullPointerException: …", and what caused it when it doesn't say. */
    private static String message(Throwable t) {
        String m = t.getClass().getSimpleName() + (t.getMessage() == null ? "" : ": " + t.getMessage());
        Throwable root = t;
        while (root.getCause() != null && root.getCause() != root) root = root.getCause();
        boolean told = root == t || (root.getMessage() != null && m.contains(root.getMessage()));
        return told ? m : m + " (" + root.getClass().getSimpleName() + (root.getMessage() == null ? "" : ": " + root.getMessage()) + ")";
    }

    // ── the answer ─────────────────────────────────────────────────────────

    /** `rows` for a list of maps, `object` for a map, else `value`; none of
     *  them for null. */
    private static JsonObject answer(Req r, Object v) throws CancelledException {
        JsonElement e = json(r, v, 0);
        if (e.isJsonNull()) return new JsonObject();
        if (e.isJsonObject()) return Json.obj("object", e);
        if (e instanceof JsonArray a && a.asList().stream().allMatch(JsonElement::isJsonObject)) return Json.rows(a);
        return Json.obj("value", e);
    }

    private static JsonElement json(Req r, Object v, int depth) throws CancelledException {
        r.checkCancelled(); // a stream may have no end
        if (depth > 20) return new JsonPrimitive(String.valueOf(v));
        return switch (v) {
            case null -> JsonNull.INSTANCE;
            case JsonElement e -> e;
            case Boolean b -> new JsonPrimitive(b);
            case Double d when !Double.isFinite(d) -> new JsonPrimitive(d.toString());
            case Float f when !Float.isFinite(f) -> new JsonPrimitive(f.toString());
            case BigInteger n when n.bitLength() > 63 -> new JsonPrimitive(n.toString());
            case Number n -> new JsonPrimitive(n);
            case byte[] b -> new JsonPrimitive(Bytes.toHex(b));
            case Function f -> new JsonPrimitive(Names.qn(f));
            case Symbol s -> new JsonPrimitive(Names.qn(s));
            case DataType t -> new JsonPrimitive(t.getName());
            case Path x -> new JsonPrimitive(x.toString()); // an Iterable of itself
            case Optional<?> o -> json(r, o.orElse(null), depth);
            case Map<?, ?> m -> {
                JsonObject o = new JsonObject();
                for (Map.Entry<?, ?> x : m.entrySet()) {
                    JsonElement k = json(r, x.getKey(), 20);
                    o.add(k.isJsonPrimitive() ? k.getAsString() : k.toString(), json(r, x.getValue(), depth + 1));
                }
                yield o;
            }
            case Record x -> {
                JsonObject o = new JsonObject();
                for (RecordComponent c : x.getClass().getRecordComponents()) {
                    try {
                        c.getAccessor().setAccessible(true);
                        o.add(c.getName(), json(r, c.getAccessor().invoke(x), depth + 1));
                    } catch (ReflectiveOperationException e) {
                        throw Err.internal(message(e.getCause() == null ? e : e.getCause()));
                    }
                }
                yield o;
            }
            case Iterable<?> i -> list(r, i.iterator(), depth);
            case Iterator<?> i -> list(r, i, depth);
            case BaseStream<?, ?> s -> list(r, s.iterator(), depth);
            default -> {
                if (!v.getClass().isArray()) yield new JsonPrimitive(v.toString());
                JsonArray a = new JsonArray();
                for (int i = 0; i < Array.getLength(v); i++) a.add(json(r, Array.get(v, i), depth + 1));
                yield a;
            }
        };
    }

    private static JsonArray list(Req r, Iterator<?> i, int depth) throws CancelledException {
        JsonArray a = new JsonArray();
        while (i.hasNext()) a.add(json(r, i.next(), depth + 1));
        return a;
    }
}
