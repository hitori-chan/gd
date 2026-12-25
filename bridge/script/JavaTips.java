package bridge.script;

import java.io.IOException;
import java.lang.reflect.Method;
import java.util.*;
import java.util.function.ToIntFunction;
import java.util.function.ToLongFunction;
import java.util.regex.Pattern;
import java.util.stream.Stream;

import javax.lang.model.element.Element;
import javax.lang.model.element.ElementKind;
import javax.lang.model.element.ExecutableElement;
import javax.lang.model.element.Modifier;
import javax.lang.model.element.PackageElement;
import javax.lang.model.element.TypeElement;
import javax.lang.model.type.TypeMirror;
import javax.lang.model.type.TypeVariable;
import javax.lang.model.util.ElementFilter;
import javax.tools.Diagnostic;
import javax.tools.JavaFileObject;
import javax.tools.StandardLocation;

import com.sun.source.tree.CompilationUnitTree;
import com.sun.source.tree.ExpressionTree;
import com.sun.source.tree.IdentifierTree;
import com.sun.source.tree.MemberSelectTree;
import com.sun.source.tree.MethodInvocationTree;
import com.sun.source.tree.ReturnTree;
import com.sun.source.tree.Scope;
import com.sun.source.tree.StatementTree;
import com.sun.source.tree.Tree;
import com.sun.source.util.SourcePositions;
import com.sun.source.util.TreePath;
import com.sun.source.util.TreePathScanner;
import com.sun.source.util.Trees;

import bridge.program.Suggest;

/** What `gd java` code may have meant by a name javac can't find, or by
 *  arguments a method doesn't take: the close names, with what they take
 *  (`Function.getName(boolean) -> String`). Error paths only. */
public final class JavaTips {
    private static final int NAMES = 3, TIPS = 6;

    /** Where a bare `getFunctionAt(…)`, as a GhidraScript has it, may be. */
    private static final List<String> OWNERS = List.of("getFunctionManager", "getListing", "getSymbolTable",
        "getMemory", "getReferenceManager", "getDataTypeManager", "getAddressFactory");

    private final JavaCompile.Result r;
    private final Trees trees;

    private JavaTips(JavaCompile.Result r) {
        this.r = r;
        trees = Trees.instance(r.task());
    }

    /** The ways on for the first of the errors that has any. */
    static List<String> of(JavaCompile.Result r) {
        JavaTips t = new JavaTips(r);
        for (Diagnostic<? extends JavaFileObject> d : r.errors()) {
            List<String> tips;
            try {
                tips = t.about(d);
            } catch (IOException | RuntimeException e) {
                continue; // the error itself still says what is wrong
            }
            if (!tips.isEmpty()) return tips.stream().distinct().limit(TIPS).toList();
        }
        return List.of();
    }

    private List<String> about(Diagnostic<?> d) throws IOException {
        if (d.getCode().contains("unreported.exception")) return List.of("a lambda can't throw it; a for loop can");
        TreePath at = find(d.getStartPosition(), d.getEndPosition());
        if (at == null) return List.of();
        String code = d.getCode();
        Tree in = at.getParentPath().getLeaf();
        if (at.getLeaf() instanceof ReturnTree) return List.of("return null; ends the code without an answer");
        if (code.contains("cant.apply") || code.contains("prob.found.req")) return takes(at);
        // A package that isn't there: the class it was to have, where it is.
        if (code.contains("doesnt.exist")) {
            return (in instanceof MemberSelectTree ? in : at.getLeaf()) instanceof MemberSelectTree c
                ? imports(c.getIdentifier().toString(), false) : List.of();
        }
        if (!code.contains("cant.resolve")) return List.of();
        boolean call = in instanceof MethodInvocationTree m && m.getMethodSelect() == at.getLeaf();
        return switch (at.getLeaf()) {
            case MemberSelectTree s -> member(new TreePath(at, s.getExpression()), s.getIdentifier().toString(), call);
            case IdentifierTree i when call -> function(at, i.getName().toString());
            case IdentifierTree i -> name(at, i.getName().toString());
            default -> List.of();
        };
    }

    // ── what the error is about ────────────────────────────────────────────

    /** The innermost tree from `start` to `end`. */
    private TreePath find(long start, long end) {
        ToLongFunction<Tree> from = position("getStartPosition"), to = position("getEndPosition");
        TreePath[] found = new TreePath[1];
        new TreePathScanner<Void, Void>() {
            @Override public Void scan(Tree t, Void v) {
                if (t != null && from.applyAsLong(t) == start && to.applyAsLong(t) == end) {
                    found[0] = new TreePath(getCurrentPath(), t);
                }
                return super.scan(t, v);
            }
        }.scan(new TreePath(r.unit()), null);
        return found[0];
    }

    /** `SourcePositions.which(t)`. JDK 27 has it without the compilation
     *  unit, and is to drop the form that takes one, JDK 25's only one. */
    private ToLongFunction<Tree> position(String which) {
        SourcePositions sp = trees.getSourcePositions();
        Method plain = null, unit = null;
        try {
            plain = SourcePositions.class.getMethod(which, Tree.class);
        } catch (NoSuchMethodException e) {
            try {
                unit = SourcePositions.class.getMethod(which, CompilationUnitTree.class, Tree.class);
            } catch (NoSuchMethodException e2) {
                return t -> Diagnostic.NOPOS;
            }
        }
        Method m = plain != null ? plain : unit;
        boolean alone = plain != null;
        return t -> {
            try {
                return (long) (alone ? m.invoke(sp, t) : m.invoke(sp, r.unit(), t));
            } catch (ReflectiveOperationException e) {
                return Diagnostic.NOPOS;
            }
        };
    }

    /** The type an expression has (`f`), or names (`Address`). */
    private TypeElement type(TreePath e) {
        TypeMirror t = trees.getTypeMirror(e);
        while (t instanceof TypeVariable v) t = v.getUpperBound();
        return t != null && r.task().getTypes().asElement(t) instanceof TypeElement x ? x : null;
    }

    private List<? extends Element> members(TypeElement t) {
        return r.task().getElements().getAllMembers(t).stream()
            .filter(m -> m.getKind() == ElementKind.METHOD || m.getKind().isField())
            .filter(m -> m.getModifiers().contains(Modifier.PUBLIC) || r.task().getElements().getPackageOf(m).isUnnamed())
            .filter(m -> !m.getEnclosingElement().toString().equals("java.lang.Object")).toList();
    }

    // ── tips ───────────────────────────────────────────────────────────────

    /** `name` that `owner` lacks; `call`: a method. */
    private List<String> member(TreePath owner, String name, boolean call) throws IOException {
        if (trees.getElement(owner) instanceof PackageElement p) {
            List<String> in = ElementFilter.typesIn(p.getEnclosedElements()).stream().map(e -> e.getSimpleName().toString()).toList();
            List<String> close = close(in, name).stream().map(n -> p.getQualifiedName() + "." + n).toList();
            return close.isEmpty() ? imports(name, false) : close;
        }
        TypeElement t = type(owner);
        return t == null ? List.of()
            : named(members(t).stream().filter(m -> !call || m.getKind() == ElementKind.METHOD).toList(), name, t.getSimpleName() + ".");
    }

    /** The close ones of `members`, `owner` before each. */
    private static List<String> named(List<? extends Element> members, String name, String owner) {
        List<String> out = new ArrayList<>();
        for (String n : close(members.stream().map(m -> m.getSimpleName().toString()).toList(), name)) {
            members.stream().filter(m -> m.getSimpleName().contentEquals(n)).forEach(m -> out.add(owner + signature(m)));
        }
        return out;
    }

    /** A call of `name(…)` on nothing: a method of the program's managers,
     *  a helper, or one of the code's own. */
    private List<String> function(TreePath at, String name) {
        List<String> out = new ArrayList<>();
        TypeElement program = r.task().getElements().getTypeElement("ghidra.program.model.listing.Program");
        List<Map.Entry<String, TypeElement>> owners = new ArrayList<>(List.of(Map.entry("p.", program)));
        for (ExecutableElement m : ElementFilter.methodsIn(members(program))) {
            if (OWNERS.contains(m.getSimpleName().toString()) && m.getParameters().isEmpty()
                    && r.task().getTypes().asElement(m.getReturnType()) instanceof TypeElement t) {
                owners.add(Map.entry("p." + m.getSimpleName() + "().", t));
            }
        }
        for (var o : owners) {
            for (Element m : members(o.getValue())) {
                if (m.getSimpleName().contentEquals(name)) out.add(o.getKey() + signature(m));
            }
        }
        if (!out.isEmpty()) return out;
        List<Element> own = new ArrayList<>(helpers());
        own.addAll(ElementFilter.methodsIn(trees.getScope(at).getEnclosingClass().getEnclosedElements()));
        out.addAll(named(own.stream().filter(m -> m.getKind() == ElementKind.METHOD).toList(), name, ""));
        for (var o : owners) if (out.isEmpty()) out.addAll(named(members(o.getValue()), name, o.getKey()));
        return out;
    }

    private List<? extends Element> helpers() {
        return members(r.task().getElements().getTypeElement(JavaScope.class.getName()));
    }

    /** A variable or a class nothing is called. */
    private List<String> name(TreePath at, String name) throws IOException {
        if (name.equals("currentProgram") || name.equals("program")) return List.of("p: the program");
        List<Element> vars = new ArrayList<>(ElementFilter.fieldsIn(helpers()));
        for (Scope s = trees.getScope(at); s != null; s = s.getEnclosingScope()) {
            for (Element e : s.getLocalElements()) if (e.getKind().isVariable() && !e.toString().matches("this|super")) vars.add(e);
        }
        List<String> out = new ArrayList<>(Character.isUpperCase(name.charAt(0)) ? imports(name, true) : List.of());
        out.addAll(named(vars, name, ""));
        return out;
    }

    /** The class `name` with its import, else (`near`) those in scope close
     *  to it. */
    private static List<String> imports(String name, boolean near) throws IOException {
        List<String> all = new ArrayList<>(), scope = new ArrayList<>();
        for (JavaFileObject f : JavaCompile.files().list(StandardLocation.CLASS_PATH, "", Set.of(JavaFileObject.Kind.CLASS), true)) {
            String c = JavaCompile.files().inferBinaryName(StandardLocation.CLASS_PATH, f);
            int dot = c.lastIndexOf('.');
            if (c.substring(dot + 1).equals(name)) all.add("import " + c + ";");
            else if (dot > 0 && JavaSource.PACKAGES.contains(c.substring(0, dot)) && c.indexOf('$') < 0) scope.add(c.substring(dot + 1));
        }
        // Ghidra's before those of the libraries it ships.
        all.sort(Comparator.comparing((String i) -> !i.startsWith("import ghidra.")).thenComparing(i -> i));
        return all.isEmpty() && near ? close(scope, name) : all.subList(0, Math.min(NAMES, all.size()));
    }

    /** What the method called there takes: `at` is its name or one of its
     *  arguments. */
    private List<String> takes(TreePath at) {
        for (TreePath x = at; x != null && !(x.getLeaf() instanceof StatementTree); x = x.getParentPath()) {
            if (!(x.getParentPath().getLeaf() instanceof MethodInvocationTree call)) continue;
            ExpressionTree called = call.getMethodSelect();
            if (called instanceof MemberSelectTree s) {
                TypeElement t = type(new TreePath(new TreePath(x.getParentPath(), s), s.getExpression()));
                return t == null ? List.of() : members(t).stream().filter(m -> m.getSimpleName().contentEquals(s.getIdentifier()))
                    .map(m -> t.getSimpleName() + "." + signature(m)).toList();
            }
            return helpers().stream().filter(m -> m.getSimpleName().contentEquals(called.toString())).map(JavaTips::signature).toList();
        }
        return List.of();
    }

    // ── names ──────────────────────────────────────────────────────────────

    /** The few of `names` nearest `name`: the same but for case or a getter's
     *  prefix and the least edits away, else those holding it. */
    private static List<String> close(List<String> names, String name) {
        List<String> all = names.stream().distinct().toList();
        String k = key(name), low = name.toLowerCase(Locale.ROOT);
        ToIntFunction<String> edits = n -> Suggest.distance(n.toLowerCase(Locale.ROOT), low, Math.max(1, low.length() / 3));
        List<String> few = Suggest.close(all, name);
        int least = few.stream().mapToInt(edits).min().orElse(0);
        List<String> out = Stream.concat(all.stream().filter(n -> key(n).equals(k)),
            few.stream().filter(n -> edits.applyAsInt(n) == least && least <= Math.max(1, low.length() / 3)))
            .distinct().limit(NAMES).toList();
        return !out.isEmpty() || k.length() < 3 ? out : all.stream().filter(n -> key(n).contains(k))
            .sorted(Comparator.comparingInt(String::length)).limit(NAMES).toList();
    }

    private static final Pattern GETTER = Pattern.compile("^(?:get|is|has)(?=[A-Z])");

    private static String key(String name) {
        return GETTER.matcher(name).replaceFirst("").toLowerCase(Locale.ROOT);
    }

    /** "getName(boolean) -> String"; a variable: "rows: List<String>". */
    private static String signature(Element e) {
        if (!(e instanceof ExecutableElement m)) return e.getSimpleName() + ": " + plain(e.asType());
        List<String> takes = new ArrayList<>(m.getParameters().stream().map(x -> plain(x.asType())).toList());
        if (m.isVarArgs()) takes.add(takes.removeLast().replaceFirst("\\[]$", "..."));
        return m.getSimpleName() + "(" + String.join(", ", takes) + ") -> " + plain(m.getReturnType());
    }

    private static String plain(TypeMirror t) {
        return plain(t.toString());
    }

    /** `s` with its classes' packages left out: "List<Function>". */
    static String plain(String s) {
        return s.replaceAll("\\b(?:[a-z_]\\w*\\.)+(?=[A-Z])", "");
    }
}
