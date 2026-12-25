package bridge.script;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.IOException;
import java.io.OutputStream;
import java.io.StringWriter;
import java.io.UncheckedIOException;
import java.net.URI;
import java.util.*;

import javax.tools.Diagnostic;
import javax.tools.DiagnosticCollector;
import javax.tools.FileObject;
import javax.tools.ForwardingJavaFileManager;
import javax.tools.JavaCompiler;
import javax.tools.JavaFileObject;
import javax.tools.SimpleJavaFileObject;
import javax.tools.StandardJavaFileManager;
import javax.tools.StandardLocation;
import javax.tools.ToolProvider;

import com.sun.source.tree.CompilationUnitTree;
import com.sun.source.util.JavacTask;

import bridge.Err;

/** javac inside the bridge, against the class path the bridge runs on
 *  (Ghidra's jars and gd's own classes). The jars stay open from one compile
 *  to the next: the first takes about a second, the others a tenth. On the
 *  lane only. */
public final class JavaCompile {
    private JavaCompile() {}

    /** What a compile made: classes by name, or the errors, with the trees
     *  they are about. */
    record Result(Map<String, byte[]> classes, List<Diagnostic<? extends JavaFileObject>> errors, JavacTask task,
                  CompilationUnitTree unit) {
        boolean ok() { return errors.isEmpty(); }
    }

    private static JavaCompiler javac;
    private static StandardJavaFileManager files;

    /** The class path's files, its jars open. */
    static StandardJavaFileManager files() throws IOException {
        if (files != null) return files;
        javac = ToolProvider.getSystemJavaCompiler();
        if (javac == null) throw Err.badState("this Java has no compiler").hint("Ghidra needs a full JDK (`gd doctor`)");
        StandardJavaFileManager fm = javac.getStandardFileManager(null, Locale.ROOT, null);
        List<File> cp = new ArrayList<>();
        // Ghidra's class loader keeps the property up to date.
        for (String f : System.getProperty("java.class.path").split(File.pathSeparator)) {
            if (!f.isEmpty() && new File(f).exists()) cp.add(new File(f));
        }
        fm.setLocation(StandardLocation.CLASS_PATH, cp);
        fm.setLocation(StandardLocation.SOURCE_PATH, List.of()); // else javac looks for sources in every jar
        return files = fm;
    }

    /** `text` parsed only: its syntax errors and its tree. */
    static Result parse(String name, String text) throws IOException {
        return run(name, text, false);
    }

    /** `text`, the source of the class `name`, compiled. */
    static Result compile(String name, String text) throws IOException {
        return run(name, text, true);
    }

    /** The classes of a source file, and of the helpers it uses in
     *  `sourcepath` (null: none); or an error with javac's own text. */
    static Map<String, byte[]> file(File source, File sourcepath) throws IOException {
        StandardJavaFileManager fm = files();
        InMemory out = new InMemory(fm);
        StringWriter said = new StringWriter();
        fm.setLocation(StandardLocation.SOURCE_PATH, sourcepath == null ? List.of() : List.of(sourcepath));
        try {
            boolean ok = javac.getTask(said, out, null, List.of("-nowarn", "-g"), null,
                fm.getJavaFileObjects(source)).call();
            if (!ok) throw Err.badArgs(said.toString().strip());
        } finally {
            fm.setLocation(StandardLocation.SOURCE_PATH, List.of());
        }
        return out.classes();
    }

    private static Result run(String name, String text, boolean generate) throws IOException {
        DiagnosticCollector<JavaFileObject> said = new DiagnosticCollector<>();
        InMemory out = new InMemory(files());
        JavacTask task = (JavacTask) javac.getTask(null, out, said, List.of("-g", "-Xlint:none"), null,
            List.of(new Source(name, text)));
        CompilationUnitTree unit = task.parse().iterator().next();
        if (generate) {
            task.analyze();
            if (errors(said).isEmpty()) task.generate();
        }
        return new Result(out.classes(), errors(said), task, unit);
    }

    private static List<Diagnostic<? extends JavaFileObject>> errors(DiagnosticCollector<JavaFileObject> said) {
        return said.getDiagnostics().stream().filter(d -> d.getKind() == Diagnostic.Kind.ERROR).toList();
    }

    private static final class Source extends SimpleJavaFileObject {
        private final String text;

        Source(String name, String text) {
            super(URI.create("string:///" + name + ".java"), Kind.SOURCE);
            this.text = text;
        }

        @Override public CharSequence getCharContent(boolean ignoreEncodingErrors) { return text; }
    }

    /** Class files kept in memory. */
    private static final class InMemory extends ForwardingJavaFileManager<StandardJavaFileManager> {
        private final Map<String, ByteArrayOutputStream> out = new LinkedHashMap<>();

        InMemory(StandardJavaFileManager fm) { super(fm); }

        @Override public JavaFileObject getJavaFileForOutput(Location l, String name, JavaFileObject.Kind kind, FileObject from) {
            return new SimpleJavaFileObject(URI.create("mem:///" + name.replace('.', '/') + kind.extension), kind) {
                @Override public OutputStream openOutputStream() {
                    ByteArrayOutputStream b = new ByteArrayOutputStream();
                    out.put(name, b);
                    return b;
                }
            };
        }

        Map<String, byte[]> classes() {
            Map<String, byte[]> m = new LinkedHashMap<>();
            out.forEach((name, b) -> m.put(name, b.toByteArray()));
            return m;
        }
    }

    /** `classes` as they run: they stop when their job is cancelled. */
    static Map<String, byte[]> stoppable(Map<String, byte[]> classes) {
        ClassLoader bridge = JavaCompile.class.getClassLoader();
        Map<String, byte[]> out = new LinkedHashMap<>();
        classes.forEach((name, b) -> out.put(name, CancelChecks.into(b, c -> {
            byte[] own = classes.get(c.replace('/', '.'));
            if (own != null) return own;
            try (var in = bridge.getResourceAsStream(c + ".class")) {
                return in == null ? null : in.readAllBytes();
            } catch (IOException e) {
                throw new UncheckedIOException(e);
            }
        })));
        return out;
    }

    /** A loader of `classes`, over the bridge's own. */
    static ClassLoader loader(Map<String, byte[]> classes) {
        return new ClassLoader(JavaCompile.class.getClassLoader()) {
            @Override protected Class<?> findClass(String name) throws ClassNotFoundException {
                byte[] b = classes.get(name);
                if (b == null) throw new ClassNotFoundException(name);
                return defineClass(name, b, 0, b.length);
            }
        };
    }
}
