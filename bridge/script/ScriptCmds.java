package bridge.script;

import java.io.*;
import java.net.URL;
import java.net.URLClassLoader;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Map;

import com.google.gson.JsonArray;
import com.google.gson.JsonObject;

import bridge.Err;
import bridge.Json;
import bridge.Main;
import bridge.Registry;
import bridge.Req;

import ghidra.app.script.GhidraScript;
import ghidra.app.script.GhidraState;
import ghidra.app.script.ScriptControls;
import ghidra.program.model.listing.Program;
import ghidra.util.exception.CancelledException;

/** User GhidraScripts: compiled here, run from their class files. */
public final class ScriptCmds {
    private ScriptCmds() {}

    public static void register(Registry r) {
        r.project("script_compile", "Compile a GhidraScript (.java) into a directory", ScriptCmds::compile);
        r.project("script_run", "Run a compiled GhidraScript (.class) on the current program", ScriptCmds::run);
    }

    /** `source` into class files in `out`, against what they will run on. */
    private static JsonObject compile(Req r) throws Exception {
        String helpers = r.opt("sourcepath");
        Map<String, byte[]> classes = JavaCompile.stoppable(
            JavaCompile.file(new File(r.str("source")), helpers == null ? null : new File(helpers)));
        Path out = Path.of(r.str("out"));
        for (Map.Entry<String, byte[]> c : classes.entrySet()) {
            Path f = out.resolve(c.getKey().replace('.', '/') + ".class");
            Files.createDirectories(f.getParent());
            Files.write(f, c.getValue());
        }
        return Json.obj("classes", classes.size());
    }

    private static JsonObject run(Req r) throws Exception {
        String path = r.str("path");
        File f = new File(path).getAbsoluteFile();
        if (!f.isFile()) throw Err.badArgs("script not found: " + path);
        if (!f.getName().endsWith(".class")) throw Err.badArgs("script must be a compiled .class file: " + path);
        String className = f.getName().substring(0, f.getName().length() - ".class".length());
        String[] scriptArgs = r.strs("args");
        String output;
        CancelChecks.monitor = r.m;
        try (URLClassLoader cl = new URLClassLoader(new URL[] {f.getParentFile().toURI().toURL()},
                Main.class.getClassLoader())) {
            Class<?> c;
            try {
                c = cl.loadClass(className);
            } catch (ClassNotFoundException | LinkageError e) {
                throw Err.badArgs("cannot load script class " + className + ": " + e);
            }
            if (!GhidraScript.class.isAssignableFrom(c)) throw Err.badArgs("script must extend GhidraScript: " + className);
            GhidraScript user = (GhidraScript) c.getDeclaredConstructor().newInstance();
            user.setScriptArgs(scriptArgs == null ? new String[0] : scriptArgs);
            Program target = r.prog != null ? r.programs.get(r.prog) : r.programs.current();
            GhidraState state = new GhidraState(null, r.programs.project, target, null, null, null);
            ByteArrayOutputStream bos = new ByteArrayOutputStream();
            PrintWriter pw = new PrintWriter(bos, true, StandardCharsets.UTF_8);
            ScriptControls out = new ScriptControls(pw, pw, r.m);
            user.set(state, out);
            long before = target == null ? 0 : target.getModificationNumber();
            try {
                user.execute(state, out);
            } catch (CancelledException e) {
                throw e;
            } catch (VirtualMachineError e) {
                throw e; // out of memory, say, which the lane reports
            } catch (Throwable e) {
                // Where in the script, and what it printed before failing.
                pw.flush();
                String printed = bos.toString(StandardCharsets.UTF_8).strip();
                throw Err.internal("script " + className + " failed: " + cause(e) + at(e, className)
                    + (printed.isEmpty() ? "" : "\noutput before the failure:\n" + printed))
                    .hint(target == null || target.getModificationNumber() == before ? null
                        : "what it changed before that stays: `gd undo` takes it back");
            } finally {
                pw.flush();
            }
            output = bos.toString(StandardCharsets.UTF_8);
        }
        int most = 16 << 20;
        if (output.length() > most) {
            output = output.substring(0, most);
            r.notes.add("the output is cut at 16 MB");
        }

        String[] expects = r.strs("expect");
        boolean allowEmpty = r.bool("allow_empty", false);
        JsonArray artifacts = new JsonArray();
        for (String spec : expects == null ? new String[0] : expects) {
            String ep = spec;
            int minRows = 0;
            int colon = spec.lastIndexOf(':');
            if (colon > 0 && spec.substring(colon + 1).matches("\\d+")) {
                ep = spec.substring(0, colon);
                minRows = Integer.parseInt(spec.substring(colon + 1));
            }
            File ef = new File(ep);
            if (!ef.isFile()) throw Err.internal("expected artifact missing: " + ep);
            long rowsN = countLines(ef);
            if (!allowEmpty && (rowsN == 0 || rowsN < minRows)) {
                throw Err.internal("expected artifact too small: " + ep + " (" + rowsN + " rows, need >= " + minRows + ")");
            }
            artifacts.add(Json.obj("path", ef.getAbsolutePath(), "rows", rowsN));
        }
        JsonObject d = Json.obj("output", output);
        if (!artifacts.isEmpty()) d.add("artifacts", artifacts);
        return d;
    }

    /** The exception that says what went wrong: past reflection and
     *  wrapper layers (InvocationTargetException…) to the root cause. */
    private static String cause(Throwable e) {
        Throwable t = e;
        while (t.getCause() != null && t.getCause() != t) t = t.getCause();
        String s = t.toString();
        // runScript() needs Ghidra's OSGi script host, which gd does not run.
        for (Throwable c = e; c != null; c = c.getCause() == c ? null : c.getCause()) {
            for (StackTraceElement el : c.getStackTrace()) {
                if (el.getMethodName().equals("runScript") && el.getClassName().endsWith("GhidraScript")) {
                    return "it calls runScript(), which gd does not support (one script at a time: run the "
                        + "other script first, then this one)";
                }
            }
        }
        return s;
    }

    /** " (Foo.java:12)": the script's own frame of `e`, if any. */
    private static String at(Throwable e, String className) {
        for (Throwable t = e; t != null; t = t.getCause()) {
            for (StackTraceElement el : t.getStackTrace()) {
                String c = el.getClassName();
                if ((c.equals(className) || c.startsWith(className + "$")) && el.getLineNumber() > 0) {
                    return " (" + el.getFileName() + ":" + el.getLineNumber() + ")";
                }
            }
        }
        return "";
    }

    private static long countLines(File f) throws IOException {
        long n = 0;
        int last = '\n';
        try (InputStream in = new BufferedInputStream(new FileInputStream(f))) {
            for (int b; (b = in.read()) != -1; last = b) if (b == '\n') n++;
        }
        return last != '\n' ? n + 1 : n;
    }
}
