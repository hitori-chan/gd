package bridge.program;

import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;

import ghidra.app.plugin.processors.sleigh.SleighCompilerSpecDescription;
import ghidra.program.database.SpecExtension;
import ghidra.program.model.lang.CompilerSpec;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Program;
import ghidra.util.task.TaskMonitor;

/** Calling conventions a program has besides its compiler's, made of that
 *  one's specification. A decompiler reads them when it opens the program. */
public final class Conventions {
    private Conventions() {}

    /** 64-bit PowerPC's, version 2 of its ABI (recover/GlobalEntries). */
    public static final String ELFV2 = "__elfv2";

    /** The default one, as the specification has it: `<prototype name="…"`
     *  up to `</prototype>`. */
    public static String own(Program p) throws IOException {
        if (!(p.getCompilerSpec().getCompilerSpecDescription() instanceof SleighCompilerSpecDescription d)) throw new IOException("no file");
        String all;
        try (InputStream s = d.getFile().getInputStream()) {
            all = new String(s.readAllBytes(), StandardCharsets.UTF_8);
        }
        String own = "<prototype name=\"" + p.getCompilerSpec().getDefaultCallingConvention().getName() + "\"", last = "</prototype>";
        int start = all.indexOf(own), end = all.indexOf(last, start);
        if (start < 0 || end < 0) throw new IOException("no " + own);
        return all.substring(start, end + last.length());
    }

    /** Add the default one, changed to `xml`, as `name`. */
    public static void add(Program p, String name, String xml) throws Exception {
        String named = xml.replaceFirst("name=\"[^\"]*\"", "name=\"" + name + "\"");
        new SpecExtension(p).addReplaceCompilerSpecExtension(named, TaskMonitor.DUMMY);
    }

    public static boolean has(Program p, String name) {
        return p.getCompilerSpec().getCallingConvention(name) != null;
    }

    /** Nobody chose a convention for `f`. */
    public static boolean unset(Function f) {
        String has = f.getCallingConventionName();
        return has.equals(CompilerSpec.CALLING_CONVENTION_unknown) || has.equals(CompilerSpec.CALLING_CONVENTION_default)
            || has.equals(f.getProgram().getCompilerSpec().getDefaultCallingConvention().getName());
    }
}
