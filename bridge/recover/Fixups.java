package bridge.recover;

import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;

import org.xml.sax.SAXException;

import ghidra.app.plugin.processors.sleigh.SleighException;
import ghidra.framework.store.LockException;
import ghidra.program.database.SpecExtension;
import ghidra.program.model.lang.InjectPayload;
import ghidra.program.model.lang.InjectPayloadCallfixup;
import ghidra.program.model.lang.PcodeInjectLibrary;
import ghidra.program.model.lang.Register;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Program;
import ghidra.program.model.symbol.Symbol;
import ghidra.program.model.symbol.SymbolIterator;
import ghidra.util.Msg;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;
import ghidra.xml.XmlParseException;

/** Before analysis: x86's call fixups, by which Ghidra reads a call of a
 *  known name as what it does. It has none for some of a compiler's helpers,
 *  and has two wrong (12.2). The program gets those it needs of its own. */
public final class Fixups {
    private Fixups() {}

    private static final String THUNK = "__x86_indirect_thunk_";
    /** What traces a function calls first. Ghidra has it do nothing, not
     *  even take its return address off the stack: each parameter there is
     *  taken for the one before it. */
    private static final Map<String, String> TRACES = Map.of("__fentry__", "fentry", "mcount", "mcount");

    public static Void add(Program p, TaskMonitor m) throws CancelledException {
        if (!x86(p)) return null;
        int word = p.getDefaultPointerSize();
        String sp = p.getCompilerSpec().getStackPointer().getName();
        for (String name : TRACES.keySet()) {
            if (p.getSymbolTable().getSymbols(name).hasNext()) add(p, "popped_" + TRACES.get(name), name, sp + " = " + sp + " + " + word + ";", m);
        }
        Set<String> has = targets(p).keySet(), lacks = new TreeSet<>();
        // It has the thunks of all registers but rsi and rdi.
        for (SymbolIterator it = p.getSymbolTable().getSymbolIterator(THUNK + "*", true); it.hasNext(); ) {
            m.checkCancelled();
            String name = it.next().getName();
            if (!has.contains(name)) lacks.add(name);
        }
        for (String name : lacks) {
            Register to = p.getRegister(name.substring(THUNK.length()).toUpperCase(Locale.ROOT));
            if (to != null && to.getMinimumByteSize() == word) add(p, name.substring(2), name, "call [" + to.getName() + "];", m);
        }
        set(p, m);
        return null;
    }

    /** Give the functions there are the fixups for their names, those of the
     *  program's own first. Ghidra's analyzer has that list from the first
     *  program it sees in a process, for all that follow. */
    static void set(Program p, TaskMonitor m) throws CancelledException {
        if (!x86(p)) return;
        for (Map.Entry<String, String> e : targets(p).entrySet()) {
            m.checkCancelled();
            for (Symbol s : p.getSymbolTable().getSymbols(e.getKey())) {
                if (!(s.getObject() instanceof Function f)) continue;
                String has = f.getCallFixup();
                if (has == null || has.equals(TRACES.get(e.getKey())) && !has.equals(e.getValue())) f.setCallFixup(e.getValue());
            }
        }
    }

    static boolean x86(Program p) {
        return p.getLanguage().getProcessor().toString().equals("x86");
    }

    private static void add(Program p, String fixup, String target, String does, TaskMonitor m) {
        String xml = "<callfixup name=\"" + fixup + "\"><target name=\"" + target + "\"/><pcode><body><![CDATA[ " + does + " ]]></body></pcode></callfixup>";
        try {
            new SpecExtension(p).addReplaceCompilerSpecExtension(xml, m);
        } catch (LockException | SleighException | SAXException | XmlParseException e) {
            Msg.warn(Fixups.class, "no call fixup for " + target + ": " + e.getMessage());
        }
    }

    /** The names of what there is a call fixup for, and which: of two the
     *  last by its own name, as Ghidra's analyzer takes them. */
    static Map<String, String> targets(Program p) {
        Map<String, String> out = new TreeMap<>();
        PcodeInjectLibrary known = p.getCompilerSpec().getPcodeInjectLibrary();
        for (String fixup : known.getCallFixupNames()) {
            if (known.getPayload(InjectPayload.CALLFIXUP_TYPE, fixup) instanceof InjectPayloadCallfixup x) {
                for (String name : x.getTargets()) out.put(name, fixup);
            }
        }
        return out;
    }
}
