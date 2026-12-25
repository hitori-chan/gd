package bridge.objc;

import java.util.*;

import ghidra.app.cmd.disassemble.DisassembleCommand;
import ghidra.app.cmd.function.CreateFunctionCmd;
import ghidra.app.util.PseudoDisassembler;
import ghidra.app.util.bin.format.objc.objc1.Objc1TypeEncodings;
import ghidra.app.util.bin.format.objc.objc2.Objc2Constants;
import ghidra.framework.options.Options;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.symbol.Namespace;
import ghidra.program.model.symbol.SourceType;
import ghidra.program.model.symbol.SymbolTable;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

/** What gd adds to Ghidra's analysis of Objective-C at import, from the
 *  metadata alone. Ghidra names the classes' methods and gives them their
 *  types; its other analyzer, of the sends, decompiles the whole program
 *  to guess each receiver, and makes the guess a call reference (docs/
 *  ARCHITECTURE.md, Objective-C sends). gd turns that one off and does the
 *  part that needs no guess: the methods Ghidra leaves out, here, and the
 *  sends' types (Prototypes). */
public final class Setup {
    private Setup() {}

    private static final String GUESSES = "Objective-C Message Analyzer";

    /** Before analysis. */
    public static void before(Program p) {
        if (!Metadata.in(p)) return;
        Options o = p.getOptions(Program.ANALYSIS_PROPERTIES);
        int tx = p.startTransaction("gd Objective-C");
        try {
            o.setBoolean(GUESSES, false);
        } finally {
            p.endTransaction(tx, true);
        }
    }

    /** Make functions of the methods analysis left out (those of categories
     *  on another image's class); how many. */
    public static int methods(Program p, TaskMonitor m) throws CancelledException {
        if (!Metadata.in(p)) return 0;
        int n = 0;
        Objc1TypeEncodings types = encodings(p);
        for (Metadata.Cls c : Metadata.of(p).classes.values()) {
            for (Metadata.Method x : c.methods) {
                m.checkCancelled();
                MemoryBlock b = p.getMemory().getBlock(x.at());
                Function f = p.getFunctionManager().getFunctionAt(x.at());
                if (b == null || !b.isExecute() || f != null && f.getSymbol().getSource() != SourceType.DEFAULT) continue;
                if (f == null) {
                    if (x.thumb()) PseudoDisassembler.setTargetContextForDisassembly(p, x.at().add(1));
                    new DisassembleCommand(x.at(), null, true).applyTo(p, m);
                    if (!new CreateFunctionCmd(x.at()).applyTo(p, m)) continue;
                    f = p.getFunctionManager().getFunctionAt(x.at());
                    n++;
                }
                try {
                    f.setName(x.selector(), SourceType.ANALYSIS);
                    f.setParentNamespace(cls(p, x.category() == null ? c.name : c.name + "(" + x.category() + ")"));
                    if (x.types() != null) types.processMethodSignature(p, x.at(), x.types(), null);
                } catch (Exception e) {
                    // the name or the types are as they were: the C is less clear, not wrong
                }
            }
        }
        return n;
    }

    private static Namespace cls(Program p, String name) throws Exception {
        SymbolTable t = p.getSymbolTable();
        Namespace ns = t.getNamespace(name, p.getGlobalNamespace());
        return ns != null ? ns : t.createClass(p.getGlobalNamespace(), name, SourceType.ANALYSIS);
    }

    static Objc1TypeEncodings encodings(Program p) {
        return new Objc1TypeEncodings(p.getDefaultPointerSize(), Objc2Constants.CATEGORY_PATH);
    }
}
