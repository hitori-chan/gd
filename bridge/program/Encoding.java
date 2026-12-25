package bridge.program;

import java.util.List;

import ghidra.app.plugin.assembler.AssemblySelector;
import ghidra.app.plugin.assembler.AssemblySemanticException;
import ghidra.app.plugin.assembler.sleigh.sem.AssemblyPatternBlock;
import ghidra.app.plugin.assembler.sleigh.sem.AssemblyResolutionResults;
import ghidra.app.plugin.assembler.sleigh.sem.AssemblyResolvedPatterns;

/** Which of an instruction's encodings Ghidra's assembler takes: the
 *  shortest. On x86 a text has two that differ in more than length: `CALL`,
 *  `JMP` and `PUSH` of a number print no size, and behind the prefix 66h are
 *  the processor's other size, which cuts the address off at 16 bits. The
 *  one without is meant. */
public final class Encoding extends AssemblySelector {
    private static final byte OTHER_SIZE = 0x66;

    @Override
    protected List<AssemblyResolvedPatterns> filterCompatibleAndSort(AssemblyResolutionResults all, AssemblyPatternBlock ctx)
            throws AssemblySemanticException {
        List<AssemblyResolvedPatterns> sorted = super.filterCompatibleAndSort(all, ctx);
        List<AssemblyResolvedPatterns> plain = sorted.stream().filter(e -> e.getInstruction().getVals()[0] != OTHER_SIZE).toList();
        return plain.isEmpty() ? sorted : plain;
    }
}
