package bridge.program;

import java.util.Collection;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CancellationException;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.FutureTask;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;

import bridge.Err;

import ghidra.app.plugin.assembler.Assembler;
import ghidra.app.plugin.assembler.AssemblySelector;
import ghidra.app.plugin.assembler.AssemblySemanticException;
import ghidra.app.plugin.assembler.AssemblySyntaxException;
import ghidra.app.plugin.assembler.sleigh.SleighAssemblerBuilder;
import ghidra.app.plugin.assembler.sleigh.expr.MaskedLong;
import ghidra.app.plugin.assembler.sleigh.parse.AssemblyParseResult;
import ghidra.app.plugin.assembler.sleigh.sem.AbstractAssemblyResolutionFactory;
import ghidra.app.plugin.assembler.sleigh.sem.AssemblyPatternBlock;
import ghidra.app.plugin.assembler.sleigh.sem.AssemblyResolution;
import ghidra.app.plugin.assembler.sleigh.sem.AssemblyResolutionResults;
import ghidra.app.plugin.assembler.sleigh.sem.AssemblyResolvedBackfill;
import ghidra.app.plugin.assembler.sleigh.sem.AssemblyResolvedPatterns;
import ghidra.app.plugin.assembler.sleigh.sem.DefaultAssemblyResolutionFactory;
import ghidra.app.plugin.processors.sleigh.SleighLanguage;
import ghidra.app.plugin.processors.sleigh.expression.PatternExpression;
import ghidra.program.model.address.Address;
import ghidra.program.model.lang.LanguageID;
import ghidra.program.model.listing.Program;
import ghidra.util.task.TaskMonitor;

/** Ghidra's assembler, which can be stopped, and which of an instruction's
 *  encodings it takes: the shortest. On x86 a text has some that differ in
 *  more than length: `CALL`, `JMP` and `PUSH` of a number print no size, and
 *  behind the prefix 66h are the processor's other size, which cuts the
 *  number off at 16 bits. `X86Bits` says which is meant, and it and, for ARM,
 *  `OpenBits` how to fill the bits an encoding leaves open. `Operands` says
 *  what the names in the text are. */
public final class Encoding extends AssemblySelector {
    /** One does for every program of its language. x86-64's takes a minute to
     *  make, in which Ghidra can't be stopped: a thread of its own makes it,
     *  and goes on when nobody waits any more. */
    private static final Map<LanguageID, FutureTask<SleighAssemblerBuilder>> BUILT = new HashMap<>();

    private final Program program;
    /** null for another processor. */
    private final X86Bits x86;
    private final Assembler assembler;
    private OpenBits open;
    private Operands operands;

    public Encoding(Program p, TaskMonitor m) throws Exception {
        program = p;
        boolean is = p.getLanguage().getProcessor().toString().equals("x86");
        x86 = is ? new X86Bits(p.getLanguage().getLanguageDescription().getSize() == 64) : null;
        assembler = built((SleighLanguage) p.getLanguage(), m).getAssembler(this, p);
    }

    private static SleighAssemblerBuilder built(SleighLanguage l, TaskMonitor m) throws Exception {
        FutureTask<SleighAssemblerBuilder> built = BUILT.computeIfAbsent(l.getLanguageID(), id -> {
            var task = new FutureTask<>(() -> {
                var b = new SleighAssemblerBuilder(l) {
                    @Override
                    protected AbstractAssemblyResolutionFactory<AssemblyResolvedPatterns, AssemblyResolvedBackfill> newResolutionFactory() {
                        return new Stoppable();
                    }
                };
                b.getAssembler(new AssemblySelector());
                return (SleighAssemblerBuilder) b;
            });
            Thread.ofPlatform().daemon().name("assembler of " + id).start(task);
            return task;
        });
        while (true) {
            m.checkCancelled();
            try {
                return built.get(50, TimeUnit.MILLISECONDS);
            } catch (TimeoutException e) {
                m.setMessage("making the assembler of " + l.getLanguageID());
            } catch (ExecutionException e) {
                BUILT.remove(l.getLanguageID());
                throw e;
            }
        }
    }

    /** The bytes of `text` at `at`, in the mode the program has there. */
    public byte[] of(Address at, String text, TaskMonitor m) throws Exception {
        open = OpenBits.at(program, at);
        operands = new Operands(program);
        Stoppable.start(m);
        byte[] b;
        try {
            b = assembler.assembleLine(at, text, assembler.getContextAt(at).fillMask());
        } catch (AssemblySyntaxException e) {
            operands.unread(text);
            throw e;
        }
        return open == null ? b : open.mended(text, b);
    }

    @Override
    public Collection<AssemblyParseResult> filterParse(Collection<AssemblyParseResult> all) throws AssemblySyntaxException {
        return operands.meant(super.filterParse(all));
    }

    @Override
    protected List<AssemblyResolvedPatterns> filterCompatibleAndSort(AssemblyResolutionResults all, AssemblyPatternBlock ctx)
            throws AssemblySemanticException {
        List<AssemblyResolvedPatterns> sorted = super.filterCompatibleAndSort(all, ctx);
        return x86 == null ? sorted : x86.meant(sorted);
    }

    @Override
    public Selection select(AssemblyResolutionResults all, AssemblyPatternBlock ctx) throws AssemblySemanticException {
        if (open == null && x86 == null) return super.select(all, ctx);
        for (AssemblyResolvedPatterns e : filterCompatibleAndSort(all, ctx)) {
            AssemblyPatternBlock in = x86 != null ? x86.filled(e.getInstruction()) : open.filled(e.getInstruction());
            if (in != null) return new Selection(in, e.getContext());
        }
        throw Err.badArgs("Ghidra doesn't know all of its bits, and would write another instruction");
    }

    /** What the assembler solves an instruction's readings with: asks at each
     *  whether to go on. Those of ARM's `vld4.8 {d14[],d15[],d16[],d17[]},[r1]`
     *  keep it busy for many seconds. */
    private static final class Stoppable extends DefaultAssemblyResolutionFactory {
        private static final long MOST = 20_000_000_000L;

        private record Try(TaskMonitor m, long since) {}

        private static final ThreadLocal<Try> NOW = new ThreadLocal<>();

        static void start(TaskMonitor m) {
            NOW.set(new Try(m, System.nanoTime()));
        }

        @Override
        protected AssemblyResolution solveOrBackfill(PatternExpression exp, MaskedLong goal, Map<String, Long> vals,
                AssemblyResolvedPatterns cur, String description) {
            Try now = NOW.get();
            if (now != null && now.m.isCancelled()) throw new CancellationException();
            if (now != null && System.nanoTime() - now.since > MOST) {
                throw Err.badArgs("Ghidra's assembler comes to no end with it");
            }
            return super.solveOrBackfill(exp, goal, vals, cur, description);
        }
    }
}
