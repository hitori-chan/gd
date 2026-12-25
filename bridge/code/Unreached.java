package bridge.code;

import java.util.ArrayList;
import java.util.HashSet;
import java.util.Iterator;
import java.util.List;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Collectors;

import bridge.program.Names;
import bridge.program.Prog;
import bridge.recover.Linux;

import ghidra.app.decompiler.DecompileResults;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Program;
import ghidra.program.model.pcode.PcodeOpAST;

/** Calls the C hasn't, in code the decompiler found unreachable. It says
 *  where such a block starts, not what was in it: a check that a constant
 *  decides, or one the decompiler got wrong. */
public final class Unreached {
    private Unreached() {}

    private static final Pattern BLOCK = Pattern.compile("(?m)^/\\* WARNING: Removing unreachable block \\((\\w+),0x([0-9a-f]+)\\)(?= \\*/$)");
    /** Calls named of a block; more are counted. */
    private static final int MAX = 20;

    /** `c` with each such block's calls on its line: a line of their own
     *  would move those the decompiler gives addresses for. */
    public static String named(DecompileResults dr, String c) {
        Matcher m = BLOCK.matcher(c);
        if (!m.find() || dr.getHighFunction() == null) return c;
        Program p = dr.getFunction().getProgram();
        Set<Address> kept = kept(dr);
        StringBuilder out = new StringBuilder();
        do {
            Address a = p.getAddressFactory().getAddress(m.group(1) + ":" + m.group(2));
            String calls = a == null ? "" : calls(p, a, kept);
            m.appendReplacement(out, Matcher.quoteReplacement(m.group() + calls));
        } while (m.find());
        return m.appendTail(out).toString();
    }

    /** Ways named of a function; more are counted. */
    private static final int FEW = 5;

    /** That the C lacks code a static key of Linux or a fault leads to, and
     *  what that calls; null where there is none. */
    public static String apart(DecompileResults dr) {
        Function f = dr.getFunction();
        Set<Address> ways = Linux.apart(f);
        if (ways.isEmpty() || dr.getHighFunction() == null) return null;
        Set<Address> kept = kept(dr);
        ways.removeAll(kept);
        if (ways.isEmpty()) return null;
        String each = ways.stream().limit(FEW).map(a -> a + calls(f.getProgram(), a, kept)).collect(Collectors.joining("; "));
        return "the C of " + Names.qn(f) + " lacks what only a static key or a fault leads to, at " + each
            + (ways.size() > FEW ? " and " + (ways.size() - FEW) + " more" : "");
    }

    private static Set<Address> kept(DecompileResults dr) {
        Set<Address> kept = new HashSet<>();
        for (Iterator<PcodeOpAST> it = dr.getHighFunction().getPcodeOps(); it.hasNext(); ) kept.add(it.next().getSeqnum().getTarget());
        return kept;
    }

    /** `: lost @ 0010000c, …`: what the block at `a` calls, up to where it
     *  jumps or runs on into code that is there. */
    private static String calls(Program p, Address a, Set<Address> kept) {
        List<String> calls = new ArrayList<>();
        int n = 0;
        while (a != null && !kept.contains(a)) {
            Instruction in = p.getListing().getInstructionAt(a);
            if (in == null) break;
            if (in.getFlowType().isCall() && n++ < MAX) calls.add(callee(p, in) + " @ " + a);
            a = in.getFlowType().isJump() ? null : in.getFallThrough();
        }
        return n == 0 ? "" : ": " + String.join(", ", calls) + (n > MAX ? " and " + (n - MAX) + " more" : "");
    }

    private static String callee(Program p, Instruction call) {
        Address[] to = call.getFlows();
        Function f = to.length == 1 ? p.getFunctionManager().getFunctionAt(to[0]) : null;
        return f == null ? to.length == 1 ? to[0].toString() : "a computed one" : Names.qn(Prog.thunkBase(f));
    }
}
