package bridge.recover;

import java.util.HashSet;
import java.util.Iterator;
import java.util.Map;
import java.util.Set;

import org.xml.sax.SAXException;

import ghidra.app.plugin.processors.sleigh.SleighException;
import ghidra.framework.options.Options;
import ghidra.framework.store.LockException;
import ghidra.program.database.SpecExtension;
import ghidra.program.model.lang.Register;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Program;
import ghidra.program.model.pcode.PcodeOp;
import ghidra.program.model.pcode.Varnode;
import ghidra.util.Msg;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;
import ghidra.xml.XmlParseException;

/** Code without a jump in it, as a call fixup: what the decompiler has in the
 *  place of each call of it. A function marked inline that calls another it
 *  has there once a function, and one more is a call without the registers
 *  the code goes by ("Could not inline here"). */
final class InPlace {
    private static final String NAME = "outlined_";

    private final Program p;
    private final StringBuilder out = new StringBuilder();
    /** The temporaries there are. An instruction has its own. */
    private final Set<String> made = new HashSet<>();
    private int instruction;

    private InPlace(Program p) {
        this.p = p;
    }

    /** `f` has one of these. */
    static boolean has(Function f) {
        return f.getCallFixup() != null && f.getCallFixup().startsWith(NAME);
    }

    /** What `f` does, in the language of a fixup; null: it can't say it. */
    static String of(Function f) {
        InPlace it = new InPlace(f.getProgram());
        for (Iterator<Instruction> all = it.p.getListing().getInstructions(f.getBody(), true).iterator(); all.hasNext(); it.instruction++) {
            Instruction in = all.next();
            PcodeOp[] ops = in.getPcode(true);
            for (int i = 0; i < ops.length; i++) {
                boolean last = !all.hasNext() && i == ops.length - 1;
                if (last && ops[i].getOpcode() == PcodeOp.RETURN) break; // where the call is, it goes on
                String does = it.op(ops[i], last);
                if (does == null) return null;
                it.out.append(does).append(' ');
            }
        }
        return it.out.toString();
    }

    /** Give each function the fixup that does what is said of it. */
    static void set(Program p, Map<Function, String> does, TaskMonitor m) throws CancelledException {
        SpecExtension all = new SpecExtension(p);
        Options kept = p.getOptions(SpecExtension.SPEC_EXTENSION);
        int left = does.size();
        try {
            for (Map.Entry<Function, String> e : does.entrySet()) {
                m.checkCancelled();
                String name = name(e.getKey());
                String xml = "<callfixup name=\"" + name + "\"><pcode><body><![CDATA[ " + e.getValue() + "]]></body></pcode></callfixup>";
                // the last has Ghidra read them all, which it does anew for each
                if (--left > 0) {
                    all.testExtensionDocument(xml);
                    kept.setString(SpecExtension.Type.CALL_FIXUP.getOptionName(name), xml);
                } else {
                    all.addReplaceCompilerSpecExtension(xml, m);
                }
            }
        } catch (LockException | SleighException | SAXException | XmlParseException e) {
            Msg.warn(InPlace.class, "no call fixup: " + e.getMessage());
            for (Function f : does.keySet()) f.setInline(true);
            return;
        }
        for (Function f : does.keySet()) f.setCallFixup(name(f));
    }

    private static String name(Function f) {
        return NAME + Long.toHexString(f.getEntryPoint().getOffset());
    }

    private String op(PcodeOp op, boolean last) {
        int code = op.getOpcode();
        if (code == PcodeOp.CALL || code == PcodeOp.BRANCH && last) {
            Varnode to = op.getInput(0);
            return to.isAddress() ? "call 0x" + Long.toHexString(to.getOffset()) + ";" : null;
        }
        String[] in = new String[op.getNumInputs()];
        for (int i = code == PcodeOp.LOAD || code == PcodeOp.STORE ? 1 : 0; i < in.length; i++) { // the first: the space
            in[i] = read(op.getInput(i));
            if (in[i] == null) return null;
        }
        if (code == PcodeOp.CALLIND || code == PcodeOp.BRANCHIND && last) return "call [" + in[0] + "];";
        if (code == PcodeOp.STORE) return "*[ram]:" + op.getInput(2).getSize() + " " + in[1] + " = " + in[2] + ";";
        if (op.getOutput() == null) return null;
        String is = switch (code) {
            case PcodeOp.COPY -> in[0];
            case PcodeOp.LOAD -> "*[ram]:" + op.getOutput().getSize() + " " + in[1];
            case PcodeOp.INT_ZEXT -> "zext(" + in[0] + ")";
            case PcodeOp.INT_SEXT -> "sext(" + in[0] + ")";
            case PcodeOp.INT_NEGATE -> "~" + in[0];
            case PcodeOp.INT_2COMP -> "-" + in[0];
            case PcodeOp.BOOL_NEGATE -> "!" + in[0];
            case PcodeOp.INT_CARRY -> "carry(" + in[0] + ", " + in[1] + ")";
            case PcodeOp.INT_SCARRY -> "scarry(" + in[0] + ", " + in[1] + ")";
            case PcodeOp.INT_SBORROW -> "sborrow(" + in[0] + ", " + in[1] + ")";
            default -> {
                String sign = sign(code);
                yield sign == null ? null : in[0] + " " + sign + " " + in[1];
            }
        };
        String to = is == null ? null : write(op.getOutput());
        return to == null ? null : to + " = " + is + ";";
    }

    private static String sign(int code) {
        return switch (code) {
            case PcodeOp.INT_ADD -> "+";
            case PcodeOp.INT_SUB -> "-";
            case PcodeOp.INT_MULT -> "*";
            case PcodeOp.INT_AND -> "&";
            case PcodeOp.INT_OR -> "|";
            case PcodeOp.INT_XOR -> "^";
            case PcodeOp.INT_LEFT -> "<<";
            case PcodeOp.INT_RIGHT -> ">>";
            case PcodeOp.INT_SRIGHT -> "s>>";
            case PcodeOp.INT_EQUAL -> "==";
            case PcodeOp.INT_NOTEQUAL -> "!=";
            case PcodeOp.INT_LESS -> "<";
            case PcodeOp.INT_LESSEQUAL -> "<=";
            case PcodeOp.INT_SLESS -> "s<";
            case PcodeOp.INT_SLESSEQUAL -> "s<=";
            case PcodeOp.BOOL_AND -> "&&";
            case PcodeOp.BOOL_OR -> "||";
            case PcodeOp.BOOL_XOR -> "^^";
            default -> null;
        };
    }

    private String read(Varnode v) {
        if (v.isConstant()) return "0x" + Long.toHexString(v.getOffset()) + ":" + v.getSize();
        if (v.isRegister()) return register(v);
        return v.isUnique() && made.contains(temporary(v)) ? temporary(v) : null;
    }

    private String write(Varnode v) {
        if (v.isRegister()) return register(v);
        if (!v.isUnique()) return null;
        return made.add(temporary(v)) ? temporary(v) + ":" + v.getSize() : temporary(v);
    }

    private String temporary(Varnode v) {
        return "t" + instruction + "_" + Long.toHexString(v.getOffset()) + "_" + v.getSize();
    }

    private String register(Varnode v) {
        Register r = p.getRegister(v);
        return r == null || r.getMinimumByteSize() != v.getSize() ? null : r.getName();
    }
}
