package bridge.program;

import ghidra.program.model.listing.Instruction;
import ghidra.program.model.pcode.PcodeOp;

/** How many bytes an instruction reads or writes. */
public final class Widths {
    private Widths() {}

    /** By its first access; 0: it has none. */
    public static int of(Instruction in, boolean writes) {
        for (PcodeOp op : in.getPcode()) {
            int n = of(op, writes);
            if (n > 0) return n;
        }
        return 0;
    }

    /** By all of them, one behind the other: `stp`, `ldm`, `vst1`. */
    public static int all(Instruction in, boolean writes) {
        int n = 0;
        for (PcodeOp op : in.getPcode()) n += of(op, writes);
        return n;
    }

    private static int of(PcodeOp op, boolean writes) {
        if (writes && op.getOpcode() == PcodeOp.STORE) return op.getInput(2).getSize();
        if (!writes && op.getOpcode() == PcodeOp.LOAD) return op.getOutput().getSize();
        if (writes && op.getOutput() != null && op.getOutput().isAddress()) return op.getOutput().getSize();
        for (int i = 0; !writes && i < op.getNumInputs(); i++) if (op.getInput(i).isAddress()) return op.getInput(i).getSize();
        return 0;
    }
}
