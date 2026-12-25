package bridge.recover;

import ghidra.app.util.opinion.PeLoader;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.MemoryAccessException;

/** The `int3`s a Windows linker puts behind each function of an x86 program
 *  up to where the next may start, at a multiple of 16. */
final class Fill {
    private Fill() {}

    private static final byte INT3 = (byte) 0xcc;
    private static final int ALIGN = 16;

    static boolean has(Program p) {
        return PeLoader.PE_NAME.equals(p.getExecutableFormat()) && p.getLanguage().getProcessor().toString().equals("x86");
    }

    static boolean is(Instruction in) {
        return in.getLength() == 1 && at(in.getProgram(), in.getMinAddress());
    }

    /** From `a` up to the next multiple of 16 there is nothing else, and
     *  some of it. */
    static boolean upTo(Program p, Address a) {
        if (a == null || a.getOffset() % ALIGN == 0) return false;
        for (; a.getOffset() % ALIGN != 0; a = a.next()) if (!at(p, a)) return false;
        return true;
    }

    /** Fill is before `start`, a multiple of 16, unless all code starts
     *  there, and behind `end`, unless that is the last byte before another,
     *  or a function follows, as the linker's jumps to imports do. */
    static boolean between(Program p, Address start, Address end) {
        Address next = end.next();
        return start.getOffset() % ALIGN == 0 && (start.equals(p.getMemory().getBlock(start).getStart()) || at(p, start.previous()))
            && (next == null || next.getOffset() % ALIGN == 0 || upTo(p, next) || p.getFunctionManager().getFunctionAt(next) != null);
    }

    private static boolean at(Program p, Address a) {
        try {
            return p.getMemory().getByte(a) == INT3;
        } catch (MemoryAccessException e) {
            return false;
        }
    }
}
