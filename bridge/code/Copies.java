package bridge.code;

import java.util.Map;

import bridge.program.Prog;

import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Program;
import ghidra.program.model.pcode.PcodeOp;

/** A call that copies or fills memory, by its name: which argument it
 *  writes at, which it reads at (-1: none), how many bytes (`each` times
 *  that argument), and what it fills with (-1: zeros, or what it reads). */
record Copies(String name, int to, int from, int size, int value, int each) {
    private static final Map<String, int[]> KNOWN = Map.ofEntries(copy("memcpy"), copy("memmove"), copy("mempcpy"),
        copy("aeabi_memcpy"), copy("aeabi_memmove"), copy("strncpy"), Map.entry("bcopy", new int[] {1, 0, 2, -1}),
        Map.entry("memset", new int[] {0, -1, 2, 1}), Map.entry("aeabi_memset", new int[] {0, -1, 1, 2}),
        Map.entry("bzero", new int[] {0, -1, 1, -1}), Map.entry("aeabi_memclr", new int[] {0, -1, 1, -1}));

    private static Map.Entry<String, int[]> copy(String name) {
        return Map.entry(name, new int[] {0, 1, 2, -1});
    }

    /** The decompiler's own, for the stores a compiler made of a copy
     *  (userop.cc). */
    private static final long MEMCPY = 0x10000003, STRNCPY = 0x10000004, WCSNCPY = 0x10000005;

    static Copies of(Program p, PcodeOp op) {
        if (op.getOpcode() == PcodeOp.CALLOTHER) {
            long id = op.getInput(0).getOffset();
            String name = id == MEMCPY ? "builtin_memcpy" : id == STRNCPY ? "builtin_strncpy" : id == WCSNCPY ? "builtin_wcsncpy" : null;
            // its count is of characters
            return name == null ? null : new Copies(name, 0, 1, 2, -1, id == WCSNCPY ? p.getCompilerSpec().getDataOrganization().getWideCharSize() : 1);
        }
        if (op.getOpcode() != PcodeOp.CALL || !op.getInput(0).isAddress()) return null;
        Function f = p.getFunctionManager().getFunctionAt(op.getInput(0).getAddress());
        if (f == null) return null;
        String name = Prog.thunkBase(f).getName();
        // ___memcpy_chk, __aeabi_memcpy4, memset@plt
        int[] a = KNOWN.get(name.replaceFirst("^_+", "").replaceFirst("@.*$", "").replaceFirst("_chk$", "").replaceFirst("(?<=^aeabi_\\w{6,7})[48]$", ""));
        return a == null ? null : new Copies(name, a[0], a[1], a[2], a[3], 1);
    }

    /** The highest argument it needs. */
    int most() {
        return Math.max(Math.max(to, from), Math.max(size, value));
    }
}
