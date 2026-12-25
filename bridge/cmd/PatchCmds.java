package bridge.cmd;

import java.io.ByteArrayOutputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.attribute.PosixFilePermission;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.*;

import com.google.gson.JsonArray;
import com.google.gson.JsonObject;

import bridge.Err;
import bridge.Json;
import bridge.Registry;
import bridge.Req;
import bridge.program.Bytes;
import bridge.program.Names;
import bridge.program.Rewritten;
import bridge.recover.CasesAway;

import ghidra.app.plugin.assembler.Assembler;
import ghidra.app.plugin.assembler.sleigh.sem.AssemblyPatternBlock;
import ghidra.app.util.PseudoDisassembler;
import ghidra.app.util.PseudoInstruction;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressRange;
import ghidra.program.model.address.AddressRangeImpl;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Program;
import ghidra.program.database.mem.FileBytes;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.mem.MemoryBlockSourceInfo;
import ghidra.program.model.reloc.Relocation;
import ghidra.program.model.util.IntPropertyMap;
import ghidra.program.model.util.PropertyMapManager;
import ghidra.util.task.TaskMonitor;

/** Byte patches and architecture-aware NOPs. */
public final class PatchCmds {
    private PatchCmds() {}

    public static void register(Registry r) {
        r.prog("patch_bytes", "Patch bytes at an address", PatchCmds::write);
        r.prog("patch_nop", "NOP out instructions (architecture-aware)", PatchCmds::nop);
        r.prog("patch_asm", "Assemble instructions at an address (NOPs fill the last one replaced)", PatchCmds::asm);
        r.prog("patches", "The patched ranges: bytes that differ from the imported file's", PatchCmds::list);
        r.prog("patch_revert", "Put the imported file's bytes back at a patched range, or len bytes from address", PatchCmds::revert);
        r.prog("patch_export", "Write the imported file with the patches applied", PatchCmds::export);
    }

    // ── patched ranges ─────────────────────────────────────────────────────

    /** A run of patched bytes: where it is in memory and in the file, the
     *  bytes before and the program's. */
    public record Run(Address start, FileBytes file, long offset, byte[] original, byte[] patched) {
        Address end() {
            return start.add(patched.length - 1);
        }
    }

    /** The bytes a loader's relocations wrote, by address, that a patch has
     *  written over: the file has others, so nothing else tells the two. */
    private static final String LOADED = "gd patched relocations";

    /** Where relocations wrote. */
    private static AddressSet relocated(Iterator<Relocation> relocations) {
        AddressSet out = new AddressSet();
        while (relocations.hasNext()) {
            Relocation rel = relocations.next();
            int len = Math.max(rel.getLength(), rel.getBytes() == null ? 0 : rel.getBytes().length);
            if (len > 0) {
                try {
                    out.add(rel.getAddress(), rel.getAddress().add(len - 1));
                } catch (Exception ignored) {}
            }
        }
        return out;
    }

    /** Every patched run in address order: bytes that differ from the
     *  file's or, where a relocation is, from what the loader wrote. */
    public static List<Run> runs(Program p, TaskMonitor m) throws Exception {
        AddressSet relocated = relocated(p.getRelocationTable().getRelocations());
        IntPropertyMap loaded = p.getUsrPropertyManager().getIntPropertyMap(LOADED);
        List<Run> out = new ArrayList<>();
        byte[] o = new byte[1 << 16], mod = new byte[1 << 16];
        for (MemoryBlock b : p.getMemory().getBlocks()) {
            for (MemoryBlockSourceInfo si : b.getSourceInfos()) {
                FileBytes fb = si.getFileBytes().orElse(null);
                if (fb == null) continue;
                long base = si.getFileBytesOffset(), len = si.getLength();
                Address a0 = si.getMinAddress();
                Address start = null;
                long startOff = 0;
                ByteArrayOutputStream was = new ByteArrayOutputStream(), now = new ByteArrayOutputStream();
                for (long i = 0; i < len; i += o.length) {
                    m.checkCancelled();
                    int c = (int) Math.min(o.length, len - i);
                    fb.getOriginalBytes(base + i, o, 0, c);
                    fb.getModifiedBytes(base + i, mod, 0, c);
                    for (int k = 0; k < c; k++) {
                        Address a = a0.add(i + k);
                        if (relocated.contains(a)) o[k] = loaded != null && loaded.hasProperty(a) ? (byte) loaded.getInt(a) : mod[k];
                        boolean differs = o[k] != mod[k];
                        if (differs && start == null) {
                            start = a;
                            startOff = base + i + k;
                        }
                        if (differs) {
                            was.write(o[k]);
                            now.write(mod[k]);
                        } else if (start != null) {
                            out.add(new Run(start, fb, startOff, was.toByteArray(), now.toByteArray()));
                            start = null;
                            was.reset();
                            now.reset();
                        }
                    }
                }
                if (start != null) out.add(new Run(start, fb, startOff, was.toByteArray(), now.toByteArray()));
            }
        }
        out.sort(Comparator.comparing(Run::start));
        return out;
    }

    /** The patches as they were made: of code, runs in the same instruction
     *  or in one and the next, by the listing or by what was there before,
     *  are one, though a byte between them is the file's. */
    private static List<Run> patches(Program p, TaskMonitor m) throws Exception {
        List<Run> out = new ArrayList<>();
        Address reach = null; // the end of the last one's code
        for (Run run : runs(p, m)) {
            AddressRange code = code(p, run.start());
            Address end = code(p, run.end()).getMaxAddress();
            Run last = out.isEmpty() ? null : out.getLast();
            long gap = last == null || !last.start().hasSameAddressSpace(run.start()) ? -1 : run.start().subtract(last.end()) - 1;
            if (gap >= 0 && run.file().equals(last.file()) && run.offset() - last.offset() == run.start().subtract(last.start())
                && code.getMinAddress().subtract(reach) <= 1) {
                byte[] same = new byte[(int) gap];
                p.getMemory().getBytes(last.end().next(), same);
                out.set(out.size() - 1, new Run(last.start(), last.file(), last.offset(),
                    join(last.original(), same, run.original()), join(last.patched(), same, run.patched())));
            } else {
                out.add(run);
            }
            reach = end;
        }
        return out;
    }

    /** The instruction at `a`, and the one that was there; else `a` alone. */
    private static AddressRange code(Program p, Address a) {
        Instruction in = p.getListing().getInstructionContaining(a);
        AddressRange was = Rewritten.before(p, a);
        Address lo = a, hi = a;
        if (in != null) {
            lo = in.getMinAddress();
            hi = in.getMaxAddress();
        }
        if (was != null && was.getMinAddress().compareTo(lo) < 0) lo = was.getMinAddress();
        if (was != null && was.getMaxAddress().compareTo(hi) > 0) hi = was.getMaxAddress();
        return new AddressRangeImpl(lo, hi);
    }

    private static byte[] join(byte[]... parts) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        for (byte[] b : parts) out.writeBytes(b);
        return out.toByteArray();
    }

    private static JsonObject list(Req r) throws Exception {
        JsonArray rows = new JsonArray();
        for (Run run : patches(r.p, r.m)) {
            rows.add(Json.obj("address", run.start(), "size", run.patched().length, "loc", Names.locOf(r.p, run.start()),
                "file_offset", Bytes.hex(run.offset()), "patched", shortHex(run.patched()), "original", shortHex(run.original())));
        }
        return Json.rows(rows);
    }

    /** Up to 32 bytes as hex, then "…". */
    private static String shortHex(byte[] b) {
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < Math.min(b.length, 32); i++) {
            if (i > 0) sb.append(' ');
            sb.append(String.format("%02x", b[i] & 0xff));
        }
        return b.length > 32 ? sb.append(" …").toString() : sb.toString();
    }

    private static JsonObject revert(Req r) throws Exception {
        Address at = r.addr("address");
        Integer len = r.integerOrNull("len");
        // The bytes that go back: the whole patch holding `at`, or in the
        // instruction there, or what of each lies in [at, at+len).
        Map<Address, byte[]> back = new LinkedHashMap<>();
        for (Run run : patches(r.p, r.m)) {
            if (!run.start().hasSameAddressSpace(at)) continue;
            long off = at.subtract(run.start()), size = run.original().length;
            long from = len == null ? 0 : Math.max(0, off), to = len == null ? size : Math.min(size, off + len);
            boolean here = len != null ? from < to
                : code(r.p, run.start()).getMinAddress().compareTo(at) <= 0 && at.compareTo(code(r.p, run.end()).getMaxAddress()) <= 0;
            if (here) back.put(run.start().add(from), Arrays.copyOfRange(run.original(), (int) from, (int) to));
        }
        if (back.isEmpty()) throw Err.notFound("no patch at " + at).hint("`gd patch ls` lists them");
        r.tx("Revert patch at " + at, () -> {
            for (var e : back.entrySet()) writePatch(r, e.getKey(), e.getValue());
        });
        return Json.obj("address", at, "reverted", back.values().stream().mapToInt(b -> b.length).sum());
    }

    /** The imported file, its patches applied: the largest file the
     *  program was loaded from (one, but for multi-file loaders). */
    private static JsonObject export(Req r) throws Exception {
        Path out = Path.of(r.str("output"));
        String from = r.p.getExecutablePath();
        Path input = from == null || from.isEmpty() ? null : Path.of(from);
        if (Files.isDirectory(out)) throw Err.badArgs(out + " is a directory");
        if (!Files.isDirectory(out.toAbsolutePath().getParent())) throw Err.badArgs("no directory " + out.toAbsolutePath().getParent());
        if (Files.exists(out)) {
            if (input != null && Files.exists(input) && Files.isSameFile(out, input)) {
                throw Err.badArgs(out + " is the file " + r.p.getName() + " was imported from").hint("give another FILE");
            }
            if (!r.bool("force", false)) throw Err.badArgs(out + " is there already").hint("--force writes over it");
        }
        List<FileBytes> files = r.p.getMemory().getAllFileBytes();
        FileBytes fb = files.stream().max(Comparator.comparingLong(FileBytes::getSize))
            .orElseThrow(() -> Err.badState("the program keeps no copy of the file it was imported from"));
        if (fb.getSize() > Integer.MAX_VALUE) throw Err.badState("the imported file is too large to write");
        byte[] img = new byte[(int) fb.getSize()];
        fb.getOriginalBytes(0, img);
        AddressSet relocated = relocated(r.p.getRelocationTable().getRelocations());
        for (Run run : runs(r.p, r.m)) {
            if (run.file().equals(fb)) System.arraycopy(run.patched(), 0, img, (int) run.offset(), run.patched().length);
        }
        int n = 0;
        List<String> over = new ArrayList<>();
        for (Run patch : patches(r.p, r.m)) {
            if (!patch.file().equals(fb)) continue;
            n++;
            if (relocated.intersects(patch.start(), patch.end())) over.add(Names.locOf(r.p, patch.start()));
        }
        if (!over.isEmpty()) {
            r.notes.add("over relocations, which the file still has: what links or loads it writes there again: "
                + String.join(", ", over.subList(0, Math.min(over.size(), 5))) + (over.size() > 5 ? ", …" : ""));
        }
        put(out, img, input);
        return Json.obj("path", out, "size", img.length, "patches", n, "file", fb.getFilename());
    }

    /** Write `out` whole or not at all; who may run it is as for `input`. */
    private static void put(Path out, byte[] bytes, Path input) throws Exception {
        Path part = Files.createTempFile(out.toAbsolutePath().getParent(), ".gd-", null);
        try {
            Files.write(part, bytes);
            Set<PosixFilePermission> may = input != null && Files.exists(input) ? Files.getPosixFilePermissions(input)
                : PosixFilePermissions.fromString("rw-r--r--");
            may.add(PosixFilePermission.OWNER_WRITE);
            Files.setPosixFilePermissions(part, may);
            Files.move(part, out, StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING);
        } finally {
            Files.deleteIfExists(part);
        }
    }

    /** patch_bytes: code is re-disassembled, data keeps its type. */
    static JsonObject write(Req r) throws Exception {
        byte[] bytes = Bytes.fromHex(r.str("bytes"));
        Address addr = r.memAddr("address");
        if (bytes.length == 0) throw Err.badArgs("no bytes to write");
        r.tx("Patch bytes at " + addr, () -> writePatch(r, addr, bytes));
        return Json.obj("written", bytes.length, "address", addr);
    }

    private static JsonObject nop(Req r) throws Exception {
        Program p = r.p;
        int count = r.integer("count", 1);
        if (count < 1 || count > 100_000) throw Err.badArgs("count must be 1..100000");
        Address addr = r.addr("address");
        // Plan every instruction first (all-or-nothing): nothing is written
        // unless the whole range has a valid NOP encoding.
        ByteArrayOutputStream plan = new ByteArrayOutputStream();
        Address cur = addr;
        for (int i = 0; i < count; i++) {
            r.checkCancelled();
            Instruction ins = p.getListing().getInstructionAt(cur);
            if (ins == null) throw Err.badArgs("no instruction at " + cur);
            int len = ins.getLength();
            byte[] nop = nopEncoding(r, cur, len);
            for (int j = 0; j < len; j++) plan.write(nop[j % nop.length]);
            cur = cur.add(len);
        }
        r.tx("NOP at " + addr, () -> writePatch(r, addr, plan.toByteArray()));
        return Json.obj("nopped", count, "address", addr, "bytes", plan.size());
    }

    /** patch_asm: `asm` is one or more instructions ("JMP 0x401000; NOP"),
     *  assembled in turn from the address; the instruction the code ends in
     *  is filled to its end with NOPs, so no partial instruction remains. */
    private static JsonObject asm(Req r) throws Exception {
        Program p = r.p;
        String text = r.str("asm");
        Address addr = r.memAddr("address");
        Assembler a = r.programs.assembler(p);
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        Address cur = addr;
        int n = 0;
        for (String line : text.split("[;\n]")) {
            line = line.trim();
            if (line.isEmpty()) continue;
            byte[] b;
            try {
                b = a.assembleLine(cur, line, a.getContextAt(cur).fillMask());
            } catch (Exception e) {
                String why = String.valueOf(e.getMessage()).strip();
                throw Err.badArgs("cannot assemble '" + line + "' at " + cur + ": "
                    + (why.length() > 300 ? why.substring(0, 300) + "…" : why));
            }
            out.write(b);
            cur = cur.add(b.length);
            n++;
        }
        if (n == 0) throw Err.badArgs("no instruction to assemble");
        Instruction last = p.getListing().getInstructionContaining(cur.subtract(1));
        int pad = last == null ? 0 : (int) last.getMaxAddress().subtract(cur.subtract(1));
        if (pad > 0) {
            byte[] nop = nopEncoding(r, cur, pad);
            for (int i = 0; i < pad; i++) out.write(nop[i % nop.length]);
        }
        byte[] code = out.toByteArray();
        r.tx("Assemble at " + addr, () -> writePatch(r, addr, code));
        JsonObject d = Json.obj("assembled", n, "address", addr, "bytes", Bytes.toHex(code));
        if (pad > 0) d.addProperty("nop_fill", pad);
        return d;
    }

    /** Write bytes into program memory (caller holds a transaction): over
     *  code it is read again, over data the type stays. */
    private static void writePatch(Req r, Address addr, byte[] bytes) throws Exception {
        MemoryBlock b = r.p.getMemory().getBlock(addr);
        if (!b.isInitialized()) throw Err.badArgs("no bytes to patch at " + addr + ": " + b.getName() + " is uninitialized");
        if (b.getEnd().subtract(addr) < bytes.length - 1) {
            throw Err.badArgs(bytes.length + " bytes at " + addr + " run past the end of " + b.getName() + " (" + b.getEnd() + ")");
        }
        keep(r.p, new AddressSet(addr, addr.add(bytes.length - 1)));
        AddressSetView none = Rewritten.write(r.p, addr, bytes, r.m);
        List<Function> in = new ArrayList<>();
        r.p.getFunctionManager().getFunctionsOverlapping(new AddressSet(addr, addr.add(bytes.length - 1))).forEachRemaining(in::add);
        CasesAway.settle(r.p, in, r.m);
        if (!none.isEmpty()) {
            long n = none.getNumAddresses();
            r.notes.add(n + (n == 1 ? " byte" : " bytes") + " of what was code there " + (n == 1 ? "is" : "are") + " no instruction now, from "
                + none.getMinAddress() + " on");
        }
    }

    /** Keep what relocations wrote in `range`, before a patch's first write. */
    private static void keep(Program p, AddressSet range) throws Exception {
        Address from = range.getMinAddress(), low = from.getAddressSpace().getMinAddress();
        AddressSet near = new AddressSet(from.subtract(low) < WIDEST ? low : from.subtract(WIDEST), range.getMaxAddress());
        AddressSet at = relocated(p.getRelocationTable().getRelocations(near)).intersect(range);
        if (at.isEmpty()) return;
        PropertyMapManager maps = p.getUsrPropertyManager();
        IntPropertyMap loaded = maps.getIntPropertyMap(LOADED);
        if (loaded == null) loaded = maps.createIntPropertyMap(LOADED);
        for (Address a : at.getAddresses(true)) if (!loaded.hasProperty(a)) loaded.add(a, p.getMemory().getByte(a));
    }

    /** No relocation writes more bytes. */
    private static final int WIDEST = 64;

    /** NOPs of the architectures patched most, in either byte order: A64,
     *  A32, T32 (`nop`, `nop.w`), MIPS, RISC-V (`nop`, `c.nop`), PowerPC,
     *  SPARC, LoongArch, 68000, SuperH, x86. */
    private static final String[] NOPS = {"1f2003d5", "00f020e3", "e320f000", "00bf", "bf00", "aff30080", "f3af8000",
        "00000000", "13000000", "0100", "60000000", "00000060", "01000000", "00004003", "4e71", "0900", "0009", "90"};

    /** A NOP encoding valid at `at` that tiles `len` bytes: the longest one
     *  that decodes to a NOP at that address in its actual mode (ARM or
     *  Thumb). Never guesses. */
    private static byte[] nopEncoding(Req r, Address at, int len) {
        Program p = r.p;
        PseudoDisassembler dis = new PseudoDisassembler(p);
        byte[] best = null;
        for (String hex : NOPS) best = longer(best, Bytes.fromHex(hex), dis, at, len);
        if (best != null) return best;
        // Another architecture: from its assembler, which takes seconds to
        // build, under each spelling. It ignores the address's mode unless
        // given the fully specified context register value there.
        Assembler asm = r.programs.assembler(p);
        AssemblyPatternBlock ctx = asm.getContextAt(at).fillMask();
        for (String line : new String[] {"nop", "c.nop", "nop.w"}) {
            try {
                best = longer(best, asm.assembleLine(at, line, ctx), dis, at, len);
            } catch (Exception e) {
                // spelling not valid here
            }
        }
        if (best == null) {
            throw Err.badArgs("no NOP encoding for " + p.getLanguageID() + " tiles the " + len
                + "-byte instruction at " + at);
        }
        return best;
    }

    /** `b` when it is a NOP at `at`, tiles `len` bytes and is longer than
     *  `best`; else `best`. */
    private static byte[] longer(byte[] best, byte[] b, PseudoDisassembler dis, Address at, int len) {
        if (b == null || b.length == 0 || len % b.length != 0 || (best != null && b.length <= best.length)) return best;
        try {
            PseudoInstruction pi = dis.disassemble(at, b);
            String mn = pi.getMnemonicString().toLowerCase(Locale.ROOT);
            boolean nop = mn.equals("nop") || mn.startsWith("nop.") || mn.equals("c.nop");
            return pi.getLength() == b.length && nop ? b : best;
        } catch (Exception e) {
            return best; // not an instruction here
        }
    }
}
