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
import bridge.program.Encoding;
import bridge.program.Names;
import bridge.program.Patches;
import bridge.program.Rewritten;
import bridge.recover.CasesAway;
import bridge.recover.Rerouted;
import bridge.work.Baseline;

import ghidra.app.cmd.function.CreateThunkFunctionCmd;
import ghidra.app.util.PseudoDisassembler;
import ghidra.app.util.PseudoInstruction;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Program;
import ghidra.program.database.mem.FileBytes;
import ghidra.program.model.mem.MemoryBlock;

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

    private static JsonObject list(Req r) throws Exception {
        JsonArray rows = new JsonArray();
        for (Patches.Run run : Patches.made(r.p, r.m)) {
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
        for (Patches.Run run : Patches.made(r.p, r.m)) {
            if (!run.start().hasSameAddressSpace(at)) continue;
            long off = at.subtract(run.start()), size = run.original().length;
            long from = len == null ? 0 : Math.max(0, off), to = len == null ? size : Math.min(size, off + len);
            if (len != null ? from < to : Patches.at(r.p, run, at)) back.put(run.start().add(from), Arrays.copyOfRange(run.original(), (int) from, (int) to));
        }
        if (back.isEmpty()) throw Err.notFound("no patch at " + at).hint("`gd patch ls` lists them");
        r.tx("Revert patch at " + at, () -> {
            for (var e : back.entrySet()) writePatch(r, e.getKey(), e.getValue(), true);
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
        AddressSet relocated = Patches.relocated(r.p.getRelocationTable().getRelocations());
        for (Patches.Run run : Patches.runs(r.p, r.m)) {
            if (run.file().equals(fb)) System.arraycopy(run.patched(), 0, img, (int) run.offset(), run.patched().length);
        }
        int n = 0;
        List<String> over = new ArrayList<>();
        for (Patches.Run patch : Patches.made(r.p, r.m)) {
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
        r.tx("Patch bytes at " + addr, () -> writePatch(r, addr, bytes, false));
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
        r.tx("NOP at " + addr, () -> writePatch(r, addr, plan.toByteArray(), false));
        return Json.obj("nopped", count, "address", addr, "bytes", plan.size());
    }

    /** patch_asm: `asm` is one or more instructions ("JMP 0x401000; NOP"),
     *  assembled in turn from the address; the instruction the code ends in
     *  is filled to its end with NOPs, so no partial instruction remains. */
    private static JsonObject asm(Req r) throws Exception {
        Program p = r.p;
        String text = r.str("asm");
        Address addr = r.memAddr("address");
        Encoding a = r.programs.assembler(p, r.m);
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        Address cur = addr;
        int n = 0;
        for (String line : text.split("[;\n]")) {
            line = line.trim();
            if (line.isEmpty()) continue;
            byte[] b;
            try {
                b = a.of(cur, line, r.m);
            } catch (Exception e) {
                r.checkCancelled();
                String why = String.valueOf(e.getMessage()).strip();
                throw Err.badArgs("cannot assemble '" + line + "' at " + cur + ": "
                    + (why.length() > 300 ? why.substring(0, 300) + "…" : why))
                    .hint(e, "`gd patch bytes ADDR HEX` writes an instruction's bytes");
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
        r.tx("Assemble at " + addr, () -> writePatch(r, addr, code, false));
        JsonObject d = Json.obj("assembled", n, "address", addr, "bytes", Bytes.toHex(code));
        if (pad > 0) d.addProperty("nop_fill", pad);
        return d;
    }

    /** Write bytes into program memory (caller holds a transaction): over
     *  code it is read again, over data the type stays. */
    private static void writePatch(Req r, Address addr, byte[] bytes, boolean restores) throws Exception {
        MemoryBlock b = r.p.getMemory().getBlock(addr);
        if (!b.isInitialized()) throw Err.badArgs("no bytes to patch at " + addr + ": " + b.getName() + " is uninitialized");
        if (b.getEnd().subtract(addr) < bytes.length - 1) {
            throw Err.badArgs(bytes.length + " bytes at " + addr + " run past the end of " + b.getName() + " (" + b.getEnd() + ")");
        }
        AddressSet range = new AddressSet(addr, addr.add(bytes.length - 1));
        AddressSet functions = Baseline.entries(r.p);
        Patches.keep(r.p, range);
        Rerouted flow = Rerouted.before(r.p, range, restores, r.m);
        Rewritten.Read read = Rewritten.write(r.p, addr, bytes, r.m);
        Patches.wrote(r.p, range.getFirstRange());
        List<Function> in = new ArrayList<>();
        r.p.getFunctionManager().getFunctionsOverlapping(range).forEachRemaining(in::add);
        CasesAway.settle(r.p, in, r.m);
        returns(r, flow.after(read, Baseline.saidNever(r.p), Baseline.saidReturn(r.p)));
        Baseline.follow(r.p, functions);
        if (restores) return;
        for (Function f : in) {
            if (!f.isThunk() || CreateThunkFunctionCmd.getThunkedAddr(r.p, f.getEntryPoint(), false) != null) continue;
            r.notes.add("the stub at " + f.getEntryPoint() + " goes elsewhere now: its callers still show " + Names.qn(f));
        }
        AddressSetView none = r.p.getListing().getUndefinedRanges(read.code(), false, r.m);
        if (!none.isEmpty()) {
            long n = none.getNumAddresses();
            r.notes.add(n + (n == 1 ? " byte" : " bytes") + " of what was code there " + (n == 1 ? "is" : "are") + " no instruction now, from "
                + none.getMinAddress() + " on");
        }
    }

    /** Functions return now, or never do, by a patch: the analysis would have
     *  found so, and nobody said it. */
    private static void returns(Req r, Rerouted.Now now) {
        Baseline.follow(r.p, now.back(), false);
        Baseline.follow(r.p, now.never(), true);
        if (!now.back().isEmpty()) r.notes.add(Req.few(now.back().stream().map(Names::qn).toList()) + (now.back().size() == 1 ? " returns now" : " return now"));
        if (!now.never().isEmpty()) r.notes.add(Req.few(now.never().stream().map(Names::qn).toList()) + (now.never().size() == 1 ? " never returns now" : " never return now"));
    }

    /** NOPs of the architectures patched most, in either byte order: A64,
     *  A32, T32 (`nop`, `nop.w`), MIPS, RISC-V (`nop`, `c.nop`), PowerPC,
     *  SPARC, LoongArch, 68000, SuperH, x86. */
    private static final String[] NOPS = {"1f2003d5", "00f020e3", "e320f000", "00bf", "bf00", "aff30080", "f3af8000",
        "00000000", "13000000", "0100", "60000000", "00000060", "01000000", "00004003", "4e71", "0900", "0009", "90"};

    /** A NOP encoding valid at `at` that tiles `len` bytes: the longest one
     *  that decodes to a NOP at that address in its actual mode (ARM or
     *  Thumb). Never guesses. */
    private static byte[] nopEncoding(Req r, Address at, int len) throws Exception {
        Program p = r.p;
        PseudoDisassembler dis = new PseudoDisassembler(p);
        byte[] best = null;
        for (String hex : NOPS) best = longer(best, Bytes.fromHex(hex), dis, at, len);
        if (best != null) return best;
        // Another architecture: from its assembler, which takes seconds to
        // build, under each spelling.
        Encoding asm = r.programs.assembler(p, r.m);
        for (String line : new String[] {"nop", "c.nop", "nop.w"}) {
            try {
                best = longer(best, asm.of(at, line, r.m), dis, at, len);
            } catch (Exception e) {
                r.checkCancelled(); // else: the spelling is not valid here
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
            boolean nop = mn.equals("nop") || mn.startsWith("nop.") || mn.equals("c.nop") || pi.toString().equals("ori r0,r0,0x0"); // PowerPC's
            return pi.getLength() == b.length && nop ? b : best;
        } catch (Exception e) {
            return best; // not an instruction here
        }
    }
}
