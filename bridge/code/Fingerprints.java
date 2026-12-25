package bridge.code;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.*;

import com.google.gson.JsonArray;
import com.google.gson.JsonObject;

import bridge.Json;
import bridge.Programs;
import bridge.Registry;
import bridge.Req;
import bridge.cxx.Ptrauth;
import bridge.cxx.Vtables;
import bridge.program.Bytes;
import bridge.program.Imports;
import bridge.program.Masked;
import bridge.program.Names;
import bridge.program.Prog;
import bridge.work.Baseline;

import ghidra.program.database.mem.FileBytes;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressRange;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.address.AddressSpace;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Listing;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.Memory;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.mem.MemoryBlockSourceInfo;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.ReferenceManager;
import ghidra.program.model.symbol.SourceType;
import ghidra.program.model.symbol.Symbol;
import ghidra.util.exception.CancelledException;

/** What `gd diff` matches a program's functions with another build's by:
 *  each one's symbols, its instructions (Masked) and what they refer to,
 *  the function pointers the data holds, and the slots of the vtables.
 *  Addresses are offsets from the lowest one (`base`), in hex in the lists
 *  that are one string. */
public final class Fingerprints {
    public static void register(Registry r) {
        r.prog("fingerprints", "Each function's code with addresses masked and what it refers to, to match another build's",
            q -> new Fingerprints(q).all());
        r.prog("revision", "What tells the program's state from another: its save, or this process's count of changes",
            q -> Json.obj("id", q.p.getDomainFile().getFileID(), "state", state(q.p)));
    }

    private static final String PROCESS = ProcessHandle.current().pid() + "." + System.currentTimeMillis();

    /** The program's state: as it was saved, or as changed since. */
    static String state(Program p) {
        String saved = Programs.save(p.getDomainFile());
        return p.isChanged() ? saved + "." + PROCESS + "." + p.getModificationNumber() : saved;
    }

    private final Req r;
    private final Program p;
    private final Memory mem;
    private final Listing listing;
    private final ReferenceManager rm;
    private final AddressSpace space;
    private final long base;
    private final Masked masked;
    /** The functions listed, by entry. */
    private final Set<Address> entries = new HashSet<>();
    /** What the code refers to but functions (target). */
    private final Map<Address, JsonArray> targets = new TreeMap<>();

    private Fingerprints(Req r) {
        this.r = r;
        p = r.p;
        mem = p.getMemory();
        listing = p.getListing();
        rm = p.getReferenceManager();
        space = p.getAddressFactory().getDefaultAddressSpace();
        base = Prog.ramMin(p).getOffset();
        masked = new Masked(p);
    }

    private JsonObject all() throws Exception {
        List<Function> fs = new ArrayList<>();
        int elsewhere = 0;
        for (Function f : p.getFunctionManager().getFunctions(true)) {
            if (Prog.inExternalBlock(f)) continue;
            if (f.getEntryPoint().getAddressSpace() != space) {
                elsewhere++;
                continue;
            }
            fs.add(f);
            entries.add(f.getEntryPoint());
        }
        if (elsewhere > 0) {
            r.notes.add(p.getDomainFile().getName() + ": " + elsewhere + (elsewhere == 1 ? " function" : " functions") + " outside the " + space.getName() + " space left out");
        }
        r.m.initialize(fs.size());
        r.m.setMessage("reading the functions of " + p.getDomainFile().getName());
        JsonArray functions = new JsonArray();
        for (Function f : fs) {
            r.checkCancelled();
            r.m.incrementProgress(1);
            functions.add(function(f));
        }
        JsonArray data = new JsonArray();
        targets.values().forEach(data::add);
        String printed = p.getImageBase().toString();
        return Json.obj("program", p.getDomainFile().getName(), "sha256", p.getExecutableSHA256(),
            "base", Bytes.hex(base), "prefix", printed.substring(0, printed.lastIndexOf(':') + 1), "functions", functions,
            "data", data, "pointers", pointers(), "vtables", vtables(), "imports", imports());
    }

    /** What it imports, functions and data: [its symbol, its name where
     *  that is another]. */
    private JsonArray imports() {
        Map<String, String> all = new TreeMap<>();
        for (Symbol s : new Imports(p).all()) all.putIfAbsent(Imports.symbol(s), Names.qn(s));
        JsonArray out = new JsonArray();
        all.forEach((symbol, name) -> {
            JsonArray one = new JsonArray();
            one.add(symbol);
            if (!name.equals(symbol)) one.add(name);
            out.add(one);
        });
        return out;
    }

    private long off(Address a) {
        return a.getOffset() - base;
    }

    // ── functions ──────────────────────────────────────────────────────────

    private JsonObject function(Function f) throws Exception {
        Address entry = f.getEntryPoint();
        JsonObject o = Json.obj("at", off(entry), "name", Names.qn(f));
        Function to = Prog.thunkBase(f);
        if (to.isExternal()) {
            o.addProperty("import", Imports.symbol(to.getSymbol()));
            return o;
        }
        if (to != f && to.getEntryPoint().getAddressSpace() == space) o.addProperty("thunk", off(to.getEntryPoint()));
        JsonArray symbols = symbols(entry);
        if (!symbols.isEmpty()) o.add("symbols", symbols);
        if (f.getSymbol().getSource() == SourceType.USER_DEFINED && !Baseline.own(f.getSymbol())) o.addProperty("given", true);
        code(f, o);
        return o;
    }

    /** The symbols at `a` as the file has them, one a user's rename took
     *  the place of too: mangled ones without their demangled form. */
    private JsonArray symbols(Address a) {
        Set<String> out = new LinkedHashSet<>();
        String replaced = Baseline.replaced(p, a);
        if (replaced != null) out.add(replaced);
        String mangled = Ptrauth.mangledAt(p, a);
        for (Symbol s : p.getSymbolTable().getSymbols(a)) {
            if (s.getSource() == SourceType.DEFAULT || s.isDynamic()) continue;
            boolean demangled = mangled != null && s.isPrimary() && s.getSource() != SourceType.USER_DEFINED
                && !Names.looksMangled(s.getName());
            if (!demangled) out.add(Names.looksMangled(s.getName()) ? s.getName() : Names.qn(s));
        }
        JsonArray all = new JsonArray();
        out.forEach(all::add);
        return all;
    }

    /** The function's instructions: `chunks`, the runs of them that lie
     *  together (`start:count`, the entry's first); their `size` in bytes,
     *  or `sizes`, a digit each (base 36), when they differ; `code`, their hashes; `refs`, what they refer
     *  to (`instruction:address`); `hash` and `loose`, all of it, its jumps
     *  told by the instruction they reach; `blocks`. */
    private void code(Function f, JsonObject o) throws Exception {
        List<AddressRange> ranges = new ArrayList<>();
        for (AddressRange g : f.getBody()) {
            if (g.contains(f.getEntryPoint())) ranges.add(0, g);
            else ranges.add(g);
        }
        Map<Address, Reference[]> refsAt = new HashMap<>();
        for (Address a : rm.getReferenceSourceIterator(f.getBody(), true)) refsAt.put(a, rm.getReferencesFrom(a));
        masked.start();
        Map<Address, Integer> index = new HashMap<>();
        List<Masked.Code> codes = new ArrayList<>();
        List<Object[]> jumps = new ArrayList<>(); // {instruction, its target}
        StringBuilder chunks = new StringBuilder(), sizes = new StringBuilder(), refs = new StringBuilder();
        int size = -1, run = 0;
        boolean uniform = true;
        Address expected = null;
        for (AddressRange g : ranges) {
            byte[] bytes = new byte[(int) g.getLength()];
            mem.getBytes(g.getMinAddress(), bytes);
            for (Instruction in : listing.getInstructions(new AddressSet(g), true)) {
                r.checkCancelled();
                Address at = in.getMinAddress();
                int i = codes.size(), n = in.getLength(), from = (int) at.subtract(g.getMinAddress());
                if (!at.equals(expected)) {
                    if (run > 0) chunks.append(run).append(' ');
                    chunks.append(Long.toHexString(off(at))).append(':');
                    run = 0;
                }
                run++;
                expected = at.addNoWrap(n);
                uniform &= size < 0 || size == n;
                size = n;
                sizes.append(Character.forDigit(Math.min(n, 35), 36));
                index.put(at, i);
                Reference[] here = refsAt.get(at);
                codes.add(masked.next(in, Arrays.copyOfRange(bytes, from, Math.min(from + n, bytes.length)), here));
                if (in.getFlowType().isJump() || in.getFlowType().isConditional()) {
                    for (Address t : in.getDefaultFlows()) if (f.getBody().contains(t)) jumps.add(new Object[] {i, t});
                }
                if (here != null) refer(f, i, here, refs);
            }
        }
        if (codes.isEmpty()) return;
        chunks.append(run);
        ByteBuffer code = ByteBuffer.allocate(6 * codes.size()).order(ByteOrder.LITTLE_ENDIAN);
        long hash = 0, loose = 0;
        for (Masked.Code c : codes) {
            code.putInt(c.exact()).putShort((short) c.shape());
            hash = mix(hash, c.exact());
            loose = mix(loose, c.loose());
        }
        for (Object[] j : jumps) {
            long to = (long) (int) j[0] << 32 | index.getOrDefault(j[1], -1) & 0xffffffffL;
            hash = mix(hash, to);
            loose = mix(loose, to);
        }
        Json.putAll(o, "chunks", chunks, "size", uniform ? size : null, "sizes", uniform ? null : sizes, "code", Base64.getEncoder().encodeToString(code.array()),
            "hash", Long.toHexString(hash), "loose", Long.toHexString(loose));
        if (!refs.isEmpty()) o.addProperty("refs", refs.toString().trim());
    }

    private static long mix(long h, long v) {
        h = (h ^ v) * 0x9e3779b97f4a7c15L;
        return h ^ (h >>> 29);
    }

    /** What instruction `i` refers to outside the function's own code. */
    private void refer(Function f, int i, Reference[] here, StringBuilder refs) {
        if (here.length > 1) {
            here = here.clone();
            Arrays.sort(here, Comparator.comparing(Reference::getOperandIndex).thenComparing(x -> x.getReferenceType().getName())
                .thenComparing(Reference::getToAddress));
        }
        Address last = null;
        for (Reference x : here) {
            Address to = x.getToAddress();
            if (to.getAddressSpace() != space || to.equals(last)) continue;
            if (!to.equals(f.getEntryPoint()) && f.getBody().contains(to)) continue;
            last = to;
            refs.append(Integer.toHexString(i)).append(':').append(Long.toHexString(off(to))).append(' ');
            if (!entries.contains(to)) targets.computeIfAbsent(to, this::target);
        }
    }

    // ── data ───────────────────────────────────────────────────────────────

    /** [address, its symbols, a hash of the string there]. */
    private JsonArray target(Address a) {
        JsonArray t = new JsonArray();
        t.add(off(a));
        Function f = p.getFunctionManager().getFunctionAt(a);
        Function to = f == null ? null : Prog.thunkBase(f);
        JsonArray symbols = symbols(a);
        if (to != null && to.isExternal()) {
            symbols = new JsonArray();
            symbols.add(Imports.symbol(to.getSymbol()));
        }
        Integer s = string(a);
        if (symbols.isEmpty() && s == null) return t;
        t.add(symbols);
        if (s != null) t.add(Integer.toUnsignedLong(s));
        return t;
    }

    /** The text at `a`, outside code, as a hash: printable, ended by a NUL,
     *  four bytes at least (of its first 80: a match needs no more). */
    private Integer string(Address a) {
        MemoryBlock b = mem.getBlock(a);
        if (b == null || !b.isInitialized() || b.isExecute()) return null;
        byte[] buf = new byte[80];
        int n;
        try {
            n = mem.getBytes(a, buf);
        } catch (Exception e) {
            return null;
        }
        int i = 0;
        while (i < n && (Bytes.printable(buf[i]) || buf[i] == '\n')) i++;
        return i < 4 || (i < n && buf[i] != 0) ? null : Masked.hash(Bytes.cstring(Arrays.copyOf(buf, i), 0));
    }

    /** The function pointers the data holds, in address order:
     *  `cell:function`. */
    private String pointers() throws Exception {
        StringBuilder out = new StringBuilder();
        int w = p.getDefaultPointerSize();
        boolean big = p.getLanguage().isBigEndian();
        Set<Long> at = new HashSet<>();
        for (Address e : entries) at.add(e.getOffset());
        for (MemoryBlock b : mem.getBlocks()) {
            if (!b.isLoaded() || !b.isInitialized() || b.isExecute() || b.isExternalBlock() || Prog.metaBlock(b)
                    || b.getStart().getAddressSpace() != space) continue;
            byte[] buf = new byte[1 << 20];
            for (long off = (w - b.getStart().getOffset() % w) % w; off + w <= b.getSize(); ) {
                r.checkCancelled();
                int n = (int) Math.min(buf.length, b.getSize() - off) / w * w;
                if (n <= 0 || mem.getBytes(b.getStart().add(off), buf, 0, n) != n) break;
                for (int i = 0; i + w <= n; i += w) {
                    long v = Bytes.rd(buf, i, w, big);
                    if (v != 0 && w == 4 && (v & 1) != 0 && !at.contains(v)) v--; // Thumb
                    if (v == 0 || !at.contains(v)) continue;
                    out.append(Long.toHexString(b.getStart().getOffset() + off + i - base)).append(':')
                        .append(Long.toHexString(v - base)).append(' ');
                }
                off += n;
            }
        }
        return out.toString().trim();
    }

    /** Each vtable: its class, its slot 0 and what each slot holds, as
     *  `function` or `function/discriminator` (`-`: no function here). */
    private JsonArray vtables() throws CancelledException {
        JsonArray out = new JsonArray();
        for (Vtables.Cls c : Vtables.of(p, r.m).classes) {
            for (Vtables.Vtable vt : c.vtables()) {
                r.checkCancelled();
                if (vt.point().getAddressSpace() != space) continue;
                Map<Address, Integer> discs = discriminators(vt);
                StringBuilder slots = new StringBuilder();
                for (Vtables.Entry e : vt.entries()) {
                    boolean here = e.target() != null && entries.contains(e.target());
                    slots.append(here ? Long.toHexString(off(e.target())) : "-");
                    if (here && discs.containsKey(e.cell())) slots.append('/').append(Integer.toHexString(discs.get(e.cell())));
                    slots.append(' ');
                }
                out.add(Json.obj("class", vt.cls() + (vt.offset() == 0 ? "" : vt.offset()), "slots", slots.toString().trim()));
            }
        }
        return out;
    }

    /** The discriminators the vtable's slots are signed with, by cell: an
     *  arm64e file holds an authenticated pointer as linked (bit 63 set, 62
     *  clear), its discriminator above the target's offset from one base.
     *  Words that agree on no base are something else; a kext taken out of a
     *  kernelcache holds plain pointers, and none. */
    private Map<Address, Integer> discriminators(Vtables.Vtable vt) {
        Map<Address, Integer> out = new HashMap<>();
        if (p.getDefaultPointerSize() != 8) return out;
        Map<Long, Integer> bases = new HashMap<>();
        for (Vtables.Entry e : vt.entries()) {
            if (e.target() == null) continue;
            Long word = linked(e.cell());
            if (word == null || word >>> 62 != 2 || word == e.target().getOffset()) continue;
            out.put(e.cell(), (int) (word >>> 32) & 0xffff);
            bases.merge(e.target().getOffset() - (word & 0xffffffffL), 1, Integer::sum);
        }
        return bases.size() == 1 ? out : Map.of();
    }

    /** The word at `a` in the imported file; null: none. */
    private Long linked(Address a) {
        MemoryBlock b = mem.getBlock(a);
        if (b == null) return null;
        for (MemoryBlockSourceInfo s : b.getSourceInfos()) {
            FileBytes file = s.getFileBytes().orElse(null);
            if (file == null || !s.contains(a)) continue;
            byte[] w = new byte[8];
            try {
                file.getOriginalBytes(s.getFileBytesOffset(a), w);
                return Bytes.rd(w, 0, 8, p.getLanguage().isBigEndian());
            } catch (Exception e) {
                return null;
            }
        }
        return null;
    }
}
