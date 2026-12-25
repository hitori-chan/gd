package bridge.xnu;

import java.nio.charset.StandardCharsets;
import java.util.*;

import bridge.code.Ranges;
import bridge.cxx.VtableReader;
import bridge.program.Bytes;
import bridge.program.Scan;

import ghidra.program.model.address.Address;
import ghidra.program.model.data.CharDataType;
import ghidra.program.model.data.DataType;
import ghidra.program.model.data.ShortDataType;
import ghidra.program.model.data.UnsignedShortDataType;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

/** A kernel's tables of system calls. XNU keeps the calls' names, by number:
 *  `syscallnames` (`syscall`, `exit`, `fork`, …) and
 *  `mach_syscall_name_table` (`kern_invalid`, …). Its tables of the handlers
 *  are found by their layout, and count only when every entry has it:
 *
 *  - `sysent`, as many entries as names, whose first calls take the
 *    arguments they do;
 *  - `mach_trap_table`, as many entries as names, whose handlers are the same
 *    where the names are (every `kern_invalid`);
 *  - MIG's subsystems (`mig_kern_subsystem`): a kernel keeps no names of
 *    their routines, only their message IDs. */
final class SystemTables {
    /** A table: XNU's name for it, its address, its entry's type and size,
     *  how many there are. */
    record Table(String name, Address at, DataType entry, int size, int count) {}

    /** What a handler serves: `kind` (`BSD system call`), its number, the
     *  name the kernel has for it (null: none), where the table is, as text,
     *  and what the entry says of it (null: nothing). */
    record Call(String kind, long number, String name, Address handler, String in, String what) {
        /** `BSD system call 3, read (_sysent at A): 3 arguments (12 bytes)`. */
        String text() {
            return kind + " " + number + (name == null ? "" : ", " + name) + " (" + in + ")" + (what == null ? "" : ": " + what);
        }

        /** What the one handler of `all` serves: their numbers, and the name
         *  they share. */
        static String text(List<Call> all) {
            Call c = all.get(0);
            List<Call> same = all.stream().filter(x -> x.kind.equals(c.kind)).toList();
            if (same.size() == 1) return c.text();
            boolean one = c.name != null && same.stream().allMatch(x -> c.name.equals(x.name));
            return c.kind + "s " + Ranges.text(same.stream().mapToLong(Call::number).toArray()) + " (" + c.in + ")"
                + (one ? ", each " + c.name : "");
        }
    }

    private static final int MOST_NAMES = 4096, MOST_ROUTINES = 1024, LARGEST_REPLY = 0x10_0000;
    /** The arguments of XNU's first calls. */
    private static final Map<String, Integer> TAKES = Map.of("exit", 1, "fork", 0, "read", 3);

    final List<Table> tables = new ArrayList<>();
    final List<Call> calls = new ArrayList<>();

    private final Program p;
    private final TaskMonitor m;
    private final DispatchTypes types;
    private final VtableReader.Words words;
    private final Map<Address, long[]> data = new LinkedHashMap<>();
    private final Map<Long, Boolean> code = new HashMap<>();

    /** Read the program's; nothing when it keeps no system calls' names. */
    SystemTables(Program p, TaskMonitor m, DispatchTypes types) throws CancelledException {
        this.p = p;
        this.m = m;
        this.types = types;
        words = new VtableReader.Words(p);
        Map<String, Names> names = names(List.of(new First("syscall", Map.of(1, "exit", 2, "fork")),
            new First("kern_invalid", Map.of(10, "_kernelrpc_mach_vm_allocate_trap"))));
        Names bsd = names.get("syscall"), mach = names.get("kern_invalid");
        if (bsd == null) return;
        for (MemoryBlock b : p.getMemory().getBlocks()) {
            if (b.isInitialized() && !b.isExecute() && !b.isExternalBlock() && b.isLoaded()) load(b);
        }
        sysent(bsd);
        if (mach != null) traps(mach);
        mig();
    }

    // ── the names ──────────────────────────────────────────────────────────

    /** A table of names by its first entry, and some it has after. */
    private record First(String name, Map<Integer, String> then) {}

    private record Names(Address at, List<String> all) {}

    private Map<String, Names> names(List<First> wanted) throws CancelledException {
        List<Scan.Pattern> texts = wanted.stream()
            .map(f -> Scan.Pattern.exact((f.name + "\0").getBytes(StandardCharsets.US_ASCII))).toList();
        Map<Long, First> at = new HashMap<>();
        try {
            Scan.run(p, texts, m, (which, a) -> {
                boolean whole = a.equals(p.getMemory().getBlock(a).getStart()) || p.getMemory().getByte(a.subtract(1)) == 0;
                if (whole) at.put(a.getOffset(), wanted.get(which));
                return true;
            });
        } catch (CancelledException e) {
            throw e;
        } catch (Exception e) {
            return Map.of();
        }
        Map<String, Names> out = new HashMap<>();
        if (at.isEmpty()) return out;
        words.scan(m, (slot, v) -> {
            First f = at.get(v);
            if (f == null || out.containsKey(f.name)) return;
            for (Map.Entry<Integer, String> e : f.then.entrySet()) {
                if (!e.getValue().equals(name(slot, e.getKey()))) return;
            }
            List<String> all = new ArrayList<>();
            for (String n; all.size() < MOST_NAMES && (n = name(slot, all.size())) != null; ) all.add(n);
            out.put(f.name, new Names(slot, all));
        });
        return out;
    }

    private String name(Address table, int i) {
        try {
            Address a = words.ptr(table.add(8L * i));
            return a == null || a.getOffset() == 0 ? null : ExternalMethods.string(p, a);
        } catch (Exception e) {
            return null; // the end of the address space
        }
    }

    // ── the program's data, as words ───────────────────────────────────────

    private void load(MemoryBlock b) {
        long skip = -b.getStart().getOffset() & 7;
        int n = (int) Math.min((b.getSize() - skip) / 8, 1 << 24);
        if (n <= 0) return;
        try {
            byte[] raw = new byte[8 * n];
            Address start = b.getStart().add(skip);
            p.getMemory().getBytes(start, raw);
            long[] w = new long[n];
            for (int i = 0; i < n; i++) w[i] = Bytes.rd(raw, 8 * i, 8, false);
            data.put(start, w);
        } catch (Exception e) {
            // no bytes there
        }
    }

    private boolean code(long v) {
        if (v == 0 || v % p.getLanguage().getInstructionAlignment() != 0) return false;
        return code.computeIfAbsent(v, k -> {
            Address a = words.addr(k);
            MemoryBlock b = a == null ? null : p.getMemory().getBlock(a);
            return b != null && b.isExecute() && !b.isExternalBlock();
        });
    }

    private interface Fits {
        boolean test(long[] w, int at);
    }

    /** The first run of `n` entries of `stride` words whose word `at` is
     *  code's address, and which `fits`. */
    private Address run(int n, int stride, int at, Fits fits) throws CancelledException {
        for (Map.Entry<Address, long[]> d : data.entrySet()) {
            m.checkCancelled();
            long[] w = d.getValue();
            int[] run = new int[w.length + stride];
            for (int i = w.length - stride; i >= 0; i--) {
                if (!code(w[i + at])) continue;
                run[i] = run[i + stride] + 1;
            }
            for (int i = 0; i < w.length; i++) {
                if (run[i] >= n && fits.test(w, i)) return d.getKey().add(8L * i);
            }
        }
        return null;
    }

    private static long part(long w, int from, int bits) {
        return w >>> from & (1L << bits) - 1;
    }

    // ── sysent, mach_trap_table ────────────────────────────────────────────

    /** An entry: the handler, a munger of 32-bit arguments (kernels that take
     *  them), then the return type, the arguments' count and their bytes. */
    private void sysent(Names names) throws CancelledException {
        int n = names.all.size();
        for (int stride : new int[] {3, 2}) {
            Address at = run(n, stride, 0, (w, i) -> {
                for (int k = 0; k < n; k++) {
                    long last = w[i + k * stride + stride - 1], munge = stride == 3 ? w[i + k * stride + 1] : 0;
                    Integer takes = k < 4 ? TAKES.get(names.all.get(k)) : null;
                    if (part(last, 0, 32) > 7 || part(last, 32, 16) > 16 || part(last, 48, 16) > 128 || part(last, 48, 2) != 0
                            || munge != 0 && !code(munge) || takes != null && takes != part(last, 32, 16)) return false;
                }
                return true;
            });
            if (at == null) continue;
            int size = 8 * stride, end = size - 8;
            List<DispatchTypes.Member> members = new ArrayList<>(List.of(member("sy_call", code(), 0)));
            if (stride == 3) members.add(member("sy_arg_munge32", code(), 8));
            members.add(member("sy_return_type", DispatchTypes.INT, end));
            members.add(member("sy_narg", ShortDataType.dataType, end + 4));
            members.add(member("sy_arg_bytes", UnsignedShortDataType.dataType, end + 6));
            String in = "_sysent at " + at;
            Table t = new Table("_sysent", at, types.structure("sysent", size, members), size, n);
            tables.add(t);
            tables.add(new Table("_syscallnames", names.at, types.to(CharDataType.dataType), 8, n));
            for (int k = 0; k < n; k++) {
                long last = words.word(at.add((long) k * size + end));
                calls.add(new Call("BSD system call", k, names.all.get(k), words.ptr(at.add((long) k * size)), in,
                    count(part(last, 32, 16), "argument") + " (" + part(last, 48, 16) + " bytes)"));
            }
            return;
        }
    }

    /** An entry: the arguments' count, how many words a 32-bit task passes,
     *  whether a port is returned; the handler; a munger; in a debug kernel
     *  its name. */
    private void traps(Names names) throws CancelledException {
        int n = names.all.size();
        Map<String, List<Integer>> alike = new LinkedHashMap<>();
        for (int i = 0; i < n; i++) alike.computeIfAbsent(names.all.get(i), k -> new ArrayList<>()).add(i);
        for (int stride : new int[] {2, 3, 4}) {
            Address at = run(n, stride, 1, (w, i) -> {
                Set<Long> handlers = new HashSet<>();
                for (int k = 0; k < n; k++) {
                    if ((w[i + k * stride] >>> 24) != 0 || part(w[i + k * stride], 0, 8) > 16) return false;
                    handlers.add(w[i + k * stride + 1]);
                }
                for (List<Integer> same : alike.values()) {
                    for (int k : same) if (w[i + k * stride + 1] != w[i + same.get(0) * stride + 1]) return false;
                }
                return handlers.size() >= alike.size() / 2;
            });
            if (at == null) continue;
            int size = 8 * stride;
            List<DispatchTypes.Member> members = new ArrayList<>(List.of(member("mach_trap_arg_count", DispatchTypes.U8, 0),
                member("mach_trap_u32_words", DispatchTypes.U8, 1), member("mach_trap_returns_port", DispatchTypes.U8, 2),
                member("mach_trap_function", code(), 8)));
            if (stride > 2) members.add(member("mach_trap_arg_munge32", code(), 0x10));
            if (stride > 3) members.add(member("mach_trap_name", types.to(CharDataType.dataType), 0x18));
            String in = "_mach_trap_table at " + at;
            Table t = new Table("_mach_trap_table", at, types.structure("mach_trap_t", size, members), size, n);
            tables.add(t);
            tables.add(new Table("_mach_syscall_name_table", names.at, types.to(CharDataType.dataType), 8, n));
            for (int k = 0; k < n; k++) {
                long first = words.word(at.add((long) k * size));
                calls.add(new Call("mach trap", k, names.all.get(k), words.ptr(at.add((long) k * size + 8)), in,
                    count(part(first, 0, 8), "argument")));
            }
            return;
        }
    }

    // ── MIG ────────────────────────────────────────────────────────────────

    /** Every subsystem: its server routine, the first message ID and the one
     *  past the last, the biggest reply, a word of 0, then for each ID its
     *  routine: the work, the stub that unpacks the message, how many words
     *  and descriptors it takes, and its reply. */
    private void mig() throws CancelledException {
        for (Map.Entry<Address, long[]> d : data.entrySet()) {
            m.checkCancelled();
            long[] w = d.getValue();
            for (int i = 0; i + 8 <= w.length; i++) {
                if (w[i + 3] != 0 || w[i + 2] >>> 32 != 0 || !code(w[i])) continue;
                long first = part(w[i + 1], 0, 32), n = part(w[i + 1], 32, 32) - first, largest = w[i + 2];
                if (first == 0 || n <= 0 || n > MOST_ROUTINES || largest == 0 || largest > LARGEST_REPLY || i + 4 + 4 * n > w.length) continue;
                if (routines(w, i + 4, (int) n, largest)) subsystem(d.getKey().add(8L * i), first, (int) n);
            }
        }
    }

    /** `n` routines at `at`: code or none each, few words and descriptors,
     *  and `largest` the largest of their replies. */
    private boolean routines(long[] w, int at, int n, long largest) {
        long most = 0;
        for (int k = 0; k < n; k++) {
            int i = at + 4 * k;
            long reply = part(w[i + 3], 32, 32);
            if (w[i] != 0 && !code(w[i]) || w[i + 1] != 0 && !code(w[i + 1]) || part(w[i + 2], 0, 32) > 256
                    || part(w[i + 2], 32, 32) > 64 || part(w[i + 3], 0, 32) > 64 || reply > largest) return false;
            if (w[i + 1] != 0 && reply == 0) return false;
            most = Math.max(most, reply);
        }
        return most == largest;
    }

    private void subsystem(Address at, long first, int n) {
        String in = "the subsystem of " + first + "–" + (first + n - 1) + " at " + at;
        Table head = new Table(null, at, types.structure("mig_kern_subsystem", 0x20, List.of(member("kserver", code(), 0),
            member("start", DispatchTypes.INT, 8), member("end", DispatchTypes.INT, 0xc), member("maxsize", DispatchTypes.U32, 0x10),
            member("reserved", DispatchTypes.U64, 0x18))), 0x20, 0);
        Table all = new Table(null, at.add(0x20), types.structure("kern_routine_descriptor", 0x20, List.of(
            member("impl_routine", code(), 0), member("kstub_routine", code(), 8), member("argc", DispatchTypes.U32, 0x10),
            member("descr_count", DispatchTypes.U32, 0x14), member("reply_descr_count", DispatchTypes.U32, 0x18),
            member("max_reply_msg", DispatchTypes.U32, 0x1c))), 0x20, n);
        tables.add(head);
        tables.add(all);
        calls.add(new Call("server of MIG routine", first, null, words.ptr(at), in, null));
        for (int k = 0; k < n; k++) {
            Address r = at.add(0x20 + 0x20L * k), work = words.ptr(r), stub = words.ptr(r.add(8));
            if (stub.getOffset() != 0) calls.add(new Call("MIG routine", first + k, null, stub, in,
                count(words.u32(r.add(0x10)), "argument word") + ", a reply of at most " + Bytes.hex(words.u32(r.add(0x1c))) + " bytes"));
            if (work.getOffset() != 0) calls.add(new Call("work of MIG routine", first + k, null, work, in, null));
        }
    }

    // ───────────────────────────────────────────────────────────────────────

    private DataType code() {
        return types.to(DispatchTypes.VOID);
    }

    private static DispatchTypes.Member member(String name, DataType t, int at) {
        return new DispatchTypes.Member(name, t, at);
    }

    static String count(long n, String what) {
        return n + " " + what + (n == 1 ? "" : "s");
    }
}
