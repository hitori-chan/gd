package bridge.btf;

import java.io.File;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.nio.file.AccessMode;
import java.nio.file.Files;
import java.util.Arrays;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Map;
import java.util.Set;

import bridge.Err;

import ghidra.app.util.bin.FileByteProvider;
import ghidra.app.util.bin.format.elf.ElfException;
import ghidra.app.util.bin.format.elf.ElfHeader;
import ghidra.app.util.bin.format.elf.ElfSectionHeader;

/** BTF, the types a Linux kernel, its modules and eBPF programs carry: a
 *  list of types that name each other by number. A module's goes on from its
 *  kernel's: its numbers, and its names' places, start where those end. */
final class Btf {
    static final int VOID = 0, INT = 1, PTR = 2, ARRAY = 3, STRUCT = 4, UNION = 5, ENUM = 6, FWD = 7, TYPEDEF = 8, VOLATILE = 9, CONST = 10,
        RESTRICT = 11, FUNC = 12, FUNC_PROTO = 13, VAR = 14, DATASEC = 15, FLOAT = 16, DECL_TAG = 17, TYPE_TAG = 18, ENUM64 = 19;

    private static final int MAGIC = 0xeb9f;

    private final Btf base;
    private final ByteBuffer types;
    private final byte[] names;
    /** Where each type is in `types`, from the first of its own on. */
    private int[] at = new int[1024];
    private int own;
    private Map<String, Integer> composites;
    private Set<String> called;
    /** How far each leads, once it is known (`sound`). */
    private int[] depths;
    /** Of a module's kernel's types, those its kernel here hasn't. */
    private int unknown;

    /** One in `b`, that goes on from `base` (or null). */
    Btf(byte[] b, Btf base) {
        this.base = base;
        ByteBuffer in = ByteBuffer.wrap(b);
        if (b.length < 24 || !magic(b)) throw bad("no BTF header");
        in.order(b[0] == (byte) MAGIC ? ByteOrder.LITTLE_ENDIAN : ByteOrder.BIG_ENDIAN);
        long head = in.getInt(4) & 0xffffffffL;
        types = part(in, head + (in.getInt(8) & 0xffffffffL), in.getInt(12) & 0xffffffffL);
        ByteBuffer text = part(in, head + (in.getInt(16) & 0xffffffffL), in.getInt(20) & 0xffffffffL);
        names = new byte[text.remaining()];
        text.get(names);
        index();
    }

    private Btf(ByteBuffer types, byte[] names, Btf base) {
        this.base = base;
        this.types = types;
        this.names = names;
        index();
    }

    private void index() {
        int next = 0;
        while (next < types.limit()) {
            if (own == at.length) at = Arrays.copyOf(at, 2 * own);
            at[own++] = next;
            next += 12;
            if (next > types.limit()) throw bad("it ends in a type");
            int id = first() + own - 1, n = count(id);
            next += switch (kind(id)) {
                case INT, VAR, DECL_TAG -> 4;
                case ARRAY -> 12;
                case STRUCT, UNION, DATASEC, ENUM64 -> 12 * n;
                case ENUM, FUNC_PROTO -> 8 * n;
                case PTR, FWD, TYPEDEF, VOLATILE, CONST, RESTRICT, FUNC, FLOAT, TYPE_TAG -> 0;
                default -> throw bad("a type of kind " + kind(id) + ", which gd doesn't know");
            };
        }
        if (next != types.limit()) throw bad("it ends in a type");
    }

    static boolean magic(byte[] b) {
        return b.length > 1 && (b[0] == (byte) MAGIC && b[1] == (byte) (MAGIC >> 8) || b[1] == (byte) MAGIC && b[0] == (byte) (MAGIC >> 8));
    }

    /** A kernel's: vmlinux, or its BTF alone as /sys/kernel/btf/vmlinux. */
    static Btf kernel(File f) throws IOException {
        byte[] b = null;
        try (FileByteProvider file = new FileByteProvider(f, null, AccessMode.READ)) {
            if (magic(file.readBytes(0, 2))) b = Files.readAllBytes(f.toPath());
            else {
                ElfHeader elf = new ElfHeader(file, e -> {});
                elf.parse();
                ElfSectionHeader s = elf.getSection(".BTF");
                if (s != null) b = file.readBytes(s.getOffset(), s.getSize());
            }
        } catch (ElfException e) {
            // said below
        }
        if (b == null) throw Err.badArgs(f + " has no BTF").hint("--btf takes the kernel's vmlinux, not the packed vmlinuz, or /sys/kernel/btf/vmlinux");
        Btf all = new Btf(b, null);
        if (!all.whole()) throw Err.badArgs(f + " has a module's BTF, not a kernel's");
        all.sound();
        return all;
    }

    /** The release a kernel's file is of (`7.0.0-generic`), or null: a
     *  vmlinux has it in its banner, the running one's BTF has none. */
    static String release(File f) throws IOException {
        if (f.getCanonicalPath().startsWith("/sys/kernel/btf/")) return System.getProperty("os.version");
        try (FileByteProvider file = new FileByteProvider(f, null, AccessMode.READ)) {
            if (magic(file.readBytes(0, 2))) return null;
            ElfHeader elf = new ElfHeader(file, e -> {});
            elf.parse();
            ElfSectionHeader s = elf.getSection(".rodata");
            if (s == null) return null;
            String text = new String(file.readBytes(s.getOffset(), s.getSize()), StandardCharsets.ISO_8859_1), banner = "Linux version ";
            // `Linux version %s` is a format of its own
            for (int i = text.indexOf(banner); i >= 0; i = text.indexOf(banner, i + 1)) {
                int from = i + banner.length(), to = from;
                while (to < text.length() && text.charAt(to) > ' ') to++;
                if (to > from && Character.isDigit(text.charAt(from))) return text.substring(from, to);
            }
        } catch (ElfException e) {
            // no kernel's file
        }
        return null;
    }

    /** A module's built outside its kernel's tree. It goes on from a list of
     *  its own, `near`, that has of each of the kernel's types it uses the
     *  kind, the name and the size, so that it fits more than one build. As
     *  the kernel does, each is looked for in `kernel` by those, and what
     *  names it names that one. */
    static Btf outside(byte[] own, byte[] near, Btf kernel) {
        Btf from = new Btf(near, null), all = new Btf(own, from);
        if (!from.whole() || !all.whole()) throw bad("it doesn't go with its .BTF.base");
        Map<String, Integer> has = new HashMap<>();
        for (int id = 1; id < kernel.end(); id++) {
            String key = kernel.key(id);
            if (key != null) has.merge(key, id, (a, b) -> kernel.kind(a) == INT || kernel.kind(a) == FLOAT ? a : 0);
        }
        // Both lists become the module's own, and go on from the kernel's.
        int[] now = new int[all.end()];
        int missing = 0;
        for (int id = 1; id < all.end(); id++) {
            String key = id < from.end() ? from.key(id) : null;
            int found = key == null ? 0 : has.getOrDefault(key, 0);
            if (key != null && found == 0) missing++;
            now[id] = found != 0 ? found : kernel.end() - 1 + id;
        }
        int text = kernel.namesFrom() + kernel.names.length;
        ByteBuffer types = ByteBuffer.allocate(from.types.limit() + all.types.limit()).order(kernel.types.order());
        for (int id = 1; id < all.end(); id++) {
            int kind = all.kind(id), n = all.count(id);
            boolean gone = id < from.end() && now[id] < kernel.end();
            types.putInt(gone ? text : text + all.word(id, 0)).putInt(all.word(id, 4));
            types.putInt(switch (kind) {
                case PTR, TYPEDEF, VOLATILE, CONST, RESTRICT, FUNC, FUNC_PROTO, VAR, DECL_TAG, TYPE_TAG -> now[all.to(id)];
                default -> all.size(id);
            });
            // the words behind: of how many each is, which is a name, a type
            int each = switch (kind) {
                case ARRAY, STRUCT, UNION, DATASEC, ENUM64 -> 3;
                case ENUM, FUNC_PROTO -> 2;
                default -> 1;
            };
            int words = switch (kind) {
                case INT, VAR, DECL_TAG -> 1;
                case ARRAY -> 3;
                default -> each == 1 ? 0 : each * n;
            };
            for (int i = 0; i < words; i++) {
                int w = all.more(id, i), at = i % each;
                boolean name = at == 0 && (kind == STRUCT || kind == UNION || kind == ENUM || kind == ENUM64 || kind == FUNC_PROTO);
                boolean type = kind == ARRAY ? at < 2 : kind == DATASEC ? at == 0 : at == 1 && (kind == STRUCT || kind == UNION || kind == FUNC_PROTO);
                types.putInt(name ? text + w : type ? now[w] : w);
            }
        }
        byte[] names = Arrays.copyOf(from.names, from.names.length + all.names.length);
        System.arraycopy(all.names, 0, names, from.names.length, all.names.length);
        Btf out = new Btf(types.flip(), names, kernel);
        out.unknown = missing;
        return out;
    }

    /** What a type is found by in another list: its kind, size and name.
     *  Null for one that isn't, as it is a declaration, or has no name. */
    String key(int id) {
        int kind = kind(id) == ENUM64 ? ENUM : kind(id);
        return switch (kind) {
            case INT, FLOAT, STRUCT, UNION, ENUM -> name(id).isEmpty() ? null : kind + " " + size(id) + " " + name(id);
            case TYPEDEF -> kind + " " + name(id);
            default -> null;
        };
    }

    int unknown() {
        return unknown;
    }

    private static ByteBuffer part(ByteBuffer in, long from, long size) {
        if (from + size > in.limit()) throw bad("it is cut short");
        return in.slice((int) from, (int) size).order(in.order());
    }

    private static Err bad(String why) {
        return Err.badArgs("cannot read the BTF: " + why);
    }

    /** The first number of its own: 0 is `void`. */
    int first() {
        return base == null ? 1 : base.end();
    }

    int end() {
        return first() + own;
    }

    private int namesFrom() {
        return base == null ? 0 : base.namesFrom() + base.names.length;
    }

    private int word(int id, int byteOffset) {
        return id < first() ? base.word(id, byteOffset) : types.getInt(at[id - first()] + byteOffset);
    }

    /** The i-th word behind a type's three first. */
    int more(int id, int i) {
        return word(id, 12 + 4 * i);
    }

    int kind(int id) {
        return id == 0 ? VOID : word(id, 4) >>> 24 & 0x1f;
    }

    int count(int id) {
        return word(id, 4) & 0xffff;
    }

    /** Of a structure: members have bit widths; of an enum: signed; of a
     *  declaration: a union's. */
    boolean flag(int id) {
        return word(id, 4) < 0;
    }

    /** Bytes, of a kind that has them; else `to`. */
    int size(int id) {
        return word(id, 8);
    }

    /** The type this one is of. */
    int to(int id) {
        return word(id, 8);
    }

    String name(int id) {
        return text(word(id, 0));
    }

    String text(int place) {
        if (place < namesFrom()) return base.text(place);
        int from = place - namesFrom(), end = from;
        while (end < names.length && names[end] != 0) end++;
        return new String(names, from, end - from, StandardCharsets.UTF_8);
    }

    /** `id` without its qualifiers. */
    int plain(int id) {
        while (switch (kind(id)) {
            case VOLATILE, CONST, RESTRICT, TYPE_TAG -> true;
            default -> false;
        }) id = to(id);
        return id;
    }

    boolean composite(int id) {
        return kind(id) == STRUCT || kind(id) == UNION;
    }

    /** What it names is in it, or in its base, and is what it should be: not
     *  so for a module's without its kernel's, or with another one's. */
    boolean whole() {
        for (int id = first(); id < end(); id++) {
            if (!starts(word(id, 0))) return false;
            boolean fits = switch (kind(id)) {
                case INT, FLOAT, FWD, ENUM, ENUM64 -> true;
                case FUNC -> type(to(id)) && kind(to(id)) == FUNC_PROTO;
                case ARRAY -> type(more(id, 0)) && type(more(id, 1));
                case STRUCT, UNION -> members(id, 3, 1);
                case FUNC_PROTO -> type(to(id)) && members(id, 2, 1);
                case DATASEC -> members(id, 3, 0);
                default -> type(to(id));
            };
            if (!fits) return false;
        }
        return true;
    }

    /** Types lead to each other in circles through structures alone: another
     *  circle has no end, and no compiler makes one. */
    static final int DEEPEST = 200;
    static final String TOO_DEEP = "cannot read the BTF: types in themselves, or nested too deep";

    void sound() {
        depths = new int[own];
        for (int id = first(); id < end(); id++) depth(id, DEEPEST);
    }

    private int depth(int id, int left) {
        if (id < first()) return id == 0 ? 0 : base.depths[id - 1];
        if (depths[id - first()] != 0) return depths[id - first()];
        if (left == 0) throw Err.badArgs(TOO_DEEP);
        int most = switch (kind(id)) {
            case PTR, TYPEDEF, VOLATILE, CONST, RESTRICT, TYPE_TAG, FUNC, VAR -> depth(to(id), left - 1);
            case ARRAY -> depth(more(id, 0), left - 1);
            case FUNC_PROTO -> {
                int d = depth(to(id), left - 1);
                for (int i = 0; i < count(id); i++) d = Math.max(d, depth(more(id, 2 * i + 1), left - 1));
                yield d;
            }
            default -> 0;
        };
        if (most >= DEEPEST) throw Err.badArgs(TOO_DEEP);
        return depths[id - first()] = most + 1;
    }

    private boolean members(int id, int words, int type) {
        for (int i = 0; i < count(id); i++) {
            if (!type(more(id, words * i + type)) || type == 1 && !starts(more(id, words * i))) return false;
        }
        return true;
    }

    private boolean type(int id) {
        return id >= 0 && id < end();
    }

    /** A name starts there. */
    private boolean starts(int place) {
        if (place >= 0 && place < namesFrom()) return base.starts(place);
        int i = place - namesFrom();
        return i >= 0 && i < names.length && (i == 0 || names[i - 1] == 0);
    }

    /** Its own functions by name: a type of the kind FUNC. */
    Map<String, Integer> functions() {
        Map<String, Integer> out = new HashMap<>();
        for (int id = first(); id < end(); id++) if (kind(id) == FUNC) out.put(name(id), id);
        return out;
    }

    /** Those of its types, and its base's. */
    Set<String> names() {
        if (called == null) {
            called = new HashSet<>();
            for (int id = 1; id < end(); id++) {
                switch (kind(id)) {
                    case STRUCT, UNION, ENUM, ENUM64, FWD, TYPEDEF -> called.add(name(id));
                    default -> { }
                }
            }
        }
        return called;
    }

    /** The structure or union a declaration (`struct page;`) is of; 0 when
     *  there is none, or two. */
    int declared(int fwd) {
        if (composites == null) {
            composites = new HashMap<>();
            for (int id = 1; id < end(); id++) {
                if (composite(id) && !name(id).isEmpty()) composites.merge(kind(id) + name(id), id, (a, b) -> 0);
            }
        }
        return composites.getOrDefault((flag(fwd) ? UNION : STRUCT) + name(fwd), 0);
    }

    Btf base() {
        return base;
    }

    boolean big() {
        return types.order() == ByteOrder.BIG_ENDIAN;
    }
}
