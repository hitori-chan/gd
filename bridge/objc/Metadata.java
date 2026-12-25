package bridge.objc;

import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.util.*;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import ghidra.app.util.PseudoDisassembler;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.Memory;
import ghidra.program.model.mem.MemoryAccessException;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.symbol.SourceType;
import ghidra.program.model.symbol.Symbol;

/** A program's Objective-C classes as its metadata has them, what the
 *  runtime itself reads: each class's superclass, size, methods, instance
 *  variables, protocols and categories. A class of another image is known
 *  by name alone, and by the categories this image adds to it.
 *
 *  Read once, on first use, and kept: it is the file's bytes, which no
 *  annotation changes. */
public final class Metadata {
    /** A method: an instance's (`-`) or the class's own (`+`: `meta`), the
     *  category that adds it (null: the class itself), its type encoding,
     *  its code, which can be Thumb's. */
    public record Method(Cls cls, String category, boolean meta, String selector, String types, Address at, boolean thumb) {
        /** As Objective-C writes it: `-[Store save:]`, `+[Store(Disk) open]`. */
        @Override
        public String toString() {
            return new Methods.Name(meta, cls.name, category, selector).toString();
        }
    }

    /** An instance variable; `cell` holds its offset, which the runtime
     *  moves when a superclass in another image has grown. */
    public record Ivar(String name, String type, long offset, int size, Address cell) {}

    /** A class; `at` is null for one of another image. */
    public static final class Cls {
        public final String name;
        public Address at;
        /** Its superclass's name; null for a root class, or one of another
         *  image. */
        public String base;
        public long size;
        public final List<Method> methods = new ArrayList<>();
        public final List<Ivar> ivars = new ArrayList<>();
        public final Set<String> protocols = new LinkedHashSet<>(), categories = new LinkedHashSet<>();

        private Cls(String name) {
            this.name = name;
        }

        /** The method it (or a category of it) has for a selector, or null. */
        public Method method(String selector, boolean meta) {
            Method found = null;
            for (Method m : methods) { // the last: a category's replaces the class's
                if (m.meta == meta && m.selector.equals(selector)) found = m;
            }
            return found;
        }
    }

    /** A class object, or with `meta` its metaclass's. */
    record Object(String cls, boolean meta) {}

    static final String CLASS = "_OBJC_CLASS_$_", METACLASS = "_OBJC_METACLASS_$_";
    /** Entries past this are no list of the metadata's. */
    private static final int MAX = 1 << 16;
    /** Sections of a writable segment that only the loader writes; the
     *  segments' own names are for what lies between their sections. */
    private static final Set<String> SETTLED = Set.of("__got", "__auth_got", "__auth_ptr", "__nl_symbol_ptr", "__const",
        "__cfstring", "__DATA_CONST", "__AUTH_CONST");
    /** What the linker calls a selector's stub, before the selector. */
    static final String STUB = "_objc_msgSend$";
    /** No chain of superclasses is this long. */
    static final int DEPTH = 64;

    /** By name; those of other images too. */
    public final NavigableMap<String, Cls> classes = new TreeMap<>();
    private final Map<Address, Method> byCode = new HashMap<>();
    private final Map<String, List<Method>> bySelector = new HashMap<>();
    private final Map<Address, Object> objects = new HashMap<>();
    private final Map<String, List<Cls>> derived = new HashMap<>();
    private final Program p;
    private final Memory mem;
    private final int w;
    /** How many bytes of lists are still to read: none has more than the
     *  file, unless they lie over each other, as no compiler has them. */
    private long room;

    private static final PerProgram<Metadata> CACHE = new PerProgram<>();

    public static Metadata of(Program p) {
        Metadata known = CACHE.get(p);
        return known != null ? known : CACHE.put(p, new Metadata(p));
    }

    /** Read it again: another image's names came, a superclass's say. */
    public static void renew(Program p) {
        CACHE.remove(p);
    }

    /** The program has Objective-C: its metadata, or stubs, which a shared
     *  cache has outside the image (`sym copy` names them). */
    public static boolean in(Program p) {
        if (!of(p).classes.isEmpty() || !section(p, "__objc_selrefs").isEmpty() || !section(p, "__objc_stubs").isEmpty()) return true;
        var named = p.getSymbolTable().scanSymbolsByName(STUB);
        return named.hasNext() && named.next().getName().startsWith(STUB);
    }

    /** The method whose code starts at `a`, or null. */
    public Method at(Address a) {
        return byCode.get(a);
    }

    /** The methods with a selector, of any class here. */
    public List<Method> withSelector(String selector) {
        return bySelector.getOrDefault(selector, List.of());
    }

    public Set<String> selectors() {
        return bySelector.keySet();
    }

    /** The variable `off` bytes into a class's instance, its superclasses'
     *  too, or null. */
    Ivar ivar(String cls, long off) {
        Cls c = classes.get(cls);
        for (int i = 0; c != null && i < DEPTH; i++) {
            for (Ivar v : c.ivars) if (v.offset == off) return v;
            c = c.base == null ? null : classes.get(c.base);
        }
        return null;
    }

    /** The classes whose superclass is `cls`. */
    public List<Cls> derived(String cls) {
        return derived.getOrDefault(cls, List.of());
    }

    /** What a pointer to `a` points to: a class object, or null. */
    Object object(Address a) {
        if (a == null) return null;
        Object known = objects.get(a);
        if (known != null) return known;
        for (Symbol s : p.getSymbolTable().getSymbols(a)) { // another image's: by its symbol
            String n = s.getName();
            if (n.startsWith(CLASS)) return new Object(n.substring(CLASS.length()), false);
            if (n.startsWith(METACLASS)) return new Object(n.substring(METACLASS.length()), true);
        }
        return null;
    }

    /** The blocks a section became: one, or in a cache one per image. */
    static List<MemoryBlock> section(Program p, String name) {
        List<MemoryBlock> out = new ArrayList<>();
        for (MemoryBlock b : p.getMemory().getBlocks()) if (b.getName().equals(name) && b.isInitialized()) out.add(b);
        return out;
    }

    // ── reading ────────────────────────────────────────────────────────────

    private Metadata(Program p) {
        this.p = p;
        mem = p.getMemory();
        w = p.getDefaultPointerSize();
        room = mem.getAllInitializedAddressSet().getNumAddresses();
        Set<Address> lists = pointers("__objc_classlist");
        for (Address a : lists) { // the names first: a superclass may come later
            String n = or(name(data(a)), a, CLASS);
            if (n == null) continue;
            objects.put(a, new Object(n, false));
            Address meta = pointer(a);
            if (meta != null) objects.put(meta, new Object(n, true));
        }
        for (Address a : lists) if (objects.containsKey(a)) cls(a, objects.get(a).cls);
        for (Address a : pointers("__objc_catlist")) category(a);
        for (Cls c : classes.values()) {
            if (c.base != null) derived.computeIfAbsent(c.base, k -> new ArrayList<>()).add(c);
            for (Method m : c.methods) {
                byCode.putIfAbsent(m.at, m);
                bySelector.computeIfAbsent(m.selector, k -> new ArrayList<>()).add(m);
            }
        }
    }

    /** `class_t`: isa, superclass, cache, vtable, data. */
    private void cls(Address a, String name) {
        Cls c = classes.computeIfAbsent(name, Cls::new);
        c.at = a;
        Address up = pointer(at(a, w));
        Object base = up == null ? null : object(up);
        c.base = base == null ? null : base.cls;
        Address ro = data(a);
        // class_ro_t: flags, instanceStart, instanceSize (4 bytes each, and
        // 4 of padding in 64 bits), ivarLayout, name, methods, protocols,
        // ivars, …
        c.size = word(at(ro, 8));
        int head = w == 8 ? 16 : 12;
        lists(c, null, false, pointer(at(ro, head + 2L * w)));
        protocols(c, pointer(at(ro, head + 3L * w)));
        ivars(c, pointer(at(ro, head + 4L * w)));
        Address meta = pointer(a), own = meta == null ? null : data(meta);
        if (own != null) lists(c, null, true, pointer(at(own, head + 2L * w)));
    }

    /** A class's `class_ro_t`; Swift keeps flags in the pointer's low bits. */
    private Address data(Address cls) {
        long v = raw(at(cls, 4L * w)) & (w == 8 ? ~7L : ~3L);
        return v == 0 ? null : address(v);
    }

    private String name(Address ro) {
        return string(pointer(at(ro, (w == 8 ? 16 : 12) + w)));
    }

    /** `category_t`: name, class, instance methods, class methods,
     *  protocols, … */
    private void category(Address a) {
        // the class and the category, where a cache's image can't reach their names
        String[] label = String.valueOf(or(null, a, "__OBJC_$_CATEGORY_")).split("_\\$_", 2);
        Address of = pointer(at(a, w));
        Object o = of == null ? null : object(of);
        String cls = o != null ? o.cls : label.length == 2 ? label[0] : null, n = string(pointer(a));
        if (n == null && label.length == 2) n = label[1];
        if (n == null || cls == null) return;
        Cls c = classes.computeIfAbsent(cls, Cls::new);
        c.categories.add(n);
        lists(c, n, false, pointer(at(a, 2L * w)));
        lists(c, n, true, pointer(at(a, 3L * w)));
        protocols(c, pointer(at(a, 4L * w)));
    }

    /** `method_list_t`: flags and entry size, count, and the entries: three
     *  pointers (selector, types, code), or three 32-bit offsets, each from
     *  itself, the first to the selector's reference. A shared cache has the
     *  selector's and the types' from strings all its images use (`direct`,
     *  `shared`); and where images add to a class, an odd pointer to a list
     *  of lists, each entry an image and the offset of its list. */
    private void lists(Cls c, String category, boolean meta, Address list) {
        if (list == null) return;
        if ((list.getOffset() & 1) == 0) {
            methods(c, category, meta, list);
            return;
        }
        Address lists = at(list, -1);
        long n = word(at(lists, 4));
        if (!fits(n, 8)) return;
        for (int i = 0; i < n; i++) {
            Address one = at(lists, raw(at(lists, 8 + 8L * i)) >> 16);
            if (mem.contains(one)) methods(c, category, meta, one);
        }
    }

    /** A list of `n` entries of `size` bytes can be one of the file's. */
    private boolean fits(long n, int size) {
        if (n < 0 || n > MAX || n * size > room) return false;
        room -= n * size;
        return true;
    }

    private void methods(Cls c, String category, boolean meta, Address list) {
        long flags = word(list), n = word(at(list, 4));
        boolean small = (flags & 0x8000_0000L) != 0, direct = (flags & 0x4000_0000L) != 0,
            shared = (flags & 0x2000_0000L) != 0;
        int size = small ? 12 : 3 * w;
        if (!fits(n, size)) return;
        for (int i = 0; i < n; i++) {
            Address e = at(list, 8 + (long) i * size);
            Address sel = !small ? pointer(e) : direct ? null : pointer(relative(e));
            Address types = small && shared ? null : small ? relative(at(e, 4)) : pointer(at(e, w));
            Address code = small ? relative(at(e, 8)) : pointer(at(e, 2L * w));
            if (code == null) continue;
            Address odd = code;
            code = PseudoDisassembler.getNormalizedDisassemblyAddress(p, code);
            String s = selector(sel), from = category == null ? null : named(code, c.name, 1);
            if (s == null) s = named(code, c.name, 2);
            if (from != null) c.categories.add(from); // the linker makes a class's categories one
            if (s != null) c.methods.add(new Method(c, from != null ? from : category, meta, s, string(types), code, !code.equals(odd)));
        }
    }

    /** The selector at `a`; one of another image by its label, `sel_save:`. */
    String selector(Address a) {
        return or(string(a), a, "sel_");
    }

    /** `name`, or for a shared cache's image, whose names lie outside it,
     *  what follows `prefix` in a label at `a`. */
    private String or(String name, Address a, String prefix) {
        for (Symbol x : name != null || a == null ? new Symbol[0] : p.getSymbolTable().getSymbols(a)) {
            if (x.getName().startsWith(prefix)) return x.getName().substring(prefix.length());
        }
        return name;
    }

    /** The category (`part` 1) or the selector (2) in the name the file gives
     *  a method's code, where Ghidra has `_` for its space, or that Setup
     *  gave it; null for none. */
    private String named(Address code, String cls, int part) {
        Pattern name = Pattern.compile("[-+]\\[" + Pattern.quote(cls) + "(?:\\(([^)]*)\\))?[ _](.+)\\]");
        Pattern space = Pattern.compile(Pattern.quote(cls) + "(?:\\(([^)]*)\\))?");
        for (Symbol x : p.getSymbolTable().getSymbols(code)) {
            Matcher m = name.matcher(x.getName());
            if (m.matches()) return m.group(part);
            m = space.matcher(x.getParentNamespace().getName());
            if (x.getSource() == SourceType.ANALYSIS && m.matches()) return part == 1 ? m.group(1) : x.getName();
        }
        return null;
    }

    /** `ivar_list_t`: entry size, count; an entry points to its offset,
     *  name and type, then has its alignment and size. */
    private void ivars(Cls c, Address list) {
        if (list == null) return;
        long n = word(at(list, 4));
        if (!fits(n, 3 * w + 8)) return;
        for (int i = 0; i < n; i++) {
            Address e = at(list, 8 + (long) i * (3 * w + 8));
            Address cell = pointer(e);
            if (cell == null) continue; // a bit-field's padding
            c.ivars.add(new Ivar(or(string(pointer(at(e, w))), cell, "_OBJC_IVAR_$_" + c.name + "."), string(pointer(at(e, 2L * w))), word(cell),
                (int) word(at(e, 3L * w + 4)), cell));
        }
    }

    /** `protocol_list_t`: a pointer-sized count, then pointers to each
     *  `protocol_t`: isa, name, … */
    private void protocols(Cls c, Address list) {
        long n = list == null ? 0 : raw(list);
        if (!fits(n, w)) return;
        for (int i = 0; i < n; i++) {
            Address e = pointer(at(list, (long) (i + 1) * w));
            String s = e == null ? null : or(string(pointer(at(e, w))), e, "__OBJC_PROTOCOL_$_");
            if (s != null) c.protocols.add(s);
        }
    }

    // ── memory ─────────────────────────────────────────────────────────────

    /** What the words of a section point to, each once. */
    private Set<Address> pointers(String section) {
        Set<Address> out = new LinkedHashSet<>();
        for (MemoryBlock b : section(p, section)) {
            for (long i = 0; i + w <= b.getSize(); i += w) {
                Address a = pointer(b.getStart().add(i));
                if (a != null) out.add(a);
            }
        }
        return out;
    }

    private static Address at(Address a, long off) {
        return a == null ? null : a.addWrap(off);
    }

    /** A number as an address, or null. */
    Address address(long v) {
        try {
            return p.getAddressFactory().getDefaultAddressSpace().getAddress(v);
        } catch (Exception e) {
            return null;
        }
    }

    /** A pointer-sized word; 0 where there is none. */
    long raw(Address a) {
        try {
            return a == null ? 0 : w == 8 ? mem.getLong(a) : mem.getInt(a) & 0xffff_ffffL;
        } catch (Exception e) {
            return 0;
        }
    }

    /** The address a word holds; null for none. */
    Address pointer(Address a) {
        long v = raw(a);
        return v == 0 ? null : address(v);
    }

    /** 32 bits, unsigned; 0 where there are none. */
    private long word(Address a) {
        try {
            return a == null ? 0 : mem.getInt(a) & 0xffff_ffffL;
        } catch (Exception e) {
            return 0;
        }
    }

    /** Whether the code finds at `a` what memory has there now: the program
     *  doesn't write it, or the loader and the runtime alone do. An object
     *  file has all of it writable, so it goes by the section. */
    boolean settled(Address a) {
        MemoryBlock b = a == null ? null : mem.getBlock(a);
        return b != null && b.isInitialized()
            && (!b.isWrite() || b.getName().startsWith("__objc_") || SETTLED.contains(b.getName()));
    }

    /** The constant string (`struct __NSConstantString`: class, flags, text,
     *  length) at `a` as the source has it, `@"text"`; null for none. */
    String constant(Address a) {
        MemoryBlock b = a == null ? null : mem.getBlock(a);
        if (b == null || !b.getName().equals("__cfstring") || a.subtract(b.getStart()) % (4L * w) != 0) return null;
        Address text = pointer(at(a, 2L * w));
        long n = raw(at(a, 3L * w));
        boolean wide = (word(at(a, w)) & 0x10) != 0;
        if (text == null || n < 0 || n > MAX) return null;
        byte[] bytes = new byte[(int) n * (wide ? 2 : 1)];
        try {
            if (mem.getBytes(text, bytes) != bytes.length) return null;
        } catch (MemoryAccessException e) {
            return null;
        }
        StringBuilder sb = new StringBuilder("@\"");
        for (char c : new String(bytes, wide ? StandardCharsets.UTF_16LE : StandardCharsets.UTF_8).toCharArray()) {
            switch (c) {
                case '\n' -> sb.append("\\n");
                case '\t' -> sb.append("\\t");
                case '\r' -> sb.append("\\r");
                case '"', '\\' -> sb.append('\\').append(c);
                default -> sb.append(c < 0x20 || c == 0x7f ? String.format("\\%03o", (int) c) : c);
            }
        }
        return sb.append('"').toString();
    }

    private Address relative(Address a) {
        int off = (int) word(a);
        return off == 0 ? null : at(a, off);
    }

    /** A name: a C string with no control character, or null. */
    String string(Address a) {
        ByteArrayOutputStream name = new ByteArrayOutputStream();
        try {
            for (Address x = a; x != null && name.size() < 4096; x = x.next()) {
                byte b = mem.getByte(x);
                if (b == 0) return name.toString(StandardCharsets.UTF_8);
                if (b > 0 && b < 0x20) return null;
                name.write(b);
            }
        } catch (MemoryAccessException e) {
            // it runs out of memory: no string
        }
        return null;
    }
}
