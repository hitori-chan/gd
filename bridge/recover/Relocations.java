package bridge.recover;

import java.util.*;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import ghidra.app.util.bin.format.elf.ElfDefaultGotPltMarkup;
import ghidra.app.util.opinion.ElfLoader;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressOutOfBoundsException;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.listing.Bookmark;
import ghidra.program.model.listing.BookmarkType;
import ghidra.program.model.listing.Data;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.Memory;
import ghidra.program.model.mem.MemoryAccessException;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.reloc.Relocation;
import ghidra.program.model.reloc.Relocation.Status;
import ghidra.program.model.symbol.Symbol;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

/** An object file's relocations Ghidra's loader left undone: those the
 *  format says all about are applied here, before analysis; the rest are
 *  counted, for the code at them holds the file's bytes, not addresses.
 *
 *  The loader leaves an error bookmark at each. */
public final class Relocations {
    private Relocations() {}

    /** Bookmarks' categories: the ELF loader's, the COFF loader's. */
    private static final Set<String> CATEGORIES = Set.of("Relocation", "Relocations");
    private static final Pattern TYPE = Pattern.compile("\\b(R_\\w+)|type (0x[0-9a-fA-F]+)");

    /** Apply what can be; how many that was. */
    public static int finish(Program p, TaskMonitor m) throws CancelledException {
        return Miswritten.finish(p, m) + loader(p, m) + pages(p, m) + GotLoads.finish(p, m);
    }

    private static int loader(Program p, TaskMonitor m) throws CancelledException {
        Map<Address, Bookmark> left = bookmarks(p);
        String format = p.getExecutableFormat();
        if (format.endsWith("(COFF)")) return CoffObject.finish(p, left, m);
        if (left.isEmpty()) return 0;
        if (format.equals(ElfLoader.ELF_NAME) && p.getLanguageID().getIdAsString().startsWith("x86:LE:32")) return i386(p, left, m);
        return 0;
    }

    private static final int DT_MIPS_LOCAL_GOTNO = 0x7000000a;

    /** MIPS: the first entries of a library's GOT are pages of its own, with
     *  no relocation, and move with the image. Ghidra's loader leaves one
     *  that is 0, the first page's, and code that takes what is there
     *  (strings, a switch's table) by nothing. */
    private static int pages(Program p, TaskMonitor m) throws CancelledException {
        Memory mem = p.getMemory();
        MemoryBlock dynamic = mem.getBlock(".dynamic");
        if (dynamic == null || !p.getExecutableFormat().equals(ElfLoader.ELF_NAME) || !p.getLanguage().getProcessor().toString().equals("MIPS")) return 0;
        Long linked = ElfLoader.getElfOriginalImageBase(p);
        long moved = linked == null ? 0 : p.getImageBase().getOffset() - linked;
        List<Symbol> got = p.getSymbolTable().getGlobalSymbols("__DT_PLTGOT");
        if (moved == 0 || got.isEmpty()) return 0;
        int word = p.getDefaultPointerSize(), n = 0;
        try {
            long count = 0;
            for (Address at = dynamic.getStart(); at.add(2L * word - 1).compareTo(dynamic.getEnd()) <= 0; at = at.add(2L * word)) {
                long tag = word == 8 ? mem.getLong(at) : mem.getInt(at);
                if (tag == 0) break;
                if (tag == DT_MIPS_LOCAL_GOTNO) count = word == 8 ? mem.getLong(at.add(word)) : mem.getInt(at.add(word));
            }
            for (long i = 2; i < count; i++) { // the first two are the dynamic linker's
                m.checkCancelled();
                Address at = got.get(0).getAddress().add(i * word);
                if ((word == 8 ? mem.getLong(at) : mem.getInt(at)) != 0) continue;
                if (word == 8) mem.setLong(at, moved);
                else mem.setInt(at, (int) moved);
                p.getRelocationTable().add(at, Status.APPLIED_OTHER, 0, null, word, null);
                Data d = p.getListing().getDefinedDataAt(at);
                if (d != null) ElfDefaultGotPltMarkup.setConstant(d);
                n++;
            }
        } catch (MemoryAccessException | AddressOutOfBoundsException e) {
            return n; // not what the file says
        }
        return n;
    }

    /** How many are left undone, by type, the most first; empty when none. */
    public static Map<String, Integer> left(Program p) {
        Map<String, Integer> by = new TreeMap<>();
        for (Bookmark b : bookmarks(p).values()) {
            String type = type(b);
            if (type != null) by.merge(type, 1, Integer::sum);
        }
        Map<String, Integer> out = new LinkedHashMap<>();
        by.entrySet().stream().sorted(Map.Entry.<String, Integer>comparingByValue().reversed())
            .forEach(e -> out.put(e.getKey(), e.getValue()));
        return out;
    }

    /** The one left undone in an instruction ("R_LARCH_CALL36 ext"), or
     *  null. */
    public static String in(Program p, Address from, Address to) {
        for (Iterator<Relocation> it = p.getRelocationTable().getRelocations(new AddressSet(from, to)); it.hasNext(); ) {
            Relocation r = it.next();
            for (Bookmark b : p.getBookmarkManager().getBookmarks(r.getAddress(), BookmarkType.ERROR)) {
                String type = CATEGORIES.contains(b.getCategory()) ? type(b) : null;
                if (type == null) continue;
                String symbol = r.getSymbolName();
                return symbol == null || symbol.isEmpty() || symbol.equals("<null>") ? type : type + " " + symbol;
            }
        }
        return null;
    }

    /** What a bookmark's comment calls the relocation; null for one that is
     *  a hint for the linker, with nothing to apply. */
    private static String type(Bookmark b) {
        Matcher t = TYPE.matcher(b.getComment());
        String name = !t.find() ? "?" : t.group(1) != null ? t.group(1) : "type " + t.group(2);
        return name.endsWith("_RELAX") || name.endsWith("_ALIGN") ? null : name;
    }

    private static Map<Address, Bookmark> bookmarks(Program p) {
        Map<Address, Bookmark> out = new TreeMap<>();
        for (Iterator<Bookmark> it = p.getBookmarkManager().getBookmarksIterator(BookmarkType.ERROR); it.hasNext(); ) {
            Bookmark b = it.next();
            MemoryBlock in = p.getMemory().getBlock(b.getAddress());
            // Not the unwinder's tables: no code reads those.
            if (CATEGORIES.contains(b.getCategory()) && in != null && in.isLoaded() && !in.getName().equals(".eh_frame")) out.put(b.getAddress(), b);
        }
        return out;
    }

    static void applied(Program p, Bookmark b, int type, long[] values, int length, String symbol) {
        p.getRelocationTable().add(b.getAddress(), Status.APPLIED, type, values, length, symbol);
        p.getBookmarkManager().removeBookmark(b);
    }

    /** One a loader marked as an error, applied to `length` bytes. */
    static void applied(Program p, Relocation r, int length) {
        for (Bookmark b : p.getBookmarkManager().getBookmarks(r.getAddress(), BookmarkType.ERROR)) {
            if (CATEGORIES.contains(b.getCategory())) applied(p, b, r.getType(), r.getValues(), length, r.getSymbolName());
        }
    }

    // ── 32-bit x86: relocations against the GOT ─────────────────────────────

    private static final int R_386_GOT32 = 3, R_386_GOTOFF = 9, R_386_GOTPC = 10, R_386_GOT32X = 43;

    /** Position-independent code reads its data at an offset from the GOT's
     *  address (`add ebx, GOT - .`; `mov eax, [ebx + x - GOT]`). An object
     *  file has no GOT yet, and Ghidra applies neither. Where the linker
     *  will put it says nothing: with 0 for it, the offset is the data's
     *  own address. A symbol's address read from its slot of the GOT is
     *  computed instead, as the linker does for a symbol of the program's
     *  own: `mov eax, [ebx + x@GOT]` to `lea eax, [ebx + x - GOT]`. */
    private static int i386(Program p, Map<Address, Bookmark> left, TaskMonitor m) throws CancelledException {
        int n = 0;
        for (Map.Entry<Address, Bookmark> e : left.entrySet()) {
            m.checkCancelled();
            Address at = e.getKey();
            List<Relocation> all = p.getRelocationTable().getRelocations(at);
            if (all.size() != 1) continue;
            Relocation r = all.get(0);
            try {
                int addend = p.getMemory().getInt(at);
                if (r.getType() == R_386_GOTPC) {
                    p.getMemory().setInt(at, addend - (int) at.getOffset());
                } else if (r.getType() == R_386_GOTOFF || r.getType() == R_386_GOT32X) {
                    Address to = named(p, r.getSymbolName());
                    if (to == null || (r.getType() == R_386_GOT32X && !relax(p, at, 0xc0, 0x80))) continue;
                    p.getMemory().setInt(at, (int) to.getOffset() + addend);
                } else {
                    continue;
                }
                applied(p, e.getValue(), r.getType(), r.getValues(), 4, r.getSymbolName());
                n++;
            } catch (MemoryAccessException x) {
                // not in the program's memory: left as it is
            }
        }
        // The older type Ghidra applies, but for the slot's own address.
        List<Address> slots = new ArrayList<>();
        for (Iterator<Relocation> it = p.getRelocationTable().getRelocations(); it.hasNext(); ) {
            Relocation r = it.next();
            if (r.getType() == R_386_GOT32 && r.getStatus() == Status.APPLIED) slots.add(r.getAddress());
        }
        for (Address at : slots) {
            try {
                if (relax(p, at, 0xc0, 0x80)) n++;
            } catch (MemoryAccessException x) {
                // as above
            }
        }
        return n;
    }

    /** `mov reg, [base + disp32]`, its displacement at `at`, made a `lea`;
     *  `how` in `mask` is the base its ModRM byte has to have. */
    static boolean relax(Program p, Address at, int mask, int how) throws MemoryAccessException {
        Address op = at.subtract(2);
        if (p.getMemory().getByte(op) != (byte) 0x8b || (p.getMemory().getByte(op.add(1)) & mask) != how) return false;
        p.getMemory().setByte(op, (byte) 0x8d);
        p.getRelocationTable().add(op, Status.APPLIED_OTHER, 0, null, 1, null);
        return true;
    }

    /** The one place the file calls `name`, a symbol or a section. */
    static Address named(Program p, String name) {
        if (name == null || name.isEmpty()) return null;
        Address at = null;
        for (Symbol s : p.getSymbolTable().getSymbols(name)) {
            if (!s.getAddress().isMemoryAddress()) continue;
            if (at != null && !at.equals(s.getAddress())) return null;
            at = s.getAddress();
        }
        if (at != null) return at;
        for (MemoryBlock b : p.getMemory().getBlocks()) if (b.isLoaded() && b.getName().equals(name)) return b.getStart();
        return null;
    }
}
