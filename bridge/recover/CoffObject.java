package bridge.recover;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

import ghidra.app.util.bin.FileBytesProvider;
import ghidra.app.util.bin.format.coff.CoffFileHeader;
import ghidra.app.util.bin.format.coff.CoffMachineType;
import ghidra.app.util.bin.format.coff.CoffRelocation;
import ghidra.app.util.bin.format.coff.CoffSectionHeader;
import ghidra.app.util.bin.format.coff.CoffSymbol;
import ghidra.app.util.bin.format.coff.CoffSymbolSectionNumber;
import ghidra.app.util.bin.format.coff.relocation.CoffRelocationContext;
import ghidra.app.util.bin.format.coff.relocation.CoffRelocationHandler;
import ghidra.app.util.bin.format.coff.relocation.CoffRelocationHandlerFactory;
import ghidra.program.database.mem.FileBytes;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Bookmark;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.Memory;
import ghidra.program.model.mem.MemoryAccessException;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.mem.MemoryBlockSourceInfo;
import ghidra.program.model.reloc.Relocation.Status;
import ghidra.program.model.reloc.RelocationResult;
import ghidra.program.model.symbol.SourceType;
import ghidra.program.model.symbol.Symbol;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

/** A Windows object file's relocations, once more by Ghidra's own handler
 *  with symbols its loader didn't give it. It makes none of a section's
 *  (`.text`, `.rdata`), so what clang relocates against one stays undone:
 *  every switch's table, string and constant of its own. And it puts what
 *  the file leaves undefined a word apart, so that a variable's member is
 *  another symbol: here each gets a page (Undefined, for ELF). */
final class CoffObject {
    private final Program p;
    private final CoffFileHeader file;
    private final Map<Address, Bookmark> left;
    private final TaskMonitor m;

    private CoffObject(Program p, CoffFileHeader file, Map<Address, Bookmark> left, TaskMonitor m) {
        this.p = p;
        this.file = file;
        this.left = left;
        this.m = m;
    }

    /** How many of those `left` undone are applied now. */
    static int finish(Program p, Map<Address, Bookmark> left, TaskMonitor m) throws CancelledException {
        List<FileBytes> files = p.getMemory().getAllFileBytes();
        if (files.size() != 1) return 0;
        try {
            CoffFileHeader file = new CoffFileHeader(new FileBytesProvider(files.get(0)));
            file.parse(m);
            return new CoffObject(p, file, left, m).run();
        } catch (CancelledException e) {
            throw e;
        } catch (Exception e) {
            return 0; // a file whose tables don't read is left as the loader had it
        }
    }

    private int run() throws Exception {
        CoffRelocationHandler handler = CoffRelocationHandlerFactory.getHandler(file);
        if (handler == null) return 0;
        Map<CoffSymbol, Symbol> to = new HashMap<>();
        List<Symbol> made = new ArrayList<>(); // sections': none stays
        int n = 0;
        try {
            for (CoffSymbol s : file.getSymbols()) {
                if (!s.isSection() || s.getSectionNumber() < 1) continue;
                Address at = start(file.getSections().get(s.getSectionNumber() - 1));
                if (at == null) continue;
                made.add(p.getSymbolTable().createLabel(at, s.getName(), SourceType.ANALYSIS));
                to.put(s, made.get(made.size() - 1));
            }
            Set<CoffSymbol> moved = move(to);
            CoffRelocationContext context = new CoffRelocationContext(p, file, to);
            for (CoffSectionHeader s : file.getSections()) {
                Address start = start(s);
                if (start == null) continue;
                context.resetContext(s);
                for (CoffRelocation r : s.getRelocations()) {
                    m.checkCancelled();
                    Address at = start.add(r.getAddress() - s.getVirtualAddress());
                    CoffSymbol of = file.getSymbolAtIndex(r.getSymbolIndex());
                    Bookmark b = left.get(at);
                    boolean again = b == null && moved.contains(of);
                    if (!to.containsKey(of) || b == null && !again) continue;
                    RelocationResult done;
                    try {
                        if (again) unapply(at);
                        done = handler.relocate(at, r, context);
                    } catch (MemoryAccessException | RuntimeException e) {
                        continue; // outside its section: the others are right
                    }
                    if (done.status() != Status.APPLIED || again) continue;
                    Relocations.applied(p, b, r.getType(), new long[] {r.getSymbolIndex()}, done.byteLength(), to.get(of).getName());
                    n++;
                }
            }
        } finally {
            for (Symbol s : made) s.delete();
        }
        return n;
    }

    /** The bytes of the file at `at`: the addend is in them. */
    private void unapply(Address at) throws Exception {
        for (var it = p.getRelocationTable().getRelocations(at).iterator(); it.hasNext(); ) {
            byte[] file = it.next().getBytes();
            if (file != null) p.getMemory().setBytes(at, file);
        }
    }

    /** Puts the undefined symbols nothing calls behind the others, a page
     *  apart, or as far as one is large (`int all[5000];` in C: its value);
     *  which those are. */
    private Set<CoffSymbol> move(Map<CoffSymbol, Symbol> to) throws Exception {
        MemoryBlock external = p.getMemory().getBlock(MemoryBlock.EXTERNAL_BLOCK_NAME);
        Set<CoffSymbol> variables = variables();
        if (external == null || variables.isEmpty()) return Set.of();
        long least = Math.min(Undefined.ROOM, Undefined.ALL / variables.size() & -16), all = 0;
        for (CoffSymbol s : variables) all += room(s, least);
        Address at = external.getEnd().add(1);
        Memory mem = p.getMemory();
        if (mem.intersects(at, at.add(all - 1))) return Set.of();
        mem.join(external, mem.createUninitializedBlock(external.getName(), at, all, false));
        for (CoffSymbol s : variables) {
            long room = room(s, least);
            for (Symbol old : p.getSymbolTable().getSymbols(s.getName())) {
                if (external.contains(old.getAddress())) old.delete();
            }
            to.put(s, p.getSymbolTable().createLabel(at, s.getName(), SourceType.IMPORTED));
            p.getListing().createData(at, ghidra.program.model.data.Undefined.getUndefinedDataType((int) room));
            at = at.add(room);
        }
        return variables;
    }

    private static long room(CoffSymbol s, long least) {
        return Math.max(least, Math.min(s.getValue(), Undefined.MOST) + 15 & -16);
    }

    /** The undefined symbols that aren't called, nor an import's address
     *  (`__imp_`), which is a word. */
    private Set<CoffSymbol> variables() throws Exception {
        Set<CoffSymbol> out = new LinkedHashSet<>(), called = new HashSet<>();
        for (CoffSectionHeader s : file.getSections()) {
            Address start = start(s);
            for (CoffRelocation r : s.getRelocations()) {
                CoffSymbol of = file.getSymbolAtIndex(r.getSymbolIndex());
                if (start == null || of == null || of.getSectionNumber() != CoffSymbolSectionNumber.N_UNDEF || of.getName().startsWith("__imp_")) continue;
                out.add(of);
                if (calls(start.add(r.getAddress() - s.getVirtualAddress()), r.getType())) called.add(of);
            }
        }
        out.removeAll(called);
        return out;
    }

    private boolean calls(Address at, int type) throws Exception {
        return switch (file.getMachine()) {
            case CoffMachineType.IMAGE_FILE_MACHINE_AMD64, CoffMachineType.IMAGE_FILE_MACHINE_I386 -> {
                boolean relative = file.getMachine() == CoffMachineType.IMAGE_FILE_MACHINE_I386 ? type == 0x14 : type == 4; // REL32
                int op = relative && p.getMemory().contains(at.subtract(1)) ? p.getMemory().getByte(at.subtract(1)) & 0xff : 0;
                yield op == 0xe8 || op == 0xe9;
            }
            case CoffMachineType.IMAGE_FILE_MACHINE_ARM64 -> type == 3 || type == 0xf || type == 0x10; // BRANCH26, 19, 14
            case CoffMachineType.IMAGE_FILE_MACHINE_ARMNT -> type == 0x14 || type == 0x15 || type == 0x12; // BRANCH24T, BLX23T, BRANCH20T
            default -> true; // unknown which are
        };
    }

    /** Where a section is loaded: by its bytes' place in the file, or, for
     *  one without any (`.bss`), by its name if only one block has it. */
    private Address start(CoffSectionHeader s) {
        Address named = null;
        for (MemoryBlock b : p.getMemory().getBlocks()) {
            if (!b.isLoaded()) continue;
            for (MemoryBlockSourceInfo in : b.getSourceInfos()) {
                if (b.isInitialized() && s.getPointerToRawData() != 0 && in.getFileBytes().isPresent()
                        && in.getFileBytesOffset() == s.getPointerToRawData()) return in.getMinAddress();
            }
            if (!b.isInitialized() && b.getName().equals(s.getName())) {
                if (named != null) return null;
                named = b.getStart();
            }
        }
        return s.getPointerToRawData() == 0 ? named : null;
    }
}
