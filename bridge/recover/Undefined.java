package bridge.recover;

import java.io.File;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

import bridge.program.Widths;

import ghidra.app.util.bin.ByteProvider;
import ghidra.app.util.bin.FileByteProvider;
import ghidra.app.util.bin.format.elf.ElfConstants;
import ghidra.app.util.bin.format.elf.ElfException;
import ghidra.app.util.bin.format.elf.ElfHeader;
import ghidra.app.util.bin.format.elf.ElfRelocation;
import ghidra.app.util.bin.format.elf.ElfRelocationTable;
import ghidra.app.util.bin.format.elf.ElfSectionHeader;
import ghidra.app.util.bin.format.elf.ElfSectionHeaderConstants;
import ghidra.app.util.bin.format.elf.ElfSymbol;
import ghidra.app.util.bin.format.elf.ElfSymbolTable;
import ghidra.formats.gfilesystem.FSRL;
import ghidra.formats.gfilesystem.FileSystemService;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.data.Array;
import ghidra.program.model.data.Undefined1DataType;
import ghidra.program.model.listing.Data;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.util.CodeUnitInsertionException;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

/** An object file or a kernel module for Ghidra's loader, with room for the
 *  variables it leaves undefined. The file doesn't say how large one is, and
 *  the loader puts them a word apart: `boot_cpu_data + 0x28` is then another
 *  symbol, and reads as that. An object of a known size gets as much from
 *  the loader, so each symbol nothing calls is one of a page, or more where
 *  a relocation goes further.
 *
 *  Only what the loader parses is so: it reads a symbol field by field, and
 *  the bytes it keeps, and their hashes, in long runs. */
public final class Undefined extends FileByteProvider {
    /** What a variable gets, and all of them together at most: a call's
     *  reach on Thumb. */
    static final long ROOM = 0x1000, ALL = 0x400000;
    /** No addend: a number that isn't one. */
    static final long MOST = 0x1000000;

    /** The linker's own, which the loader sets up itself. */
    private static final Set<String> LINKERS = Set.of("_GLOBAL_OFFSET_TABLE_", ".TOC.", "_gp_disp", "__gnu_local_gp");

    /** What a read of just these bytes gives, by their offset. */
    private final Map<Long, byte[]> fields;

    private Undefined(File f, FSRL fsrl, Map<Long, byte[]> fields) throws IOException {
        super(f, fsrl, java.nio.file.AccessMode.READ);
        this.fields = fields;
    }

    /** `f` as said; null where it needs nothing of it. */
    public static ByteProvider of(File f) throws IOException {
        FSRL fsrl = FileSystemService.getInstance().getLocalFSRL(f);
        Map<Long, byte[]> fields = new HashMap<>();
        try (ByteProvider b = new FileByteProvider(f, fsrl, java.nio.file.AccessMode.READ)) {
            byte[] magic = b.length() < 64 ? new byte[4] : b.readBytes(0, 4);
            if (magic[0] != 0x7f || magic[1] != 'E' || magic[2] != 'L' || magic[3] != 'F') return null;
            ElfHeader elf = new ElfHeader(b, m -> {});
            if (!elf.isRelocatable() || !BRANCHES.containsKey(elf.e_machine())) return null;
            elf.parse();
            Map<ElfSymbol, Long> far = new LinkedHashMap<>();
            Set<ElfSymbol> called = new HashSet<>();
            for (ElfRelocationTable t : elf.getRelocationTables()) reached(elf, t, far, called);
            far.keySet().removeAll(called);
            long room = far.isEmpty() ? 0 : Math.min(ROOM, ALL / far.size() & -16);
            far.forEach((s, a) -> give(elf, s, (Math.max(0, a) + room + 15) & -16, fields));
        } catch (ElfException | RuntimeException e) {
            return null; // the loader will say what is wrong with it
        }
        return fields.isEmpty() ? null : new Undefined(f, fsrl, fields);
    }

    /** The relocations of each processor's jumps and calls: no variable is
     *  at the end of one. */
    private static final Map<Short, Set<Integer>> BRANCHES = Map.of(
        ElfConstants.EM_X86_64, Set.of(4), // PLT32
        ElfConstants.EM_386, Set.of(4),
        ElfConstants.EM_AARCH64, Set.of(279, 280, 282, 283), // TSTBR14, CONDBR19, JUMP26, CALL26
        ElfConstants.EM_ARM, Set.of(1, 10, 27, 28, 29, 30, 51, 102, 103), // PC24, THM_CALL, PLT32, CALL, JUMP24, THM_JUMP24, 19, 11, 8
        ElfConstants.EM_RISCV, Set.of(16, 17, 18, 19, 44, 45), // BRANCH, JAL, CALL, CALL_PLT, RVC_BRANCH, RVC_JUMP
        ElfConstants.EM_MIPS, Set.of(4, 10, 11, 30), // 26, PC16, CALL16, CALL_HI16
        ElfConstants.EM_PPC, Set.of(2, 7, 10, 11, 18), // ADDR24, ADDR14, REL24, REL14, PLTREL24
        ElfConstants.EM_PPC64, Set.of(2, 7, 10, 11, 116), // the same, REL24_NOTOC
        ElfConstants.EM_LOONGARCH, Set.of(64, 65, 66, 110)); // B16, B21, B26, CALL36

    /** How far into each undefined symbol the relocations of `t` go, and
     *  those that code jumps to. */
    private static void reached(ElfHeader elf, ElfRelocationTable t, Map<ElfSymbol, Long> far, Set<ElfSymbol> called) throws IOException {
        ElfSymbolTable symbols = t.getAssociatedSymbolTable();
        ElfSectionHeader in = t.getSectionToBeRelocated(), own = t.getTableSectionHeader();
        if (symbols == null || in == null || own == null) return;
        boolean says = own.getType() == ElfSectionHeaderConstants.SHT_RELA;
        for (ElfRelocation r : t.getRelocations()) {
            ElfSymbol s = symbols.getSymbol(r.getSymbolIndex());
            if (s == null || !s.isExternal() || !s.isNoType() && !s.isObject() || LINKERS.contains(s.getNameAsString())) continue;
            long at = in.getOffset() + r.getOffset();
            if (BRANCHES.get(elf.e_machine()).contains(r.getType()) || calls(elf, at, r.getType())) called.add(s);
            long a = says ? r.getAddend() : held(elf, at, r.getType());
            far.merge(s, a < MOST ? a : 0, Math::max);
        }
    }

    /** x86's `call` and `jmp` by a plain PC32, as older compilers have it. */
    private static boolean calls(ElfHeader elf, long at, int type) throws IOException {
        short m = elf.e_machine();
        if (type != 2 || m != ElfConstants.EM_386 && m != ElfConstants.EM_X86_64 || at < 1 || at > elf.getByteProvider().length()) return false;
        int op = elf.getByteProvider().readByte(at - 1) & 0xff;
        return op == 0xe8 || op == 0xe9;
    }

    /** The addend the relocated field itself holds. */
    private static long held(ElfHeader elf, long at, int type) throws IOException {
        ByteOrder order = elf.isBigEndian() ? ByteOrder.BIG_ENDIAN : ByteOrder.LITTLE_ENDIAN;
        if (at < 0 || at + 4 > elf.getByteProvider().length()) return 0;
        ByteBuffer field = ByteBuffer.wrap(elf.getByteProvider().readBytes(at, 4)).order(order);
        int word = field.getInt(0);
        return switch (elf.e_machine()) {
            case ElfConstants.EM_386 -> type == 1 || type == 2 ? word : 0; // 32, PC32
            case ElfConstants.EM_MIPS -> type == 2 ? word : type == 6 ? (short) word : 0; // 32, LO16
            case ElfConstants.EM_ARM -> switch (type) {
                case 2, 3 -> word; // ABS32, REL32
                case 43, 45 -> (short) (word >> 4 & 0xf000 | word & 0xfff); // MOVW_ABS_NC, MOVW_PREL_NC
                case 47, 49 -> { // the same in Thumb
                    int hi = field.getShort(0), lo = field.getShort(2);
                    yield (short) ((hi & 0xf) << 12 | (hi & 0x400) << 1 | lo >> 4 & 0x700 | lo & 0xff);
                }
                default -> 0;
            };
            default -> 0;
        };
    }

    /** `s` an object of `size` bytes. */
    private static void give(ElfHeader elf, ElfSymbol s, long size, Map<Long, byte[]> fields) {
        if (s.getSize() >= size) return;
        ElfSymbolTable t = s.getSymbolTable();
        long at = t.getFileOffset() + (long) s.getSymbolTableIndex() * t.getEntrySize();
        byte info = (byte) (s.getInfo() & 0xf0 | ElfSymbol.STT_OBJECT);
        ByteBuffer b = ByteBuffer.allocate(elf.is64Bit() ? 8 : 4).order(elf.isBigEndian() ? ByteOrder.BIG_ENDIAN : ByteOrder.LITTLE_ENDIAN);
        if (elf.is64Bit()) b.putLong(size);
        else b.putInt((int) size);
        fields.put(at + (elf.is64Bit() ? 4 : 12), new byte[] {info});
        fields.put(at + (elf.is64Bit() ? 16 : 8), b.array());
    }

    /** Once the code is known: one that nothing goes into is no array, but
     *  as wide as what code reads and writes, `beside = 1` and `&beside`. */
    public static void narrow(Program p, TaskMonitor m) throws CancelledException, CodeUnitInsertionException {
        MemoryBlock external = p.getMemory().getBlock(MemoryBlock.EXTERNAL_BLOCK_NAME);
        if (external == null) return;
        List<Data> plain = new ArrayList<>();
        for (Data d : p.getListing().getDefinedData(new AddressSet(external.getStart(), external.getEnd()), true)) {
            m.checkCancelled();
            if (!(d.getDataType() instanceof Array a) || !Undefined1DataType.dataType.isEquivalent(a.getDataType())) continue;
            var into = p.getReferenceManager().getReferenceDestinationIterator(new AddressSet(d.getMinAddress().add(1), d.getMaxAddress()), true);
            if (!into.hasNext()) plain.add(d);
        }
        for (Data d : plain) {
            p.getListing().clearCodeUnits(d.getMinAddress(), d.getMaxAddress(), false);
            int width = 0;
            for (Reference r : p.getReferenceManager().getReferencesTo(d.getMinAddress())) {
                Instruction in = p.getListing().getInstructionAt(r.getFromAddress());
                boolean writes = r.getReferenceType().isWrite();
                if (in != null && (writes || r.getReferenceType().isRead())) width = Math.max(width, Widths.of(in, writes));
            }
            if (width < 1 || width > 8) continue;
            p.getListing().createData(d.getMinAddress(), ghidra.program.model.data.Undefined.getUndefinedDataType(width));
        }
    }

    @Override
    public byte readByte(long at) throws IOException {
        byte[] f = fields.get(at);
        return f != null && f.length == 1 ? f[0] : super.readByte(at);
    }

    @Override
    public byte[] readBytes(long at, long length) throws IOException {
        byte[] f = fields.get(at);
        return f != null && f.length == length ? f.clone() : super.readBytes(at, length);
    }
}
