package bridge.golang;

import java.io.IOException;
import java.util.ArrayList;
import java.util.List;

import ghidra.app.util.bin.format.golang.GoBuildInfo;
import ghidra.app.util.bin.format.golang.GoVer;
import ghidra.app.util.bin.format.golang.rtti.GoApiSnapshot;
import ghidra.app.util.bin.format.golang.rtti.GoItab;
import ghidra.app.util.bin.format.golang.rtti.GoModuledata;
import ghidra.app.util.bin.format.golang.rtti.GoRttiMapper;
import ghidra.app.util.bin.format.golang.rtti.types.GoKind;
import ghidra.app.util.bin.format.golang.rtti.types.GoUncommonType;
import ghidra.app.util.bin.format.golang.structmapping.FieldMapping;
import ghidra.app.util.bin.format.golang.structmapping.StructureMapping;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressRange;
import ghidra.program.model.address.AddressRangeImpl;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.data.DataType;
import ghidra.program.model.data.DataTypeComponent;
import ghidra.program.model.data.Structure;
import ghidra.program.model.data.StructureDataType;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.Memory;
import ghidra.program.model.mem.MemoryAccessException;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

/** Ghidra's reader of a Go program's tables, with two differences.
 *
 *  It looks for strings up to the end of the program's memory, its `.bss`
 *  too: 33 MB that hold nothing in a program of 12 MB. This one stops where
 *  the file's bytes do.
 *
 *  And it reads Go 1.27's, which Ghidra 12.2 doesn't know, with its layouts
 *  of 1.26. They differ in two: a map type's descriptor has three words
 *  more, and the module table no lists of types (`typelinks`) and of
 *  interface tables (`itablinks`). Both follow one another in memory, each
 *  as long as what it describes, as Go's runtime walks them
 *  (`moduleTypelinks`, `addModuleItabs`). */
final class GoTables extends GoRttiMapper {
    private static final String TABLE = "runtime.moduledata", MAP = "internal/abi.MapType";

    private final TaskMonitor m;
    /** The module table; null before it is asked for. */
    private Module module;

    private GoTables(Program p, GoBuildInfo info, GoVer known, GoApiSnapshot api, TaskMonitor m) throws IOException {
        super(p, info, info.getPointerSize(), known, api);
        this.m = m;
        registerStructure(Module.class, this);
    }

    static GoRttiMapper read(Program p, GoBuildInfo info, TaskMonitor m) throws IOException, CancelledException {
        GoVer known = info.getGoVer(), last = SUPPORTED_VERSIONS.asList().getLast();
        if (known.getMinor() > last.getMinor()) known = last;
        GoTables go = new GoTables(p, info, known, GoApiSnapshot.get(known, info.getGOARCH(p), info.getGOOS(p), m), m);
        go.init(m);
        if (go.getFirstModule() == null) throw new IOException("no module table");
        if (go.getGoTypes().allTypes().isEmpty()) throw new IOException("no types");
        return go;
    }

    /** A structure's layout. */
    @Override
    public <T extends DataType> T getType(String name, Class<T> clazz) {
        T t = super.getType(name, clazz);
        if (!newer() || !(t instanceof Structure s)) return t;
        return switch (name) {
            case TABLE -> clazz.cast(table(s));
            case MAP -> clazz.cast(map(s));
            default -> t;
        };
    }

    /** Whether the program's Go is newer than the layouts it is read by. */
    private boolean newer() {
        return getBuildInfo().getGoVer().getMinor() > getGoVer().getMinor();
    }

    private static Structure map(Structure old) {
        StructureDataType s = like(old);
        for (DataTypeComponent c : old.getDefinedComponents()) {
            DataType t = c.getDataType();
            if ("SlotSize".equals(c.getFieldName())) {
                for (String word : List.of("KeysOff", "KeyStride", "ElemsOff", "ElemStride")) s.add(t, word, null);
            } else {
                s.add(t, c.getFieldName(), null);
            }
        }
        return s;
    }

    private static StructureDataType like(Structure old) {
        StructureDataType s = new StructureDataType(old.getCategoryPath(), old.getName(), 0, old.getDataTypeManager());
        s.setToDefaultPacking();
        return s;
    }

    /** 1.27's module table from 1.26's. Ghidra's reader wants a `typelinks`
     *  and an `itablinks`: two lists a program that is no plugin has empty
     *  stand in for them, `ptab` and `pkghashes`. */
    private static Structure table(Structure old) {
        StructureDataType s = like(old);
        for (DataTypeComponent c : old.getDefinedComponents()) {
            DataType t = c.getDataType();
            switch (c.getFieldName()) {
                case "typelinks", "itablinks" -> {}
                case "ptab" -> s.add(t, "typelinks", "ptab");
                case "pkghashes" -> s.add(t, "itablinks", "pkghashes");
                case "etypes" -> {
                    s.add(t, "typedesclen", null);
                    s.add(t, "etypes", null);
                    s.add(t, "itaboffset", null);
                    s.add(t, "itabsize", null);
                }
                case null, default -> s.add(t, c.getFieldName(), null);
            }
        }
        return s;
    }

    /** What the types are read from. */
    @Override
    public List<GoModuledata> getModules() {
        GoModuledata first = getFirstModule();
        if (first == null) return List.of();
        try {
            if (module == null) module = readStructure(Module.class, getAddressOfStructure(first));
        } catch (IOException e) {
            throw new IllegalStateException(e);
        }
        return List.of(module);
    }

    /** Where strings and what points to them can be. */
    @Override
    public AddressSetView getStringStructRange() {
        AddressSet out = new AddressSet(getStringDataRange());
        for (GoModuledata x : getModules()) out.add(x.getDataRange());
        return out;
    }

    /** Where strings' characters can be. */
    @Override
    public AddressSetView getStringDataRange() {
        AddressSet out = new AddressSet();
        for (GoModuledata x : getModules()) out.add(x.getRoDataRange());
        return out;
    }

    /** Public, with its constructor: Ghidra's reader makes it. */
    @StructureMapping(structureName = TABLE)
    public static final class Module extends GoModuledata {
        @FieldMapping
        private long bss;
        @FieldMapping
        private long noptrbss;
        @FieldMapping(optional = true)
        private long typedesclen;
        @FieldMapping(optional = true)
        private long itaboffset;
        @FieldMapping(optional = true)
        private long itabsize;

        public Module() {}

        /** From the code's end to the file's bytes' end. */
        @Override
        public AddressRange getRoDataRange() {
            AddressRange all = super.getRoDataRange();
            Address end = getGoBinary().getDataAddress(Math.min(bss, noptrbss) - 1);
            return end.compareTo(all.getMinAddress()) > 0 && end.compareTo(all.getMaxAddress()) < 0
                ? new AddressRangeImpl(all.getMinAddress(), end) : all;
        }

        @Override
        public List<Address> getTypeList() throws IOException {
            GoTables go = (GoTables) getGoBinary();
            if (!go.newer()) return super.getTypeList();
            if (typedesclen <= 0 || typedesclen > getTypesEndOffset() - getTypesOffset()) throw new IOException("the types' length is " + typedesclen);
            int ptr = go.getPtrSize();
            List<Address> types = new ArrayList<>();
            Address at = go.getDataAddress(getTypesOffset()), end = at.add(typedesclen);
            for (at = at.add(ptr); at.compareTo(end) < 0; at = at.add(go.size(at) + ptr - 1 & -ptr)) {
                if (go.m.isCancelled()) throw new IOException("cancelled");
                types.add(at);
            }
            return types;
        }

        @Override
        public List<GoItab> getItabs() throws IOException {
            GoTables go = (GoTables) getGoBinary();
            if (!go.newer()) return super.getItabs();
            int ptr = go.getPtrSize();
            List<GoItab> itabs = new ArrayList<>();
            long start = getTypesOffset() + itaboffset, end = start + itabsize;
            for (long at = start; at < end;) {
                if (go.m.isCancelled()) throw new IOException("cancelled");
                GoItab itab = go.readStructure(GoItab.class, at);
                itabs.add(itab);
                // its methods' addresses end it: one place, though it has none
                int methods = go.word(at + 3L * ptr) == 0 ? 1 : (int) go.word(go.word(at) + go.typeSize() + 2L * ptr);
                at += (3L + Math.max(1, methods)) * ptr;
            }
            return itabs;
        }
    }

    /** `abi.Type`: four words, the hash, four bytes and two offsets. */
    private int typeSize() {
        return 4 * getPtrSize() + 16;
    }

    /** `(*abi.Type).DescriptorSize`: the type, what its kind adds, its
     *  methods. */
    private int size(Address at) throws IOException {
        int ptr = getPtrSize(), base = typeSize();
        try {
            Memory mem = getProgram().getMemory();
            int flags = mem.getByte(at.add(2 * ptr + 4)), kind = mem.getByte(at.add(2 * ptr + 7));
            int own = 0, listed = 0;
            switch (GoKind.parseByte(kind)) {
                case Array -> own = 3 * ptr;
                case Chan -> own = 2 * ptr;
                case Func -> {
                    own = Math.max(4, ptr);
                    listed = (count(mem, at.add(base)) + (count(mem, at.add(base + 2)) & 0x7fff)) * ptr;
                }
                case Interface -> {
                    own = 4 * ptr;
                    listed = (int) word(at.getOffset() + base + 2L * ptr) * 8;
                }
                case Map -> own = 11 * ptr;
                case Pointer, Slice -> own = ptr;
                case Struct -> {
                    own = 4 * ptr;
                    listed = (int) word(at.getOffset() + base + 2L * ptr) * 3 * ptr;
                }
                case null -> throw new IOException("no type at " + at);
                case invalid -> throw new IOException("no type at " + at);
                default -> {}
            }
            int size = base + own + listed;
            if ((flags & 1) != 0) { // an abi.UncommonType, and an abi.Method for each method
                int uncommon = getStructureMappingInfo(GoUncommonType.class).getStructureLength();
                size += uncommon + count(mem, at.add(base + own + 4)) * 16;
            }
            if (size < base || size > 1 << 24) throw new IOException("no type at " + at);
            return size;
        } catch (MemoryAccessException e) {
            throw new IOException("no type at " + at);
        }
    }

    private static int count(Memory mem, Address at) throws MemoryAccessException {
        return Short.toUnsignedInt(mem.getShort(at));
    }

    private long word(long at) throws IOException {
        try {
            Memory mem = getProgram().getMemory();
            Address a = getDataAddress(at);
            return getPtrSize() == 8 ? mem.getLong(a) : Integer.toUnsignedLong(mem.getInt(a));
        } catch (MemoryAccessException e) {
            throw new IOException("nothing at " + Long.toHexString(at));
        }
    }
}
