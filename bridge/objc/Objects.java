package bridge.objc;

import java.util.*;

import bridge.program.Calls;

import ghidra.app.util.bin.format.objc.objc1.Objc1TypeEncodings;
import ghidra.program.model.address.Address;
import ghidra.program.model.data.*;
import ghidra.program.model.listing.Data;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Parameter;
import ghidra.program.model.listing.Program;
import ghidra.program.model.symbol.SourceType;
import ghidra.program.model.util.CodeUnitInsertionException;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

/** The classes as structures, `isa` and every instance variable by name,
 *  the superclasses' too, and `self` of an instance's method as a pointer
 *  to one: the C reads `self->_path`, not `*(long *)(param_1 + 8)`. */
final class Objects {
    /** Where they are among the program's types. */
    private static final CategoryPath TYPES = new CategoryPath("/objc");

    private final Program p;
    private final Metadata md;
    private final DataTypeManager dtm;
    private final int w;
    private final DataType id, selector;
    private final Map<String, Structure> made = new HashMap<>();

    Objects(Program p) {
        this.p = p;
        md = Metadata.of(p);
        dtm = p.getDataTypeManager();
        w = p.getDefaultPointerSize();
        id = Prototypes.type(p, "ID");
        selector = Prototypes.type(p, "SEL");
    }

    /** Name the first two parameters of every method, and give `self` its
     *  type; one somebody has given a type keeps it. */
    void methods(TaskMonitor m) throws CancelledException {
        Objc1TypeEncodings types = Setup.encodings(p);
        Map<Address, Metadata.Cls> inits = initialized(m);
        for (Metadata.Cls c : md.classes.values()) if (c.at != null) structure(c.name);
        for (Metadata.Cls c : md.classes.values()) {
            if (c.at != null) fill(made.get(c.name), c);
            for (Metadata.Ivar v : c.ivars) offset(v.cell());
            for (Metadata.Method x : c.methods) {
                m.checkCancelled();
                Function f = p.getFunctionManager().getFunctionAt(x.at());
                if (f == null || f.getSignatureSource() == SourceType.USER_DEFINED) continue;
                try {
                    Prototypes.own(p, f);
                    // Ghidra leaves a category's methods without their types
                    if (f.getParameterCount() < 2 && x.types() != null) types.processMethodSignature(p, x.at(), x.types(), null);
                    if (f.getParameterCount() < 2) continue;
                    Parameter self = f.getParameter(0), op = f.getParameter(1);
                    if (self.getSource() == SourceType.USER_DEFINED || op.getSource() == SourceType.USER_DEFINED) continue;
                    if (!x.meta()) self.setDataType(pointer(c.name), SourceType.ANALYSIS);
                    self.setName("self", SourceType.ANALYSIS);
                    op.setName("_cmd", SourceType.ANALYSIS);
                } catch (Exception e) {
                    // it keeps what it had
                }
            }
        }
        inits.forEach(this::returns);
    }

    /** The code of a class whose superclass is another image's reads each
     *  variable's offset from memory, where only the runtime writes, as it
     *  loads the class: to the decompiler a constant, so the C has the
     *  member. */
    private void offset(Address cell) {
        try {
            Data d = p.getListing().getDefinedDataAt(cell);
            if (d == null) d = p.getListing().createData(cell, IntegerDataType.dataType);
            MutabilitySettingsDefinition.DEF.setChoice(d, MutabilitySettingsDefinition.CONSTANT);
        } catch (CodeUnitInsertionException e) {
            // in the midst of other data: the C reads it as a variable
        }
    }

    /** Where an init method sends one to super, and its class. */
    private Map<Address, Metadata.Cls> initialized(TaskMonitor m) throws CancelledException {
        Map<Address, Metadata.Cls> out = new TreeMap<>();
        Sends sends = Sends.of(p);
        for (Metadata.Cls c : md.classes.values()) {
            for (Metadata.Method x : c.methods) {
                Function f = x.meta() || c.at == null || !Sends.isInit(x.selector()) ? null : p.getFunctionManager().getFunctionAt(x.at());
                if (f == null) continue;
                for (Sends.Send s : sends.in(f, m)) {
                    if (s.form().equals("super") && !s.jump() && Sends.isInit(s.selector())) out.put(s.at(), c);
                }
            }
        }
        return out;
    }

    /** What `[super init]` gives back is the method's own object, and what
     *  it goes on with in place of `self`: that call returns the class. */
    private void returns(Address call, Metadata.Cls c) {
        FunctionDefinitionDataType type = new FunctionDefinitionDataType("init", dtm);
        type.setArguments(new ParameterDefinitionImpl(null, dtm.getPointer(VoidDataType.dataType, w), null),
            new ParameterDefinitionImpl(null, selector, null));
        type.setVarArgs(true);
        type.setReturnType(pointer(c.name));
        try {
            Calls.type(p.getFunctionManager().getFunctionContaining(call), call, type);
        } catch (Exception e) {
            // it returns an ID, as others do
        }
    }

    private DataType pointer(String cls) {
        return dtm.getPointer(structure(cls), w);
    }

    private Structure structure(String cls) {
        return made.computeIfAbsent(cls, k -> dtm.getDataType(TYPES, k) instanceof Structure s ? s
            : (Structure) dtm.resolve(new StructureDataType(TYPES, k, 0, dtm), DataTypeConflictHandler.KEEP_HANDLER));
    }

    /** The members of a class and its superclasses, where the image puts
     *  them. A structure with members already is somebody's. */
    private void fill(Structure s, Metadata.Cls c) {
        if (!s.isNotYetDefined()) return;
        List<Metadata.Cls> chain = new ArrayList<>();
        long size = w;
        for (Metadata.Cls x = c; x != null && chain.size() < Metadata.DEPTH; x = x.base == null ? null : md.classes.get(x.base)) {
            chain.add(0, x);
            for (Metadata.Ivar v : x.ivars) size = Math.max(size, v.offset() + v.size());
        }
        size = Math.max(size, c.size);
        if (size > Integer.MAX_VALUE / 2) return;
        s.growStructure((int) size);
        put(s, 0, type("#", w), "isa");
        for (Metadata.Cls x : chain) for (Metadata.Ivar v : x.ivars) if (v.size() > 0) put(s, v.offset(), type(v.type(), v.size()), v.name());
    }

    private static void put(Structure s, long off, DataType t, String name) {
        try {
            if (t.getLength() > 0 && off + t.getLength() <= s.getLength() && s.getDefinedComponentAtOrAfterOffset((int) off) instanceof
                    DataTypeComponent at && at.getOffset() < off + t.getLength()) return; // two at one place: the first
            s.replaceAtOffset((int) off, t, t.getLength(), name, null);
        } catch (RuntimeException e) {
            // no room for it
        }
    }

    /** A variable's type, `size` bytes long: what its encoding says, or
     *  just the bytes. */
    private DataType type(String encoding, int size) {
        String cls = TypeCode.className(encoding);
        DataType t = cls != null ? pointer(cls) : encoding == null || encoding.isEmpty() ? null : switch (encoding.charAt(0)) {
            case '@' -> id;
            case '#', '^' -> dtm.getPointer(VoidDataType.dataType, w);
            case '*' -> dtm.getPointer(CharDataType.dataType, w);
            case ':' -> selector;
            case 'c' -> CharDataType.dataType;
            case 'C' -> UnsignedCharDataType.dataType;
            case 'B' -> BooleanDataType.dataType;
            case 's' -> ShortDataType.dataType;
            case 'S' -> UnsignedShortDataType.dataType;
            case 'i' -> IntegerDataType.dataType;
            case 'I' -> UnsignedIntegerDataType.dataType;
            case 'l', 'q' -> size == 8 ? LongLongDataType.dataType : LongDataType.dataType;
            case 'L', 'Q' -> size == 8 ? UnsignedLongLongDataType.dataType : UnsignedLongDataType.dataType;
            case 'f' -> FloatDataType.dataType;
            case 'd' -> DoubleDataType.dataType;
            default -> null;
        };
        if (t != null && (t = t.clone(dtm)).getLength() == size) return t;
        return size <= 1 || size == 2 || size == 4 || size == 8 ? Undefined.getUndefinedDataType(Math.max(size, 1)) : new ArrayDataType(Undefined1DataType.dataType, size, 1, dtm);
    }
}
