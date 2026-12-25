package bridge.xnu;

import java.util.ArrayList;
import java.util.List;

import bridge.work.Baseline;
import bridge.work.TypeC;

import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.data.*;
import ghidra.program.model.listing.Data;
import ghidra.program.model.listing.Program;

/** The structures XNU's dispatch tables are made of, as its headers have
 *  them (IOKit/IOUserClient.h), and the tables' data typed with them. A
 *  structure with members, the user's or another header's, stays as it is;
 *  an empty one, as the demangler makes of a parameter's, is filled. */
public final class DispatchTypes {
    private final Program p;
    private final DataTypeManager dtm;

    public DispatchTypes(Program p) {
        this.p = p;
        dtm = p.getDataTypeManager();
    }

    /** A member: its name, type, and offset. */
    public record Member(String name, DataType type, int at) {}

    static final DataType U8 = ByteDataType.dataType, U32 = UnsignedIntegerDataType.dataType,
        U64 = UnsignedLongDataType.dataType, INT = IntegerDataType.dataType, VOID = VoidDataType.dataType;

    DataType to(DataType t) {
        return new PointerDataType(t, dtm);
    }

    /** What a handler's `arguments` points to: what its caller passed, and
     *  where its answer goes. */
    DataType arguments() {
        DataType u64 = to(U64), any = to(VOID), memory = to(declared("IOMemoryDescriptor"));
        return structure("IOExternalMethodArguments", 0xf8, List.of(new Member("version", U32, 0), new Member("selector", U32, 4),
            new Member("asyncWakePort", any, 8), new Member("asyncReference", u64, 0x10), new Member("asyncReferenceCount", U32, 0x18),
            new Member("scalarInput", u64, 0x20), new Member("scalarInputCount", U32, 0x28),
            new Member("structureInput", any, 0x30), new Member("structureInputSize", U32, 0x38),
            new Member("structureInputDescriptor", memory, 0x40),
            new Member("scalarOutput", u64, 0x48), new Member("scalarOutputCount", U32, 0x50),
            new Member("structureOutput", any, 0x58), new Member("structureOutputSize", U32, 0x60),
            new Member("structureOutputDescriptor", memory, 0x68), new Member("structureOutputDescriptorSize", U32, 0x70),
            new Member("structureVariableOutputData", to(to(declared("OSObject"))), 0x78)));
    }

    /** `int (*)(void *target, void *reference, IOExternalMethodArguments *arguments)`. */
    private DataType action() {
        FunctionDefinitionDataType f = new FunctionDefinitionDataType("IOExternalMethodAction", dtm);
        f.setReturnType(INT);
        f.setArguments(new ParameterDefinitionImpl("target", to(VOID), null),
            new ParameterDefinitionImpl("reference", to(VOID), null),
            new ParameterDefinitionImpl("arguments", to(arguments()), null));
        return to(dtm.addDataType(f, DataTypeConflictHandler.KEEP_HANDLER));
    }

    /** An external method table's entry. */
    DataType entry(ExternalMethods.Kind k) {
        List<Member> all = new ArrayList<>(List.of(new Member("function", action(), 0),
            new Member("checkScalarInputCount", U32, 8), new Member("checkStructureInputSize", U32, 0xc),
            new Member("checkScalarOutputCount", U32, 0x10), new Member("checkStructureOutputSize", U32, 0x14)));
        if (k == ExternalMethods.Kind.NEW) {
            all.add(new Member("allowAsync", U8, 0x18));
            all.add(new Member("checkEntitlement", to(CharDataType.dataType), 0x20));
        }
        return structure(k.type, k.size, all);
    }

    /** The structure `name`, made if the program has none, empty if nothing
     *  says what is in it. */
    DataType declared(String name) {
        Structure s = known(name);
        return s != null ? s : dtm.addDataType(new StructureDataType(CategoryPath.ROOT, name, 0, dtm), DataTypeConflictHandler.KEEP_HANDLER);
    }

    /** The structure `name`: the program's, filled if it is empty. */
    public DataType structure(String name, int size, List<Member> members) {
        DataType there = declared(name);
        if (!(there instanceof Structure s) || !s.isNotYetDefined()) return there;
        s.growStructure(size);
        for (Member m : members) s.replaceAtOffset(m.at, m.type, m.type.getLength(), m.name, null);
        return s;
    }

    /** One with members before an empty one: the demangler makes its own,
     *  in its category. */
    private Structure known(String name) {
        List<DataType> found = new ArrayList<>();
        dtm.findDataTypes(name, found);
        Structure best = null;
        for (DataType t : found) {
            if ((t instanceof TypeDef d ? d.getBaseDataType() : t) instanceof Structure s && (best == null || best.isNotYetDefined() && !s.isNotYetDefined())) best = s;
        }
        return best;
    }

    /** Type `n` entries at `at` (0: a lone one) with `t`, `size` bytes each;
     *  false when they are, when somebody typed something there, or when `t`
     *  is laid out otherwise. */
    public boolean apply(Address at, DataType t, int size, int n) {
        if (t.getLength() != size) return false;
        DataType dt = n == 0 ? t : new ArrayDataType(t, n, size, dtm);
        AddressSet there = new AddressSet(at, at.add(dt.getLength() - 1L));
        Data d = p.getListing().getDefinedDataAt(at);
        // a structure there is somebody's, set in Ghidra's GUI
        if (d != null && (d.getDataType().isEquivalent(dt) || TypeC.base(d.getDataType()) instanceof Structure) || Baseline.applied(p).intersects(there)) return false;
        try {
            p.getListing().clearCodeUnits(there.getMinAddress(), there.getMaxAddress(), false);
            p.getListing().createData(at, dt);
            return true;
        } catch (Exception e) {
            return false; // code there, or the end of its block
        }
    }
}
