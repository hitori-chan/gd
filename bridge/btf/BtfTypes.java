package bridge.btf;

import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Deque;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

import bridge.Err;

import ghidra.program.model.data.*;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

/** BTF's types as the program's, in `/BTF`: those asked for, and what they
 *  name. Each structure is there before its members are, as they name each
 *  other in circles. */
final class BtfTypes {
    private static final CategoryPath IN = new CategoryPath("/BTF");

    private final Btf b;
    private final DataTypeManager dtm;
    private final TaskMonitor m;
    private final Map<Integer, DataType> made = new HashMap<>();
    private final Set<Integer> filled = new HashSet<>();
    private final Deque<Integer> todo = new ArrayDeque<>();
    private final Set<String> names = new HashSet<>();
    /** What `_2`, `_3`, … of a name comes next. */
    private final Map<String, Integer> next = new HashMap<>();
    /** Members put in the structure being filled. A nameless one's are its
     *  own, and that again: a few types could make billions. */
    private int members;
    /** Structures being filled, each for the one before it has it inside. */
    private int nested;
    private static final int MOST_MEMBERS = 200_000;
    /** And in all; Linux 7.3 as Arch builds it has 84,000. */
    private int all;
    private static final int MOST_IN_ALL = 5_000_000;
    /** Those without a name that a typedef has as its own. */
    private final Set<Integer> typedefs = new HashSet<>();

    BtfTypes(Btf b, DataTypeManager dtm, TaskMonitor m) {
        this.b = b;
        this.dtm = dtm;
        this.m = m;
    }

    /** How many have a name of their own. */
    int count() {
        return names.size();
    }

    /** Every one with a name that its base hasn't: a module may have one of
     *  its kernel's again. */
    void own() throws CancelledException {
        Set<String> base = new HashSet<>();
        for (int id = 1; id < b.first(); id++) base.add(b.key(id));
        for (int id = b.first(); id < b.end(); id++) {
            m.checkCancelled();
            String key = b.key(id);
            boolean kind = b.composite(id) || b.kind(id) == Btf.ENUM || b.kind(id) == Btf.ENUM64 || b.kind(id) == Btf.TYPEDEF;
            if (kind && key != null && !base.contains(key)) type(id, b.name(id));
        }
        finish();
    }

    /** Give every structure named so far its members. */
    void finish() throws CancelledException {
        while (!todo.isEmpty()) {
            m.checkCancelled();
            fill(todo.poll());
        }
    }

    /** A type; one without a name is called by what it is `of`. */
    DataType type(int id, String of) {
        DataType t = made.get(id);
        if (t == null) {
            t = make(id, of);
            made.put(id, t);
        }
        return t;
    }

    /** A type whose size matters to what holds it. */
    DataType value(int id, String of) {
        DataType t = type(id, of);
        int in = b.plain(id);
        while (b.kind(in) == Btf.TYPEDEF) in = b.plain(b.to(in));
        if (b.composite(in)) fill(in);
        return t;
    }

    private DataType make(int id, String of) {
        return switch (b.kind(id)) {
            case Btf.VOID -> VoidDataType.dataType;
            case Btf.INT -> integer(id);
            case Btf.FLOAT -> AbstractFloatDataType.getFloatDataType(b.size(id), dtm);
            case Btf.PTR -> dtm.getPointer(type(b.to(id), of));
            case Btf.ARRAY -> array(id, of);
            case Btf.STRUCT, Btf.UNION -> {
                todo.add(id);
                yield shell(b.kind(id) == Btf.UNION, name(id, of), b.size(id));
            }
            case Btf.FWD -> {
                int whole = b.declared(id);
                yield whole != 0 ? type(whole, of) : shell(b.flag(id), unique(b.name(id)), 0);
            }
            case Btf.ENUM, Btf.ENUM64 -> enumeration(id, of);
            case Btf.TYPEDEF -> typedef(id);
            case Btf.FUNC_PROTO -> function(id, of);
            default -> type(b.to(id), of); // a qualifier
        };
    }

    private DataType integer(int id) {
        int size = b.size(id), how = b.more(id, 0) >>> 24;
        if ((how & 4) != 0 && size == 1) return BooleanDataType.dataType;
        if (b.name(id).equals("char")) return CharDataType.dataType;
        return (how & 1) != 0 ? AbstractIntegerDataType.getSignedDataType(size, dtm) : AbstractIntegerDataType.getUnsignedDataType(size, dtm);
    }

    private DataType array(int id, String of) {
        DataType each = value(b.more(id, 0), of);
        return new ArrayDataType(each, empty(each) ? 0 : b.more(id, 2), each.getLength(), dtm);
    }

    private static boolean empty(DataType t) {
        return t.isZeroLength() || t.isNotYetDefined();
    }

    private DataType shell(boolean union, String name, int size) {
        return add(union ? new UnionDataType(IN, name, dtm) : new StructureDataType(IN, name, size, dtm));
    }

    private DataType enumeration(int id, String of) {
        boolean wide = b.kind(id) == Btf.ENUM64, signed = b.flag(id);
        EnumDataType e = new EnumDataType(IN, name(id, of), b.size(id), dtm);
        int words = wide ? 3 : 2, unused = 64 - 8 * b.size(id);
        // a -1 in a byte: older compilers don't say that it has a sign
        if (!wide && b.size(id) < 4) for (int i = 0; i < b.count(id); i++) signed |= b.more(id, words * i + 1) < 0;
        for (int i = 0; i < b.count(id); i++) {
            long v = b.more(id, words * i + 1);
            if (!signed || wide) v &= 0xffffffffL;
            if (wide) v |= (long) b.more(id, words * i + 2) << 32;
            if (unused > 0) v = signed ? v << unused >> unused : v << unused >>> unused;
            e.add(b.text(b.more(id, words * i)), v);
        }
        return add(e);
    }

    /** `typedef struct { … } atomic_t` is a structure of that name. */
    private DataType typedef(int id) {
        String name = b.name(id);
        int to = b.plain(b.to(id));
        if (b.kind(to) != Btf.PTR && b.name(to).isEmpty()) typedefs.add(to);
        DataType t = type(to, name);
        if (t.getName().equals(name)) return t;
        // a module may have one of its kernel's again
        if (dtm.getDataType(IN, name) instanceof TypeDef has && has.getDataType().equals(t)) return has;
        return add(new TypedefDataType(IN, unique(name), t, dtm));
    }

    private DataType function(int id, String of) {
        FunctionDefinitionDataType f = new FunctionDefinitionDataType(IN, name(id, of), dtm);
        f.setReturnType(value(b.to(id), of + "_result"));
        List<ParameterDefinition> args = new ArrayList<>();
        for (Parameter a : parameters(id)) args.add(new ParameterDefinitionImpl(a.name, value(a.type, of + "_arg"), null));
        f.setArguments(args.toArray(ParameterDefinition[]::new));
        f.setVarArgs(variadic(id));
        return add(f);
    }

    /** A function's parameter; `name` is null without one. */
    record Parameter(String name, int type) {}

    List<Parameter> parameters(int proto) {
        List<Parameter> out = new ArrayList<>();
        for (int i = 0, n = b.count(proto) - (variadic(proto) ? 1 : 0); i < n; i++) {
            String name = b.text(b.more(proto, 2 * i));
            out.add(new Parameter(name.isEmpty() ? null : name, b.more(proto, 2 * i + 1)));
        }
        return out;
    }

    /** `...` is a last parameter without type or name. */
    boolean variadic(int proto) {
        int last = b.count(proto) - 1;
        return last >= 0 && b.more(proto, 2 * last) == 0 && b.more(proto, 2 * last + 1) == 0;
    }

    private DataType add(DataType t) {
        return dtm.addDataType(t, DataTypeConflictHandler.KEEP_HANDLER);
    }

    /** Two of a kernel's structures may share a name. */
    private String unique(String name) {
        return another(name, false);
    }

    private String another(String name, boolean invented) {
        String one = name;
        while (invented && b.names().contains(one) || !names.add(one)) one = name + "_" + next.merge(name, 2, (n, x) -> n + 1);
        return one;
    }

    /** For one without a name, that no other has. */
    private String invented(String name) {
        return another(name, true);
    }

    /** The name of a structure or an enum that may lack one: `of`. A
     *  typedef's is its own, and no other's. */
    private String name(int id, String of) {
        if (!b.name(id).isEmpty()) return unique(b.name(id));
        return typedefs.contains(id) ? unique(of) : invented(of);
    }

    private void fill(int id) {
        if (!filled.add(id)) return;
        if (++nested > Btf.DEEPEST) throw Err.badArgs(Btf.TOO_DEEP);
        Composite c = (Composite) made.get(id);
        if (c instanceof Union) {
            UnionDataType u = new UnionDataType(c.getCategoryPath(), c.getName(), dtm);
            for (int i = 0; i < b.count(id); i++) {
                String name = b.text(b.more(id, 3 * i)), of = c.getName() + "_" + (name.isEmpty() ? "s" + i : name);
                DataType t = value(b.more(id, 3 * i + 1), of);
                int bits = b.flag(id) ? b.more(id, 3 * i + 2) >>> 24 : 0;
                if (bits != 0) bitField(u, t, bits, name);
                else if (!empty(t)) u.add(t, t.getLength(), name.isEmpty() ? null : name, null);
            }
            // of a union that is aligned to more than its members fill
            if (u.getLength() < b.size(id)) u.add(new ArrayDataType(Undefined1DataType.dataType, b.size(id), 1), "_size", null);
            c.replaceWith(u);
        } else if (b.size(id) > 0) {
            StructureDataType s = new StructureDataType(c.getCategoryPath(), c.getName(), b.size(id), dtm);
            List<Runnable> last = new ArrayList<>();
            int outer = members;
            members = 0;
            members(s, id, 0, last);
            members = outer;
            last.forEach(Runnable::run);
            c.replaceWith(s);
        }
        nested--;
    }

    private static void bitField(UnionDataType u, DataType t, int bits, String name) {
        try {
            u.addBitField(t, bits, name, null);
        } catch (InvalidDataTypeException e) {
            // its bytes are there, undefined
        }
    }

    /** A structure's members at `from` in `s`. Those of one without a name
     *  in it are its own, as in C. Those without size go in `last`: another
     *  put where one is would replace it. */
    private void members(StructureDataType s, int id, int from, List<Runnable> last) {
        for (int i = 0; i < b.count(id); i++) {
            if (++all > MOST_IN_ALL) throw Err.badArgs("cannot read the BTF: its structures have more than " + MOST_IN_ALL + " members");
            if (++members > MOST_MEMBERS) throw Err.badArgs("cannot read the BTF: a structure of more than " + MOST_MEMBERS + " members");
            String name = b.text(b.more(id, 3 * i));
            int type = b.more(id, 3 * i + 1), where = b.more(id, 3 * i + 2), bits = b.flag(id) ? where >>> 24 : 0;
            if (b.flag(id)) where &= 0xffffff;
            int at = from + where / 8;
            if (name.isEmpty() && b.kind(b.plain(type)) == Btf.STRUCT) {
                members(s, b.plain(type), at, last);
                continue;
            }
            DataType t = value(type, s.getName() + "_" + (name.isEmpty() ? "u" + Integer.toHexString(at) : name));
            String called = name.isEmpty() ? null : name;
            if (bits != 0) bitField(s, t, at, where % 8, bits, called);
            else if (!empty(t)) s.replaceAtOffset(at, t, t.getLength(), called, null);
            else {
                // Ghidra gives a structure without members a byte
                DataType none = t instanceof Array ? t : new ArrayDataType(t, 0, t.getLength(), dtm);
                last.add(() -> s.insertAtOffset(at, none, 0, called, null));
            }
        }
    }

    private void bitField(StructureDataType s, DataType t, int at, int bit, int bits, String name) {
        int bytes = (bit + bits + 7) / 8;
        try {
            // Ghidra counts from the lowest bit, BTF from the first
            s.insertBitFieldAt(at, bytes, b.big() ? 8 * bytes - bit - bits : bit, t, bits, name, null);
        } catch (InvalidDataTypeException e) {
            // its bytes are there, undefined
        }
    }
}
