package bridge.cxx;

import java.util.*;

import bridge.Req;
import bridge.cmd.CCmds;
import bridge.program.Bytes;

import ghidra.app.util.NamespaceUtils;
import ghidra.app.util.SymbolPath;
import ghidra.program.model.address.Address;
import ghidra.program.model.data.CategoryPath;
import ghidra.program.model.data.DataType;
import ghidra.program.model.data.DataTypeComponent;
import ghidra.program.model.data.DataTypeConflictHandler;
import ghidra.program.model.data.DataTypeManager;
import ghidra.program.model.data.FunctionDefinitionDataType;
import ghidra.program.model.data.ParameterDefinition;
import ghidra.program.model.data.ParameterDefinitionImpl;
import ghidra.program.model.data.PointerDataType;
import ghidra.program.model.data.Structure;
import ghidra.program.model.data.StructureDataType;
import ghidra.program.model.data.Undefined;
import ghidra.program.model.data.VoidDataType;
import ghidra.program.model.lang.CompilerSpec;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.GhidraClass;
import ghidra.program.model.listing.Parameter;
import ghidra.program.model.listing.Program;
import ghidra.program.model.listing.VariableUtilities;
import ghidra.program.model.symbol.Namespace;
import ghidra.program.model.symbol.SourceType;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

/** Structures for the program's classes, so the C reads
 *  `(*this->vtbl->bootFirmware)(this,1)`, not
 *  `(**(code **)(*(long *)this + 0x190))(this,1)`: each class whose size is
 *  known (its OSMetaClass registration's) gets it, with a first member
 *  `vtbl` that points to `C_vtbl`, the class's vtable with a member per
 *  slot. One of unknown size gets what its methods reach once somebody
 *  names a member of it (`start`): at import that would decompile the
 *  program. Only a structure still empty, as the demangler makes a class's,
 *  is filled: one somebody gave members stays. */
public final class ClassTypes {
    /** The slots' function types, one per prototype. */
    private static final CategoryPath PROTOTYPES = new CategoryPath("/vtbl");
    static final String MEMBER = "vtbl";
    /** What a class's vtable structure adds to its name. */
    private static final String TABLE = "_vtbl";

    private final Program p;
    private final DataTypeManager dtm;
    private final Vtables vts;
    private final Lineage lin;
    private final int w;
    /** A class's own vtable, and those of the classes deriving from it,
     *  nearest first: what its open slots hold. */
    private final Map<String, Vtables.Vtable> own = new HashMap<>();
    private final Map<String, List<Vtables.Vtable>> derived = new HashMap<>();
    private final Set<String> several = new HashSet<>();
    private final Map<String, Long> sizes = new TreeMap<>();
    private final Map<String, DataType> prototypes = new HashMap<>();
    private final Map<Address, DataType> slotTypes = new HashMap<>();

    ClassTypes(Program p, TaskMonitor m) throws CancelledException {
        this.p = p;
        dtm = p.getDataTypeManager();
        vts = Vtables.of(p, m);
        lin = new Lineage(p, vts, m);
        w = p.getDefaultPointerSize();
        Map<String, String> first = new HashMap<>();
        for (Metaclasses.Registration reg : lin.regs.byClass.values()) {
            m.checkCancelled();
            String name = Metaclasses.name(p, reg.cls());
            if (reg.size() != null) sizes.put(name, reg.size());
            if (reg.base() != null) first.put(name, Metaclasses.name(p, reg.base()));
        }
        for (Vtables.Cls c : vts.classes) {
            if (c.first() != null) first.putIfAbsent(c.name(), c.first());
            for (Vtables.Vtable vt : c.vtables()) if (vt.offset() == 0) own.putIfAbsent(c.name(), vt);
        }
        Map<String, TreeMap<Integer, List<Vtables.Vtable>>> near = new HashMap<>();
        own.forEach((cls, vt) -> {
            // only through first bases: those share the vtable at 0
            String at = cls;
            for (int depth = 1; depth < 64; depth++) {
                at = first.get(at);
                if (at == null) break;
                near.computeIfAbsent(at, k -> new TreeMap<>()).computeIfAbsent(depth, k -> new ArrayList<>()).add(vt);
            }
        });
        near.forEach((cls, by) -> {
            List<Vtables.Vtable> all = new ArrayList<>();
            by.values().forEach(all::addAll);
            derived.put(cls, all);
        });
        // two files' classes of one name have one structure: neither's vtable is its
        Set<String> seen = new HashSet<>();
        for (Vtables.Cls c : vts.classes) if (!c.vtables().isEmpty() && !seen.add(c.name())) several.add(c.name());
        own.keySet().removeAll(several);
    }

    /** Give every class of a known size its structure; how many. */
    public static int all(Program p, TaskMonitor m) throws CancelledException {
        ClassTypes t = new ClassTypes(p, m);
        t.methods(m);
        int n = 0;
        for (Map.Entry<String, Long> e : t.sizes.entrySet()) {
            m.checkCancelled();
            Structure s = t.structure(e.getKey());
            if (s != null && s.isNotYetDefined() && t.fill(s, e.getKey(), e.getValue())) n++;
        }
        return n;
    }

    /** What the program says of the class a structure is of. */
    public record Start(ClassTypes types, String cls, Long registered, long size) {}

    /** What `s`, a class's empty structure, starts as: the size the class
     *  registers, else what its methods reach (which decompiles them, so
     *  before the write); null when nothing says. */
    public static Start start(Req r, Structure s) throws Exception {
        ClassTypes t = new ClassTypes(r.p, r.m);
        String cls = className(s, s.getName());
        Long size = t.sizes.get(cls);
        long reach = size != null ? size : (CCmds.reach(r, cls) + t.w - 1) / t.w * t.w;
        if (reach == 0 && !t.own.containsKey(cls)) return null;
        return new Start(t, cls, size, Math.max(reach, t.own.containsKey(cls) ? t.w : 0));
    }

    /** Fill `s` so. */
    public static void fill(Req r, Structure s, Start x) {
        if (!x.types.fill(s, x.cls, x.size)) return;
        if (x.types.several.contains(x.cls)) r.notes.add("several classes have the name " + x.cls + ", and this structure is for them all");
        r.notes.add(s.getName() + (x.registered != null ? " takes its registered size, " + Bytes.hex(x.size)
            : " takes " + Bytes.hex(x.size) + " bytes, what its methods reach"));
    }

    /** The class `s` is in the category of, named `name`. */
    private static String className(Structure s, String name) {
        String path = s.getCategoryPath().getPath().replaceFirst("^/(Demangler(/|$))?", "");
        return path.isEmpty() ? name : path.replace("/", "::") + "::" + name;
    }

    /** Name the slots that had none when their class got its structure
     *  (`slot_0x20`) and whose method has one now; how many. */
    public static int slots(Program p, TaskMonitor m) throws Exception {
        List<Structure> all = new ArrayList<>();
        for (Iterator<Structure> it = p.getDataTypeManager().getAllStructures(); it.hasNext(); ) {
            Structure s = it.next();
            if (s.getName().endsWith(TABLE)) all.add(s);
        }
        if (all.isEmpty()) return 0;
        ClassTypes t = new ClassTypes(p, m);
        int n = 0;
        for (Structure s : all) {
            m.checkCancelled();
            String cls = className(s, s.getName().substring(0, s.getName().length() - TABLE.length()));
            DataTypeComponent[] members = s.getDefinedComponents();
            Set<String> used = new HashSet<>();
            for (DataTypeComponent c : members) used.add(c.getFieldName());
            for (DataTypeComponent c : members) {
                String slot = "_" + Bytes.hex(c.getOffset());
                Vtables.Entry e = ("slot" + slot).equals(c.getFieldName()) ? t.entry(cls, c.getOffset() / t.w) : null;
                String name = e == null ? null : t.name(e);
                if (name == null) continue;
                c.setFieldName(used.add(name) ? name : name + slot);
                n++;
            }
        }
        return n;
    }

    /** Every method a vtable holds takes `this`: the demangler, which can't
     *  tell a static one from its name, leaves it out of some. */
    private void methods(TaskMonitor m) throws CancelledException {
        if (p.getCompilerSpec().getCallingConvention(CompilerSpec.CALLING_CONVENTION_thiscall) == null) return;
        for (Vtables.Cls c : vts.classes) {
            for (Vtables.Vtable vt : c.vtables()) {
                for (Vtables.Entry e : vt.entries()) {
                    m.checkCancelled();
                    Function f = e.target() == null ? null : p.getFunctionManager().getFunctionAt(e.target());
                    if (f == null || f.isThunk() || f.getSignatureSource() == SourceType.USER_DEFINED || takesThis(f)
                            || f.getParentNamespace().isGlobal()) continue;
                    try {
                        // a virtual method's namespace is a class
                        if (!(f.getParentNamespace() instanceof GhidraClass)) {
                            NamespaceUtils.convertNamespaceToClass(f.getParentNamespace());
                        }
                        f.setCallingConvention(CompilerSpec.CALLING_CONVENTION_thiscall);
                    } catch (Exception x) {
                        // it stays as it is
                    }
                }
            }
        }
    }

    private static boolean takesThis(Function f) {
        return f.getParameterCount() > 0 && isThis(f.getParameter(0));
    }

    private static boolean isThis(Parameter a) {
        return a.getOrdinal() == 0 && (a.isAutoParameter() || "this".equals(a.getName()));
    }

    /** The class's structure, made (empty) if there is none; null when the
     *  program has no such namespace. */
    private Structure structure(String cls) {
        Namespace ns = null;
        for (Namespace x : NamespaceUtils.getNamespaceByPath(p, null, cls)) {
            if (ns == null || x instanceof GhidraClass) ns = x;
        }
        if (ns == null) return null;
        try {
            GhidraClass c = ns instanceof GhidraClass k ? k : NamespaceUtils.convertNamespaceToClass(ns);
            Structure s = VariableUtilities.findOrCreateClassStruct(c, dtm);
            if (s == null) return null;
            return (Structure) dtm.addDataType(s, DataTypeConflictHandler.KEEP_HANDLER);
        } catch (Exception e) {
            return null; // a namespace that can't be a class (a function's)
        }
    }

    /** `size` bytes with the vtable's pointer first, when it has one. */
    private boolean fill(Structure s, String cls, long size) {
        if (size <= 0 || size > Integer.MAX_VALUE) return false;
        DataType vtbl = vtbl(cls, s);
        s.growStructure((int) size);
        if (vtbl != null && size >= w) s.replaceAtOffset(0, dtm.getPointer(vtbl), w, MEMBER, null);
        return true;
    }

    /** `C_vtbl`: a member per slot, named as the method; null when no
     *  vtable tells. A class whose own the compiler left out (an abstract
     *  one) has the slots every class deriving from it has. */
    private DataType vtbl(String cls, Structure s) {
        List<Vtables.Vtable> below = derived.getOrDefault(cls, List.of());
        Vtables.Vtable vt = own.get(cls);
        int n = vt != null ? vt.entries().size() : below.stream().mapToInt(v -> v.entries().size()).min().orElse(0);
        if (n == 0) return null;
        StructureDataType t = new StructureDataType(s.getCategoryPath(), s.getName() + TABLE, n * w, dtm);
        Set<String> used = new HashSet<>();
        for (int i = 0; i < n; i++) {
            Vtables.Entry e = entry(cls, i);
            String slot = Bytes.hex((long) i * w);
            String name = e == null ? null : name(e);
            if (name == null) name = "slot";
            if (name.equals("slot") || !used.add(name)) name += "_" + slot;
            t.replaceAtOffset(i * w, e == null ? PointerDataType.dataType : type(e), w, name, null);
        }
        return dtm.addDataType(t, DataTypeConflictHandler.REPLACE_HANDLER);
    }

    /** What the class's slot `i` holds; for one it leaves open, what the
     *  nearest class deriving from it does, unless that has no name and
     *  the slot's own, in another image, does. Null when none tells. */
    private Vtables.Entry entry(String cls, int i) {
        Vtables.Vtable vt = own.get(cls);
        Vtables.Entry e = vt != null && i < vt.entries().size() ? vt.entries().get(i) : null;
        if (e != null && !lin.open(e)) return e;
        for (Vtables.Vtable d : derived.getOrDefault(cls, List.of())) {
            if (i >= d.entries().size() || lin.open(d.entries().get(i))) continue;
            Vtables.Entry below = d.entries().get(i);
            return e != null && name(below) == null && name(e) != null ? e : below;
        }
        return e;
    }

    /** The slot's method: a destructor is `dtor`, a nameless one null. */
    private String name(Vtables.Entry e) {
        String n = e.imported();
        if (n == null) {
            Function f = p.getFunctionManager().getFunctionAt(e.target());
            if (f == null || f.getSymbol().getSource() == SourceType.DEFAULT || Lineage.pure(f.getName())) return null;
            n = f.getName();
        } else if (lin.open(e)) {
            return null;
        } else {
            n = new SymbolPath(n).getName();
        }
        return n.startsWith("~") ? "dtor" : n;
    }

    /** A pointer to the method's type; to nothing in particular when its
     *  prototype isn't known, as an empty one would drop its arguments. */
    private DataType type(Vtables.Entry e) {
        if (e.target() == null) return PointerDataType.dataType;
        return slotTypes.computeIfAbsent(e.target(), at -> {
            Function f = p.getFunctionManager().getFunctionAt(at);
            boolean known = f != null && takesThis(f)
                && (f.getSignatureSource() != SourceType.DEFAULT || Ptrauth.mangledAt(p, at) != null);
            return known ? dtm.getPointer(prototype(f)) : PointerDataType.dataType;
        });
    }

    private DataType prototype(Function f) {
        List<ParameterDefinition> args = new ArrayList<>();
        StringBuilder name = new StringBuilder("_func");
        // What a name doesn't say: all of the register, or the decompiler
        // cuts the value to a byte.
        DataType ret = f.getReturnType();
        if (Undefined.isUndefined(ret)) ret = Undefined.getUndefinedDataType(w);
        name.append('_').append(ret.getDisplayName());
        for (Parameter a : f.getParameters()) {
            // `void *this`: a derived class's object goes without a cast
            DataType t = isThis(a) ? new PointerDataType(VoidDataType.dataType, dtm) : a.getDataType();
            args.add(new ParameterDefinitionImpl(a.getName(), t, null));
            name.append('_').append(t.getDisplayName());
        }
        DataType returns = ret;
        String key = name.toString().replaceAll("\\s+", "").replace("*", "ptr") + (f.hasVarArgs() ? "_va" : "");
        return prototypes.computeIfAbsent(key, k -> {
            FunctionDefinitionDataType d = new FunctionDefinitionDataType(PROTOTYPES, k, dtm);
            try {
                d.setReturnType(returns);
                d.setCallingConvention(f.getCallingConventionName());
            } catch (Exception e) {
                // the default
            }
            d.setArguments(args.toArray(ParameterDefinition[]::new));
            d.setVarArgs(f.hasVarArgs());
            return dtm.addDataType(d, DataTypeConflictHandler.KEEP_HANDLER);
        });
    }
}
