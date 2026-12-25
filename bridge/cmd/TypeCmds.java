package bridge.cmd;

import java.lang.reflect.Field;
import java.util.*;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Collectors;
import java.util.stream.Stream;

import com.google.gson.JsonArray;
import com.google.gson.JsonObject;

import bridge.Err;
import bridge.Json;
import bridge.Page;
import bridge.Registry;
import bridge.Req;
import bridge.cxx.ClassTypes;
import bridge.program.Attributes;
import bridge.program.Bytes;
import bridge.program.Prog;
import bridge.program.Resolve;
import bridge.work.Baseline;
import bridge.work.TypeC;

import ghidra.app.util.cparser.C.CParser;
import ghidra.program.model.address.Address;
import ghidra.program.model.data.*;
import ghidra.program.model.data.Enum;

/** Data types: list, get, create, apply, edit. */
public final class TypeCmds {
    private TypeCmds() {}

    public static void register(Registry r) {
        r.prog("types", "List data types", TypeCmds::list);
        r.prog("type_get", "Get a type by name", TypeCmds::get);
        r.prog("type_create", "Create a type from a C definition", TypeCmds::create);
        r.prog("type_field", "Set the member at an offset of a structure (rm: remove it)", TypeCmds::field);
        r.prog("type_apply", "Apply a type at an address", TypeCmds::apply);
        r.prog("type_delete", "Delete types", TypeCmds::delete);
    }

    /** What Ghidra's analysis of the unwind tables makes, beside the
     *  program's own. */
    private static final Set<String> UNWIND = Set.of("eh_frame_hdr", "fde_table_entry");

    /** The program's types; arrays, pointers, built-ins, the ELF loader's
     *  (/ELF), the unwind tables' and the vtables' function types (/vtbl)
     *  only with `all`. */
    private static JsonObject list(Req r) throws Exception {
        Page pg = r.page(1000);
        boolean all = r.bool("all", false);
        int aside = 0;
        outer:
        for (Category c : Prog.listCategories(r.p.getDataTypeManager().getRootCategory())) {
            r.checkCancelled();
            String cat = c.getCategoryPathName();
            boolean others = cat.equals("/ELF") || cat.startsWith("/ELF/") || cat.equals("/vtbl");
            for (DataType dt : c.getDataTypes()) {
                r.checkCancelled();
                DataType of = dt instanceof TypeDef td ? td.getBaseDataType() : dt;
                if (dt.getLength() < 0 && !(of instanceof FunctionDefinition) || !pg.matches(dt.getName())) continue;
                if (!all && (others || Set.of("pointer", "array", "builtin").contains(kind(dt)) || cat.equals("/") && UNWIND.contains(dt.getName()))) {
                    aside++;
                    continue;
                }
                if (!pg.add(() -> Json.obj("name", dt.getName(), "kind", kind(dt), "size", size(dt),
                    "category", cat.equals("/") ? null : cat))) break outer;
            }
        }
        if (pg.matched == 0 && aside > 0) {
            r.notes.add(aside + (aside == 1 ? " is" : " are") + " left out, with --all: pointers, arrays, built-in types, the loader's and the unwind tables'");
        }
        return pg.done();
    }

    private static JsonObject get(Req r) {
        DataType dt = r.type("name", "type");
        JsonObject o = Json.obj("name", dt.getName(), "path", dt.getPathName(), "size", size(dt), "kind", kind(dt));
        if (dt instanceof Composite comp) {
            JsonArray fields = new JsonArray();
            for (DataTypeComponent c : comp.getDefinedComponents()) {
                fields.add(Json.obj("name", c.getFieldName(), "type", c.getDataType().getDisplayName(),
                    "offset", Bytes.hex(c.getOffset()), "size", c.getLength(), "comment", c.getComment()));
            }
            o.add("fields", fields);
        } else if (dt instanceof Enum en) {
            JsonObject values = new JsonObject();
            for (String n : en.getNames()) values.addProperty(n, en.getValue(n));
            o.add("values", values);
        } else if (dt instanceof TypeDef td) {
            o.addProperty("base", td.getBaseDataType().getDisplayName());
        } else if (dt instanceof Pointer ptr) {
            o.addProperty("target", ptr.getDataType() == null ? "void" : ptr.getDataType().getDisplayName());
        } else if (dt instanceof Array arr) {
            Json.putAll(o, "element", arr.getDataType().getDisplayName(), "count", arr.getNumElements());
        }
        o.addProperty("c", c(dt));
        return o;
    }

    /** The type as C: a structure's members with their offsets, an enum's
     *  values, a typedef, a prototype. */
    static String c(DataType dt) {
        StringBuilder sb = new StringBuilder();
        if (dt instanceof Composite comp) {
            sb.append(dt instanceof Union ? "union " : "struct ").append(dt.getName()).append(" {\n");
            for (DataTypeComponent m : comp.getDefinedComponents()) {
                String name = m.getFieldName() != null ? m.getFieldName() : m.getDefaultFieldName();
                sb.append("    ").append(declare(m.getDataType(), name)).append(";");
                if (dt instanceof Structure) sb.append(" // ").append(Bytes.hex(m.getOffset()));
                String note = m.getComment();
                if (note != null) sb.append(dt instanceof Structure ? " " : " // ").append(note.replace('\n', ' '));
                sb.append('\n');
            }
            sb.append("}; // size ").append(Bytes.hex(size(dt)));
        } else if (dt instanceof Enum en) {
            sb.append("enum ").append(dt.getName()).append(" {");
            String[] names = en.getNames();
            for (int i = 0; i < names.length; i++) {
                sb.append(i == 0 ? "\n    " : ",\n    ").append(names[i]).append(" = ").append(value(en.getValue(names[i])));
            }
            sb.append("\n};");
        } else if (dt instanceof TypeDef td) {
            sb.append("typedef ").append(declare(td.getDataType(), dt.getName())).append(";");
        } else if (dt instanceof FunctionDefinition fd) {
            sb.append(fd.getPrototypeString()).append(";");
        } else {
            sb.append("// ").append(dt.getDisplayName()).append(": ").append(kind(dt)).append(", ")
                .append(dt.getLength()).append(" bytes");
        }
        return sb.toString();
    }

    /** `type name` as C writes it: `char name[16]`, `int *p`. */
    private static String declare(DataType t, String name) {
        StringBuilder dims = new StringBuilder();
        while (t instanceof Array a) {
            dims.append('[').append(a.getNumElements()).append(']');
            t = a.getDataType();
        }
        String ty = t.getDisplayName();
        return ty + (ty.endsWith("*") ? "" : " ") + name + dims;
    }

    /** A type's size: 0 for an empty structure, which Ghidra says is 1; null
     *  for a function type, and what else has none. */
    private static Integer size(DataType dt) {
        return dt.isNotYetDefined() ? (Integer) 0 : dt.getLength() < 0 ? null : (Integer) dt.getLength();
    }

    private static String kind(DataType dt) {
        if (dt instanceof Structure) return "struct";
        if (dt instanceof Union) return "union";
        if (dt instanceof Enum) return "enum";
        if (dt instanceof TypeDef) return "typedef";
        if (dt instanceof Pointer) return "pointer";
        if (dt instanceof Array) return "array";
        if (dt instanceof FunctionDefinition) return "function";
        return "builtin";
    }

    /** A C definition (`struct s { … };`, `typedef …`, `enum …`) parsed into
     *  the program's root category, or a type expression (`uint[8]`,
     *  `char *`) added as-is. */
    private static JsonObject create(Req r) throws Exception {
        String def = r.str("definition").trim();
        DataTypeManager dtm = r.p.getDataTypeManager();
        // `struct S;` declares a structure to fill with `type field`.
        Matcher fwd = Pattern.compile("struct\\s+(\\w+)\\s*;?").matcher(def);
        if (fwd.matches()) {
            String name = fwd.group(1);
            if (dtm.getDataType(CategoryPath.ROOT, name) != null) throw Err.badArgs(name + " exists").hint("`gd type get " + name + "` shows it");
            DataType added = r.note("Create struct " + name, () ->
                dtm.addDataType(new StructureDataType(CategoryPath.ROOT, name, 0, dtm), DataTypeConflictHandler.REPLACE_HANDLER));
            return Json.obj("created", added.getPathName());
        }
        // With its sizes and offsets given, or a plain typedef.
        DataType exact = r.note("Create types from C", () -> new TypeC(r.p).create(def));
        if (exact != null) return Json.obj("created", exact.getPathName());
        if (def.contains("{") || def.startsWith("typedef ") || def.startsWith("enum ")) {
            // The parser stores into dtm in a transaction of its own: inside
            // ours, the undo step is named for the write, and a failure
            // stores nothing.
            return r.note("Create types from C", () -> {
                Attributes said = new Attributes(def);
                String c = said.text().stripTrailing();
                CParser parser = parser(dtm, c);
                Set<String> before = known(parser).keySet();
                DataType dt;
                try {
                    dt = parser.parse(c.endsWith(";") ? c : c + ";");
                } catch (Exception e) {
                    throw Err.badArgs("C parse failed: " + e.getMessage());
                }
                if (dt == null || !parser.didParseSucceed()) {
                    throw Err.badArgs("C parse failed: " + parser.getParseMessages());
                }
                said.say(name -> dtm.getDataType(CategoryPath.ROOT, name));
                List<String> made = made(dtm, parser, before, c);
                DataType stored = dtm.getDataType(dt.getDataTypePath());
                JsonObject d = Json.obj("created", (stored != null ? stored : dt).getPathName());
                if (made.size() > 1) {
                    JsonArray all = new JsonArray();
                    made.forEach(all::add);
                    d.add("created", all);
                }
                return d;
            });
        }
        DataType dt = Resolve.dataType(r.p, def);
        if (dt == null) throw Err.badArgs("cannot parse type: " + def);
        DataType added = r.note("Create type " + def, () -> dtm.addDataType(dt, DataTypeConflictHandler.REPLACE_HANDLER));
        return Json.obj("created", added.getPathName());
    }

    private static final Pattern TAG = Pattern.compile("\\b(?:struct|union|enum)\\s+(\\w+)(?!\\w)(\\s*\\{)?");

    /** A parser of `c` that knows the program's types by their tags. By
     *  itself it looks for `struct S` in `c` alone, and stores an empty S
     *  over the program's. */
    private static CParser parser(DataTypeManager dtm, String c) throws ReflectiveOperationException {
        CParser parser = new CParser(dtm, true, null);
        count(parser, "cnt", dtm.getCategory(CategoryPath.ROOT));
        count(parser, "func_cnt", dtm.getCategory(new CategoryPath("/functions")));
        Set<String> used = new HashSet<>(), defined = new HashSet<>();
        for (Matcher m = TAG.matcher(c); m.find(); ) (m.group(2) == null ? used : defined).add(m.group(1));
        used.removeAll(defined);
        for (String name : used) {
            List<DataType> found = new ArrayList<>();
            DataType root = dtm.getDataType(CategoryPath.ROOT, name);
            if (root != null) found.add(root);
            else dtm.findDataTypes(name, found);
            for (DataType dt : found) {
                if (dt instanceof Composite) parser.getComposites().putIfAbsent(name, dt);
                if (dt instanceof Enum) parser.getEnums().putIfAbsent(name, dt);
            }
        }
        return parser;
    }

    private static final Pattern UNNAMED = Pattern.compile("(?:_struct_|_union_|_func_|enum_)(\\d{1,8})");

    /** A type without a name is `_union_2` to the parser, by `count`, and
     *  goes over the program's of that name: it counts on from those `in`
     *  the category there are. */
    private static void count(CParser parser, String count, Category in) throws ReflectiveOperationException {
        int last = 0;
        for (DataType dt : in == null ? new DataType[0] : in.getDataTypes()) {
            Matcher m = UNNAMED.matcher(dt.getName());
            if (m.matches()) last = Math.max(last, Integer.parseInt(m.group(1)));
        }
        Field f = CParser.class.getDeclaredField(count);
        f.setAccessible(true);
        f.setInt(parser, last + 1);
    }

    /** An enum's, which may be negative: `-0x1`. */
    private static String value(long v) {
        return v < 0 && v != Long.MIN_VALUE ? "-" + Bytes.hex(-v) : Bytes.hex(v);
    }

    private static final Pattern WORD = Pattern.compile("\\w+");

    /** What `parser` knows by name: C's own types, and what it read. */
    private static Map<String, DataType> known(CParser parser) {
        Map<String, DataType> all = new HashMap<>(parser.getTypes());
        all.putAll(parser.getFunctions());
        all.putAll(parser.getEnums());
        all.putAll(parser.getComposites());
        return all;
    }

    /** The types of `c` that `parser` didn't know `before` it, by path, in
     *  the order of `c`. */
    private static List<String> made(DataTypeManager dtm, CParser parser, Set<String> before, String c) {
        Map<String, DataType> now = known(parser);
        now.keySet().removeAll(before);
        Set<String> out = new LinkedHashSet<>();
        for (Matcher m = WORD.matcher(c); m.find(); ) {
            DataType dt = now.get(m.group()), stored = dt == null ? null : dtm.getDataType(dt.getDataTypePath());
            if (stored != null) out.add(stored.getPathName());
        }
        return List.copyOf(out);
    }

    private static JsonObject apply(Req r) throws Exception {
        String typeS = r.str("type");
        Address addr = r.memAddr("address");
        DataType dt = r.type("type", "type");
        // Explicit apply replaces conflicting data (never instructions —
        // createData refuses those).
        try {
            r.tx("Apply " + dt.getDisplayName() + " at " + addr, () -> {
                DataUtilities.createData(r.p, addr, dt, -1, DataUtilities.ClearDataMode.CLEAR_ALL_CONFLICT_DATA);
                Baseline.applied(r.p, addr);
            });
        } catch (Exception e) {
            Throwable c = e.getCause() != null ? e.getCause() : e;
            if (!(c instanceof ghidra.program.model.util.CodeUnitInsertionException)) throw e;
            throw Err.badArgs("cannot put " + dt.getDisplayName() + " (" + dt.getLength() + " bytes) at " + addr
                + ": instructions or the end of its block are in the way").hint("`gd addr " + addr + "` shows what is there");
        }
        return Json.obj("applied", typeS, "address", addr);
    }

    /** The member at `offset`: replaced by `name` of `field_type` (the
     *  structure grows to hold it), or with `rm` cleared. */
    private static JsonObject field(Req r) throws Exception {
        Structure s = r.struct("type");
        Integer offset = r.integerOrNull("offset");
        if (offset == null || offset < 0) throw Err.badArgs("offset required");
        String at = s.getName() + "+" + Bytes.hex(offset);
        // A structure from C is packed (laid out by its members' alignment):
        // fix its layout as it is, so a member can go at an offset.
        boolean packed = s.isPackingEnabled();
        if (r.bool("rm", false)) {
            // several bit-fields can share a byte, and go together
            List<DataTypeComponent> all = members(s, offset, 1);
            if (all.isEmpty()) throw Err.notFound("no member at " + Bytes.hex(offset) + " in " + s.getName());
            DataTypeComponent c = all.get(0);
            String was = all.stream().map(TypeCmds::memberName).collect(Collectors.joining(", "));
            r.note("Remove member " + at, () -> {
                if (packed) s.setPackingEnabled(false);
                s.clearAtOffset(offset);
            });
            if (packed) r.notes.add(s.getName() + "'s layout is fixed now: members keep their offsets");
            return Json.obj("type", s.getName(), "offset", Bytes.hex(c.getOffset()), "removed", was);
        }
        String name = r.name("name");
        // A class's empty structure gets what the program says of the class
        // first: its size and its vtable.
        ClassTypes.Start start = s.isNotYetDefined() ? ClassTypes.start(r, s) : null;
        // One write: the member's type (a pointer made for it), the layout,
        // the room it needs and the member, or none of them.
        JsonObject d = r.note("Set member " + at, () -> {
            DataType ft = r.type("field_type", "member type");
            int len = ft.getLength();
            if (len <= 0) throw Err.badArgs(ft.getDisplayName() + " has no fixed size");
            if (packed) s.setPackingEnabled(false);
            if (start != null) ClassTypes.fill(r, s, start);
            // An empty structure reports a length of 1 but holds no byte.
            int have = s.isNotYetDefined() ? 0 : s.getLength();
            if (offset + len > have) s.growStructure(offset + len - have);
            List<String> gone = new ArrayList<>();
            String comment = null;
            for (DataTypeComponent c : members(s, offset, len)) {
                if (c.getOffset() == offset && !c.isBitFieldComponent()) comment = c.getComment();
                else gone.add(memberName(c) + " (" + Bytes.hex(c.getOffset()) + ")");
            }
            if (!gone.isEmpty()) r.notes.add("in its bytes there were other members, which are gone: " + String.join(", ", gone));
            s.replaceAtOffset(offset, ft, len, name, comment);
            return Json.obj("type", s.getName(), "offset", Bytes.hex(offset), "name", name, "member_type", ft.getDisplayName());
        });
        if (packed) r.notes.add(s.getName() + "'s layout is fixed now: members keep their offsets");
        return d;
    }

    /** The members of `s` in the `len` bytes at `offset`. */
    private static List<DataTypeComponent> members(Structure s, int offset, int len) {
        if (s.isNotYetDefined()) return List.of();
        return Stream.of(s.getDefinedComponents()).filter(c -> c.getOffset() < offset + len && c.getEndOffset() >= offset).toList();
    }

    private static String memberName(DataTypeComponent c) {
        return c.getFieldName() != null ? c.getFieldName() : c.getDefaultFieldName();
    }

    private static JsonObject delete(Req r) throws Exception {
        String[] names = r.strs("names");
        if (names == null || names.length == 0) throw Err.badArgs("names required");
        Map<DataType, String> gone = new LinkedHashMap<>();
        for (String name : names) gone.put(r.ownNamed(name), name);
        gone.forEach((dt, name) -> {
            // a program that uses one has a copy, which could go
            if (dt instanceof BuiltInDataType) throw own(name);
            List<String> in = holders(dt, gone.keySet());
            if (in.isEmpty()) return;
            throw Err.badArgs(name + " is in " + Req.few(in) + ", which would lose that member")
                .hint("types that contain one another go in one `gd type rm`, or give the member another type first (`gd type field`)");
        });
        r.tx("Delete type" + (names.length == 1 ? " " : "s ") + Req.few(List.of(names)), () -> gone.forEach((dt, name) -> {
            // its typedefs and arrays go with a type
            if (!dt.isDeleted() && !r.p.getDataTypeManager().remove(dt)) throw own(name);
        }));
        JsonArray deleted = new JsonArray();
        for (String name : names) deleted.add(name);
        return Json.obj("deleted", deleted);
    }

    private static Err own(String name) {
        return Err.badArgs(name + " is Ghidra's own type: it stays");
    }

    /** The structures and unions with a `dt` in them, itself, not a pointer
     *  to it: but for those of `gone`. */
    private static List<String> holders(DataType dt, Set<DataType> gone) {
        Set<String> out = new TreeSet<>();
        Set<DataType> seen = new HashSet<>(Set.of(dt));
        for (Deque<DataType> todo = new ArrayDeque<>(seen); !todo.isEmpty(); ) {
            DataType t = todo.poll();
            for (DataType by : t.getParents()) {
                if (by instanceof Array || by instanceof TypeDef) {
                    if (seen.add(by)) todo.add(by);
                } else if (by instanceof Composite c && !gone.contains(c)) {
                    // of a bit field the plain type stays
                    if (Stream.of(c.getDefinedComponents()).anyMatch(m -> !m.isBitFieldComponent() && m.getDataType().equals(t))) out.add(c.getName());
                }
            }
        }
        return List.copyOf(out);
    }
}
