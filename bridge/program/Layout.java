package bridge.program;

import java.util.*;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import bridge.Err;

import ghidra.app.util.cparser.C.CParser;
import ghidra.program.database.data.DataTypeUtilities;
import ghidra.program.model.data.*;
import ghidra.program.model.data.Enum;
import ghidra.program.model.listing.Program;

/** The type `mem read --as` names: a program's, a C one, an array of
 *  either, or a layout given inline (`struct { u32 n; char name[56]; void
 *  *fn; }`). Made for one read: nothing is written to the program, not even
 *  in a transaction that is rolled back (which Ghidra's DataTypeParser and
 *  a CParser on the program's manager would open). */
public final class Layout implements AutoCloseable {
    public final DataType type;
    /** N of `T[N]`; 0 when it doesn't say. */
    public final int count;
    /** Holds an inline layout's types while they are read. */
    private final StandAloneDataTypeManager scratch;

    private static final Pattern DIMS =
        Pattern.compile("(.*?)((?:\\s*\\[\\s*(?:0[xX][0-9a-fA-F]+|\\d+)\\s*\\])+)", Pattern.DOTALL);
    private static final Pattern STARS = Pattern.compile("(.*?)((?:\\s*\\*)+)", Pattern.DOTALL);
    private static final Pattern TOKEN = Pattern.compile("[A-Za-z_]\\w*|[^\\s\\w]");
    /** After these a name is a type's. */
    private static final Set<String> BEFORE_TYPE = Set.of("{", ";", "(", "const", "volatile", "struct", "union", "enum");
    private static final Set<String> TAGS = Set.of("struct", "union", "enum");
    private static final Set<String> C_WORDS = Set.of("struct", "union", "enum", "const", "volatile", "unsigned", "signed",
        "char", "short", "int", "long", "float", "double", "void", "_Bool", "bool");
    private static final String NAME = "__gd_layout";

    private Layout(DataType type, int count, StandAloneDataTypeManager scratch) {
        this.type = type;
        this.count = count;
        this.scratch = scratch;
    }

    @Override
    public void close() {
        if (scratch != null) scratch.close();
    }

    /** `u32[4][8]`'s dimensions; none without them. */
    public static int[] dims(String as) {
        Matcher m = DIMS.matcher(as);
        if (!m.matches()) return new int[0];
        String[] said = m.group(2).replaceAll("[\\s\\[]", "").split("\\]");
        int[] out = new int[said.length];
        for (int i = 0; i < out.length; i++) {
            try {
                out[i] = Integer.decode(said[i].replaceFirst("^0+(?=\\d)", ""));
            } catch (NumberFormatException e) {
                out[i] = 0;
            }
            if (out[i] < 1) throw Err.badArgs("--as " + as + ": an array of 1 or more");
        }
        return out;
    }

    /** `as` without its dimensions. */
    public static String element(String as) {
        Matcher m = DIMS.matcher(as);
        return (m.matches() ? m.group(1) : as).strip();
    }

    public static Layout of(Program p, String as) {
        String s = as.replaceFirst("[;\\s]+$", "");
        int[] dims = dims(s);
        String base = element(s);
        if (base.isEmpty()) throw Err.badArgs("--as needs a type");
        DataTypeManager dtm = p.getDataTypeManager();
        StandAloneDataTypeManager scratch = new StandAloneDataTypeManager("layout", dtm.getDataOrganization());
        try {
            DataType t = named(p, scratch, base);
            if (hollow(t)) {
                throw Err.badArgs(t.getDisplayName() + " is empty: it has no field to read")
                    .hint("`gd type field " + t.getName() + " OFFSET NAME TYPE` adds one");
            }
            if (t.getLength() < 1 || Fields.plain(t) instanceof FunctionDefinition) {
                throw Err.badArgs(t.getDisplayName() + " has no fixed size to read").hint("text is 'char[64]'");
            }
            // The first dimension counts; text is one value, not letters.
            boolean text = dims.length == 1 && Fields.unit(t) > 0;
            for (int i = dims.length; i-- > (text ? 0 : 1); ) {
                if ((long) t.getAlignedLength() * dims[i] > 16 << 20) throw Err.badArgs("--as " + as + ": over 16 MiB");
                t = new ArrayDataType(t, dims[i], -1, dtm);
            }
            return new Layout(t, dims.length == 0 || text ? 0 : dims[0], scratch);
        } catch (Throwable e) {
            scratch.close();
            throw e;
        }
    }

    private static DataType named(Program p, StandAloneDataTypeManager scratch, String s) {
        Matcher m = STARS.matcher(s);
        if (m.matches()) {
            DataType t = m.group(1).strip().equals("void") ? VoidDataType.dataType : named(p, scratch, m.group(1).strip());
            for (char c : m.group(2).toCharArray()) if (c == '*') t = new PointerDataType(t, p.getDataTypeManager());
            return t;
        }
        if (s.contains("{")) return inline(p, scratch, s);
        DataType t = scalar(scratch, s);
        if (t == null) t = known(p, s);
        if (t == null) throw unknown(p, s);
        return t;
    }

    /** A program's type by its name or path, else C's or a built-in; null
     *  for none. */
    private static DataType known(Program p, String s) {
        DataType t = Resolve.programType(p, s);
        if (t != null) return t;
        String c = Resolve.plainC(s);
        DataType b = DataTypeUtilities.getCPrimitiveDataType(c);
        if (b == null) b = BuiltInDataTypeManager.getDataTypeManager().getDataType("/" + c);
        return b == null ? null : b.clone(p.getDataTypeManager());
    }

    /** `--as`'s own names (u8…ptr) as types, called so. */
    private static DataType scalar(DataTypeManager dtm, String s) {
        DataType t = switch (s) {
            case "u8" -> ByteDataType.dataType;
            case "i8" -> SignedByteDataType.dataType;
            case "u16", "u32", "u64" -> AbstractIntegerDataType.getUnsignedDataType(Integer.parseInt(s.substring(1)) / 8, dtm);
            case "i16", "i32", "i64" -> AbstractIntegerDataType.getSignedDataType(Integer.parseInt(s.substring(1)) / 8, dtm);
            case "f32" -> Float4DataType.dataType;
            case "f64" -> Float8DataType.dataType;
            case "ptr" -> new PointerDataType(VoidDataType.dataType, dtm);
            default -> null;
        };
        return t == null ? null : new TypedefDataType(CategoryPath.ROOT, s, t, dtm);
    }

    /** A layout in C, read by Ghidra's C parser on a manager of its own. The
     *  names it uses as types are looked up here first: the parser would
     *  take any name it doesn't know for an empty structure's. */
    private static DataType inline(Program p, StandAloneDataTypeManager scratch, String c) {
        Attributes said = new Attributes("typedef " + c + " " + NAME + ";");
        String whole = said.text();
        c = whole.substring("typedef ".length(), whole.length() - NAME.length() - 2);
        CParser parser = new CParser(scratch, false, null);
        Set<String> unknown = new LinkedHashSet<>(), defined = new HashSet<>();
        for (Matcher m = Pattern.compile("\\b(?:struct|union|enum)\\s+(\\w+)\\s*\\{").matcher(c); m.find(); ) defined.add(m.group(1));
        String last = ";";
        int parens = 0;
        for (Matcher m = TOKEN.matcher(c); m.find(); last = m.group()) {
            String w = m.group();
            parens += w.equals("(") ? 1 : w.equals(")") ? -1 : 0;
            if (!Character.isJavaIdentifierStart(w.charAt(0)) || C_WORDS.contains(w) || defined.contains(w)) continue;
            if (!BEFORE_TYPE.contains(last) && !(last.equals(",") && parens > 0)) continue;
            DataType t = TAGS.contains(last) ? null : scalar(scratch, w);
            if (t != null) {
                parser.getTypes().putIfAbsent(w, t);
                continue;
            }
            t = known(p, w);
            if (t == null) {
                unknown.add(w);
            } else if (!TAGS.contains(last)) {
                parser.getTypes().putIfAbsent(w, t);
            } else if (t instanceof Composite) {
                parser.getComposites().putIfAbsent(w, t);
            } else if (t instanceof Enum) {
                parser.getEnums().putIfAbsent(w, t);
            }
        }
        DataType t;
        try {
            t = parser.parse(whole);
            said.say(name -> parser.getComposites().get(name));
        } catch (Exception | Error e) {
            t = null;
        }
        String empty = t == null ? null : empty(t, new HashSet<>());
        if (empty != null && !unknown.contains(empty)) throw Err.badArgs(empty + " has no fields: its size isn't known");
        if (empty != null) unknown = Set.of(empty);
        if (t == null && unknown.isEmpty() || t != null && empty == null && t.getLength() < 1) {
            throw Err.badArgs("--as " + c + ": not C").hint("such as 'struct { u32 n; char name[56]; void *fn; }'");
        }
        if (t == null || empty != null) throw unknown(p, unknown.iterator().next());
        return t;
    }

    private static Err unknown(Program p, String name) {
        return Resolve.noType(p, name, "type").hint("--as also takes u8…u64, i8…i64, f32, f64, ptr and 'struct { … }'");
    }

    /** A structure without fields, such as one only declared. Its length
     *  says 1, and `isNotYetDefined` no when a C parser made it. */
    private static boolean hollow(DataType t) {
        return Fields.plain(t) instanceof Composite c && c.getNumComponents() == 0;
    }

    /** The name of a structure without fields that `t` holds by value. */
    private static String empty(DataType t, Set<DataType> seen) {
        t = Fields.plain(t);
        while (t instanceof Array a) t = Fields.plain(a.getDataType());
        if (hollow(t)) return t.getName();
        if (!(t instanceof Composite c) || !seen.add(t)) return null;
        for (DataTypeComponent m : c.getDefinedComponents()) {
            String s = empty(m.getDataType(), seen);
            if (s != null) return s;
        }
        return null;
    }
}
