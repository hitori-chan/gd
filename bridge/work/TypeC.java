package bridge.work;

import java.util.*;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import bridge.Err;
import bridge.program.Bytes;
import bridge.program.Quoted;
import bridge.program.Resolve;

import ghidra.program.model.data.*;
import ghidra.program.model.data.Enum;
import ghidra.program.model.lang.CompilerSpec;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionSignature;
import ghidra.program.model.listing.Program;
import ghidra.util.InvalidNameException;
import ghidra.util.exception.DuplicateNameException;
import ghidra.util.exception.InvalidInputException;

/** Types as C that says all of them, for `type create` to make the same
 *  type of in another program. `__fixed(SIZE)` and `__at(OFFSET)`, IDA's,
 *  give what C leaves to the compiler; a type outside the root category
 *  goes by its path (`/Demangler/IOService *`), and a name that isn't C's
 *  is in backquotes (Quoted). */
public final class TypeC {
    private final Program p;
    private final DataTypeManager dtm;
    private final Quoted quoted = new Quoted();

    public TypeC(Program p) {
        this.p = p;
        dtm = p.getDataTypeManager();
    }

    // ── writing ────────────────────────────────────────────────────────────

    /** `t` without its pointers and arrays. */
    public static DataType base(DataType t) {
        while (true) {
            if (t instanceof Array a) t = a.getDataType();
            else if (t instanceof Pointer q && q.getDataType() != null) t = q.getDataType();
            else if (t instanceof BitFieldDataType b) t = b.getBaseDataType();
            else return t;
        }
    }

    /** `t` holds its base behind a pointer, not in itself. */
    private static boolean pointer(DataType t) {
        while (t instanceof Array a) t = a.getDataType();
        return t instanceof Pointer;
    }

    /** What makes `types` in a program without them, one after another: a
     *  pointer to a structure needs it declared, all else what it names. */
    public static List<String> definitions(Collection<DataType> types) {
        List<DataType> sorted = new ArrayList<>(types);
        sorted.sort(Comparator.comparing(DataType::getPathName));
        Set<DataType> all = new HashSet<>(types), open = new HashSet<>(), placed = new LinkedHashSet<>();
        for (DataType dt : sorted) place(dt, all, open, placed);
        List<String> out = new ArrayList<>();
        for (DataType dt : placed) if (dt instanceof Composite c) out.add(declaration(c));
        for (DataType dt : placed) if (!(dt instanceof Composite c && c.isNotYetDefined())) out.add(definition(dt));
        return out;
    }

    /** `dt` after the types of `all` it holds by value. */
    private static void place(DataType dt, Set<DataType> all, Set<DataType> open, Set<DataType> placed) {
        dt = base(dt);
        if (!all.contains(dt) || placed.contains(dt) || !open.add(dt)) return;
        List<DataType> held = new ArrayList<>();
        if (dt instanceof Composite c) {
            for (DataTypeComponent m : c.getDefinedComponents()) held.add(m.getDataType());
        } else if (dt instanceof TypeDef t) {
            held.add(t.getDataType());
        } else if (dt instanceof FunctionDefinition f) {
            held.add(f.getReturnType());
            for (ParameterDefinition a : f.getArguments()) held.add(a.getDataType());
        }
        for (DataType h : held) {
            DataType b = base(h);
            // a structure behind a pointer is only declared before; an enum,
            // a typedef or a function's type has no declaration
            boolean pointer = pointer(h);
            if (!pointer || !(b instanceof Composite)) place(b, all, open, placed);
        }
        placed.add(dt);
    }

    /** `t` as a command names it: `uint`, `Drv *`, `/Demangler/IOService *[4]`. */
    static String word(DataType t) {
        if (t instanceof Array) {
            StringBuilder dims = new StringBuilder();
            for (; t instanceof Array a; t = a.getDataType()) dims.append('[').append(a.getNumElements()).append(']');
            return word(t) + dims;
        }
        if (t instanceof Pointer q && q.getDataType() != null) {
            return word(q.getDataType()) + " *" + (q.hasLanguageDependantLength() ? "" : String.valueOf(q.getLength() * 8));
        }
        return t instanceof BadDataType ? "undefined" : path(t); // `-BAD-`: its type was deleted
    }

    private static String path(DataType t) {
        String name = t.getName();
        if (t.getCategoryPath().isRoot() && name.indexOf('/') < 0 && !(t instanceof BuiltInDataType && shared(t))) return Quoted.quote(name);
        return Quoted.quote(new CategoryPath(t.getCategoryPath(), name).getPath());
    }

    /** The program has another type of that name (Go's `string`), which the
     *  name alone would lead to in a program that has no use of this one. */
    private static boolean shared(DataType t) {
        if (t.getDataTypeManager() == null) return false;
        List<DataType> named = new ArrayList<>();
        t.getDataTypeManager().findDataTypes(t.getName(), named);
        return named.stream().anyMatch(o -> !(o instanceof BuiltInDataType));
    }

    /** `struct __fixed(0x88) Drv;`: one of that size, unless there is one. */
    private static String declaration(Composite c) {
        return head(c) + ";";
    }

    private static String head(Composite c) {
        return (c instanceof Union ? "union" : "struct") + " __fixed(" + Bytes.hex(c.isZeroLength() ? 0 : c.getLength()) + ") " + path(c);
    }

    public static String definition(DataType dt) {
        StringBuilder b = new StringBuilder();
        switch (dt) {
            case Composite c -> {
                b.append(head(c)).append(" {");
                for (DataTypeComponent m : c.getDefinedComponents()) {
                    String name = m.getFieldName() != null ? m.getFieldName() : m.getDefaultFieldName();
                    DataType t = m.getDataType();
                    BitFieldDataType bits = t instanceof BitFieldDataType x ? x : null;
                    if (base(t) instanceof BadDataType && !pointer(t)) t = new ArrayDataType(Undefined1DataType.dataType, Math.max(1, m.getLength()));
                    b.append(' ');
                    if (c instanceof Structure) {
                        b.append("__at(").append(Bytes.hex(m.getOffset()));
                        // a string's length is the member's, not its type's
                        if (bits != null || m.getLength() != 0 && m.getLength() != t.getLength()) b.append(", ").append(m.getLength());
                        if (bits != null) b.append(", ").append(bits.getBitOffset());
                        b.append(") ");
                    }
                    b.append(declare(bits != null ? bits.getBaseDataType() : t, Quoted.quote(name)));
                    if (bits != null) b.append(" : ").append(bits.getDeclaredBitSize());
                    b.append(';');
                }
                b.append(" };");
            }
            case Enum e -> {
                b.append("enum __fixed(").append(e.getLength()).append(") ").append(path(e)).append(" {");
                String sep = " ";
                for (String n : e.getNames()) {
                    b.append(sep).append(Quoted.quote(n)).append(" = ").append(Bytes.hex(e.getValue(n)));
                    sep = ", ";
                }
                b.append(" };");
            }
            case TypeDef t -> b.append("typedef ").append(declare(t.getDataType(), path(t))).append(';');
            case FunctionDefinition f -> b.append("typedef ").append(prototype(f, path(f))).append(';');
            default -> throw Err.internal("no C for " + dt.getPathName());
        }
        return b.toString();
    }

    private static String declare(DataType t, String name) {
        StringBuilder dims = new StringBuilder();
        for (; t instanceof Array a; t = a.getDataType()) dims.append('[').append(a.getNumElements()).append(']');
        String w = word(t);
        return w + (w.endsWith("*") ? "" : " ") + name + dims;
    }

    /** `f`'s, with its name. */
    static String prototype(Function f) {
        return prototype(f.getSignature(true), Quoted.quote(f.getName()));
    }

    /** `int __stdcall NAME(char *s, ...)`. */
    static String prototype(FunctionSignature f, String name) {
        StringBuilder b = new StringBuilder(word(f.getReturnType())).append(' ');
        String cc = f.getCallingConventionName();
        if (cc != null && !cc.isEmpty() && !cc.equals(CompilerSpec.CALLING_CONVENTION_unknown)) b.append(cc).append(' ');
        b.append(name).append('(');
        String sep = "";
        for (ParameterDefinition a : f.getArguments()) {
            String n = a.getName();
            b.append(sep).append(n == null || n.isEmpty() ? word(a.getDataType()) : declare(a.getDataType(), Quoted.quote(n)));
            sep = ", ";
        }
        if (f.hasVarArgs()) b.append(sep).append("...");
        else if (sep.isEmpty()) b.append("void");
        return b.append(')').toString();
    }

    // ── reading ────────────────────────────────────────────────────────────

    private static final Pattern FIXED = Pattern.compile("(struct|union|enum)\\s+__fixed\\(\\s*(\\w+)\\s*\\)\\s*([^{;]+?)\\s*(?:\\{(.*)\\}\\s*)?;?", Pattern.DOTALL);
    private static final Pattern AT = Pattern.compile("__at\\(\\s*(\\w+)\\s*(?:,\\s*(\\d+)\\s*(?:,\\s*(\\d+)\\s*)?)?\\)\\s*(.*)", Pattern.DOTALL);
    private static final Pattern NAMED = Pattern.compile("(.*[\\s*])([^\\s*\\[\\]]+)\\s*((?:\\[\\d+\\])*)", Pattern.DOTALL);

    /** The type `def` makes, stored (in a transaction); null when it is C
     *  for Ghidra's own parser. */
    public DataType create(String c) throws Exception {
        String def = quoted.hide(c);
        Matcher m = FIXED.matcher(def);
        if (m.matches()) {
            int size = number(m.group(2), def);
            String body = m.group(4);
            CategoryPath at = place(quoted.name(m.group(3)));
            if (m.group(1).equals("enum")) {
                if (body == null) throw Err.badArgs("an enum has its values: enum __fixed(4) NAME { A = 0, … }");
                return enumeration(at, size, body);
            }
            return composite(at, m.group(1).equals("union"), size, body);
        }
        if (def.contains("__fixed")) {
            throw Err.badArgs("cannot read: " + c).hint("one at a time: struct __fixed(0x20) NAME { __at(0x8) int n; };");
        }
        String t = def.replaceFirst(";\\s*$", "");
        if (!t.startsWith("typedef ") || t.contains("{") || t.contains("(*")) return null;
        t = t.substring(8).trim();
        if (t.contains("(")) {
            FunctionDefinitionDataType f = prototype(t);
            return f == null ? null : store(f);
        }
        Declared d = declared(t);
        if (d == null || !known(d)) return null;
        CategoryPath at = place(d.name);
        return store(new TypedefDataType(at.getParent(), at.getName(), d.type, dtm));
    }

    /** `made` in the program, in the place of one of its name. Ghidra calls
     *  a second type of a name `Foo.conflict`, and takes one for the other
     *  as a type comes: this one comes by another name. */
    private DataType store(DataType made) throws InvalidNameException, DuplicateNameException, DataTypeDependencyException {
        String name = made.getName();
        DataType old = dtm.getDataType(made.getCategoryPath(), name);
        made.setName(dtm.getUniqueName(made.getCategoryPath(), "gd"));
        DataType now = dtm.addDataType(made, DataTypeConflictHandler.REPLACE_HANDLER);
        if (old != null) dtm.replaceDataType(old, now, false);
        now.setName(name);
        return now;
    }

    /** Where a type goes: its category and its name. */
    private static CategoryPath place(String name) {
        return name.startsWith("/") ? new CategoryPath(name) : new CategoryPath(CategoryPath.ROOT, name);
    }

    private int number(String s, String in) {
        try {
            return Integer.decode(s);
        } catch (NumberFormatException e) {
            throw Err.badArgs("not a number: " + s + " in " + quoted.shown(in));
        }
    }

    private DataType enumeration(CategoryPath at, int size, String body) throws Exception {
        EnumDataType e = new EnumDataType(at.getParent(), at.getName(), size, dtm);
        Enum old = dtm.getDataType(new DataTypePath(at.getParent(), at.getName())) instanceof Enum o ? o : null;
        for (String v : body.split(",")) {
            if (v.isBlank()) continue;
            String[] nv = v.split("=");
            try {
                String name = quoted.name(nv[0].trim()), n = nv[1].trim();
                e.add(name, n.startsWith("0x") ? Long.parseUnsignedLong(n.substring(2), 16) : Long.parseLong(n), old == null ? null : old.getComment(name));
            } catch (RuntimeException x) {
                throw Err.badArgs("not NAME = VALUE in " + size + " bytes: " + quoted.shown(v.trim()));
            }
        }
        return store(e);
    }

    private DataType composite(CategoryPath at, boolean union, int size, String body) throws Exception {
        DataType old = dtm.getDataType(new DataTypePath(at.getParent(), at.getName()));
        if (body == null && old instanceof Composite) return old;
        Composite made = union ? new UnionDataType(at.getParent(), at.getName(), dtm)
            : new StructureDataType(at.getParent(), at.getName(), size, dtm);
        // Filled where it is: what holds it or points at it stays with it,
        // and it can point at itself.
        Composite c = old instanceof Composite o && (o instanceof Union) == union ? o
            : (Composite) store(made);
        if (body == null) return c;
        // the comments of its members, which C has no place for, stay
        Map<String, String> said = new HashMap<>();
        for (DataTypeComponent m : c.getDefinedComponents()) {
            if (m.getComment() != null) said.put(where(m), m.getComment());
        }
        if (c instanceof Structure s) {
            s.deleteAll();
            // one without a member and a size is else only declared, and
            // takes a byte in what holds it
            s.setPackingEnabled(size == 0 && body.isBlank());
            if (size > 0) s.setLength(size);
        } else {
            for (int i = c.getNumComponents(); i-- > 0; ) c.delete(i);
        }
        int next = 0;
        for (String member : body.split(";")) {
            member = member.trim();
            if (member.isEmpty()) continue;
            Matcher a = AT.matcher(member);
            boolean placed = a.matches();
            String decl = placed ? a.group(4) : member;
            int colon = decl.lastIndexOf(" : ");
            Declared d = declared(colon < 0 ? decl : decl.substring(0, colon));
            if (d == null) throw Err.badArgs("a member needs a type and a name: " + quoted.shown(member));
            if (d.type == null) throw Err.notFound("type not found: " + d.typeText + " (member " + d.name + ")");
            if (!(c instanceof Structure s)) {
                if (colon < 0) c.add(d.type, d.name, null);
                else c.addBitField(d.type, number(decl.substring(colon + 3).trim(), member), d.name, null);
                continue;
            }
            int off = placed ? number(a.group(1), member) : next;
            int len = DataTypeComponent.usesZeroLengthComponent(d.type) ? 0 : placed && a.group(2) != null ? number(a.group(2), member) : d.type.getLength();
            if (placed && a.group(3) != null && colon > 0) {
                s.insertBitFieldAt(off, number(a.group(2), member), number(a.group(3), member), d.type,
                    number(decl.substring(colon + 3).trim(), member), d.name, null);
                continue;
            }
            if (colon >= 0) throw Err.badArgs("a bit field needs its place, __at(OFFSET, BYTES, BIT): " + quoted.shown(member));
            if (len < 0 || off + len > size) {
                throw Err.badArgs(d.name + " ends past the structure's " + Bytes.hex(size) + " bytes: " + quoted.shown(member));
            }
            if (len == 0) s.insertAtOffset(off, d.type, 0, d.name, null);
            else s.replaceAtOffset(off, d.type, len, d.name, null);
            next = off + len;
        }
        for (DataTypeComponent m : c.getDefinedComponents()) {
            String s = said.get(where(m));
            if (s != null) m.setComment(s);
        }
        return c;
    }

    /** A member's place in its structure; in a union, all of whose members
     *  are at one, its name. */
    private static String where(DataTypeComponent m) {
        if (m.getParent() instanceof Union) return m.getFieldName();
        return m.getOffset() + (m.getDataType() instanceof BitFieldDataType b ? ":" + b.getBitOffset() : "");
    }

    /** `TYPE NAME[DIMS]`: the name, and the type (null: none of its name). */
    private record Declared(DataType type, String typeText, String name) {}

    /** `d` has a type; one that Ghidra's own parser can't read either is an
     *  error. */
    private static boolean known(Declared d) {
        if (d.type == null && (d.typeText.contains("`") || d.typeText.contains("/"))) throw Err.notFound("type not found: " + d.typeText);
        return d.type != null;
    }

    private Declared declared(String s) {
        Matcher m = NAMED.matcher(s.trim());
        if (!m.matches()) return null;
        String text = quoted.shown(m.group(1).trim() + m.group(3));
        return new Declared(Resolve.dataType(p, text), text, quoted.name(m.group(2)));
    }

    /** `RET [CONVENTION] NAME(PARAMS)`; null when a type isn't known. */
    public FunctionDefinitionDataType function(String c) throws InvalidInputException, InvalidNameException {
        return prototype(quoted.hide(c));
    }

    private FunctionDefinitionDataType prototype(String s) throws InvalidInputException, InvalidNameException {
        int open = s.indexOf('('), close = s.lastIndexOf(')');
        if (open < 0 || close < open) return null;
        String before = s.substring(0, open).trim(), cc = null;
        for (String c : p.getFunctionManager().getCallingConventionNames()) {
            Matcher m = Pattern.compile("(?<!\\S)" + Pattern.quote(c) + "(?!\\S)").matcher(before);
            if (m.find()) {
                cc = c;
                before = before.substring(0, m.start()) + before.substring(m.end());
                break;
            }
        }
        Declared f = declared(before);
        if (f == null || !known(f)) return null;
        CategoryPath at = place(f.name);
        var def = new FunctionDefinitionDataType(at.getParent(), at.getName(), dtm);
        def.setReturnType(f.type);
        if (cc != null) def.setCallingConvention(cc);
        List<ParameterDefinition> args = new ArrayList<>();
        for (String a : commas(s.substring(open + 1, close))) {
            if (a.equals("void") || a.isEmpty()) continue;
            if (a.equals("...")) {
                def.setVarArgs(true);
                continue;
            }
            DataType bare = Resolve.dataType(p, quoted.shown(a));
            Declared d = bare != null ? new Declared(bare, a, null) : declared(a);
            if (d == null || !known(d)) return null;
            args.add(new ParameterDefinitionImpl(d.name, d.type, null));
        }
        def.setArguments(args.toArray(ParameterDefinition[]::new));
        return def;
    }

    /** `s` at its commas outside brackets. */
    private static List<String> commas(String s) {
        List<String> out = new ArrayList<>();
        int depth = 0, from = 0;
        for (int i = 0; i <= s.length(); i++) {
            char c = i < s.length() ? s.charAt(i) : ',';
            if (c == '<' || c == '(') depth++;
            if (c == '>' || c == ')') depth--;
            if (c == ',' && (depth == 0 || i == s.length())) {
                out.add(s.substring(from, i).trim());
                from = i + 1;
            }
        }
        return out;
    }
}
