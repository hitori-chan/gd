package bridge.work;

import java.util.*;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import bridge.Err;
import bridge.program.Bytes;
import bridge.program.Resolve;

import ghidra.program.model.data.*;
import ghidra.program.model.data.Enum;
import ghidra.program.model.lang.CompilerSpec;
import ghidra.program.model.listing.FunctionSignature;
import ghidra.program.model.listing.Program;
import ghidra.util.InvalidNameException;
import ghidra.util.exception.InvalidInputException;

/** Types as C that says all of them, for `type create` to make the same
 *  type of in another program. `__fixed(SIZE)` and `__at(OFFSET)`, IDA's,
 *  give what C leaves to the compiler, and a type outside the root category
 *  goes by its path (`/Demangler/IOService *`). */
public final class TypeC {
    private final Program p;
    private final DataTypeManager dtm;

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
    static boolean pointer(DataType t) {
        while (t instanceof Array a) t = a.getDataType();
        return t instanceof Pointer;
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
        return path(t);
    }

    private static String path(DataType t) {
        return t instanceof BuiltInDataType || t.getCategoryPath().isRoot() ? t.getName() : t.getPathName();
    }

    /** `struct __fixed(0x88) Drv;`: one of that size, unless there is one. */
    static String declaration(Composite c) {
        return head(c) + ";";
    }

    private static String head(Composite c) {
        return (c instanceof Union ? "union" : "struct") + " __fixed(" + Bytes.hex(c.isNotYetDefined() ? 0 : c.getLength()) + ") " + path(c);
    }

    static String definition(DataType dt) {
        StringBuilder b = new StringBuilder();
        switch (dt) {
            case Composite c -> {
                b.append(head(c)).append(" {");
                for (DataTypeComponent m : c.getDefinedComponents()) {
                    String name = m.getFieldName() != null ? m.getFieldName() : m.getDefaultFieldName();
                    DataType t = m.getDataType();
                    BitFieldDataType bits = t instanceof BitFieldDataType x ? x : null;
                    b.append(' ');
                    if (c instanceof Structure) {
                        b.append("__at(").append(Bytes.hex(m.getOffset()));
                        if (bits != null) b.append(", ").append(m.getLength()).append(", ").append(bits.getBitOffset());
                        b.append(") ");
                    }
                    b.append(declare(bits != null ? bits.getBaseDataType() : t, name));
                    if (bits != null) b.append(" : ").append(bits.getDeclaredBitSize());
                    b.append(';');
                }
                b.append(" };");
            }
            case Enum e -> {
                b.append("enum __fixed(").append(e.getLength()).append(") ").append(path(e)).append(" {");
                String sep = " ";
                for (String n : e.getNames()) {
                    b.append(sep).append(n).append(" = ").append(Bytes.hex(e.getValue(n)));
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

    /** `int __stdcall NAME(char *s, ...)`. */
    static String prototype(FunctionSignature f, String name) {
        StringBuilder b = new StringBuilder(word(f.getReturnType())).append(' ');
        String cc = f.getCallingConventionName();
        if (cc != null && !cc.isEmpty() && !cc.equals(CompilerSpec.CALLING_CONVENTION_unknown)) b.append(cc).append(' ');
        b.append(name).append('(');
        String sep = "";
        for (ParameterDefinition a : f.getArguments()) {
            String n = a.getName();
            b.append(sep).append(n == null || n.isEmpty() ? word(a.getDataType()) : declare(a.getDataType(), n));
            sep = ", ";
        }
        if (f.hasVarArgs()) b.append(sep).append("...");
        else if (sep.isEmpty()) b.append("void");
        return b.append(')').toString();
    }

    // ── reading ────────────────────────────────────────────────────────────

    private static final Pattern FIXED = Pattern.compile("(struct|union|enum)\\s+__fixed\\(\\s*(\\w+)\\s*\\)\\s*([^{;]+?)\\s*(?:\\{(.*)\\}\\s*)?;?", Pattern.DOTALL);
    private static final Pattern AT = Pattern.compile("__at\\(\\s*(\\w+)\\s*(?:,\\s*(\\d+)\\s*,\\s*(\\d+)\\s*)?\\)\\s*(.*)", Pattern.DOTALL);
    private static final Pattern NAMED = Pattern.compile("(.*[\\s*])([^\\s*\\[\\]]+)\\s*((?:\\[\\d+\\])*)", Pattern.DOTALL);

    /** The type `def` makes, stored (in a transaction); null when it is C
     *  for Ghidra's own parser. */
    public DataType create(String def) throws Exception {
        Matcher m = FIXED.matcher(def);
        if (m.matches()) {
            int size = number(m.group(2), def);
            String body = m.group(4);
            CategoryPath at = place(m.group(3));
            if (m.group(1).equals("enum")) {
                if (body == null) throw Err.badArgs("an enum has its values: enum __fixed(4) NAME { A = 0, … }");
                return enumeration(at, size, body);
            }
            return composite(at, m.group(1).equals("union"), size, body);
        }
        if (def.contains("__fixed")) {
            throw Err.badArgs("cannot read: " + def).hint("one at a time: struct __fixed(0x20) NAME { __at(0x8) int n; };");
        }
        String t = def.replaceFirst(";\\s*$", "");
        if (!t.startsWith("typedef ") || t.contains("{") || t.contains("(*")) return null;
        t = t.substring(8).trim();
        if (t.contains("(")) {
            FunctionDefinitionDataType f = function(t);
            return f == null ? null : dtm.addDataType(f, DataTypeConflictHandler.REPLACE_HANDLER);
        }
        Declared d = declared(t);
        if (d == null || d.type == null) return null;
        CategoryPath at = place(d.name);
        return dtm.addDataType(new TypedefDataType(at.getParent(), at.getName(), d.type, dtm), DataTypeConflictHandler.REPLACE_HANDLER);
    }

    /** Where a type goes: its category and its name. */
    private static CategoryPath place(String name) {
        return name.startsWith("/") ? new CategoryPath(name) : new CategoryPath(CategoryPath.ROOT, name);
    }

    private static int number(String s, String in) {
        try {
            return Integer.decode(s);
        } catch (NumberFormatException e) {
            throw Err.badArgs("not a number: " + s + " in " + in);
        }
    }

    private DataType enumeration(CategoryPath at, int size, String body) {
        EnumDataType e = new EnumDataType(at.getParent(), at.getName(), size, dtm);
        for (String v : body.split(",")) {
            if (v.isBlank()) continue;
            String[] nv = v.split("=");
            try {
                String n = nv[1].trim();
                e.add(nv[0].trim(), n.startsWith("0x") ? Long.parseUnsignedLong(n.substring(2), 16) : Long.parseLong(n));
            } catch (RuntimeException x) {
                throw Err.badArgs("not NAME = VALUE in " + size + " bytes: " + v.trim());
            }
        }
        return dtm.addDataType(e, DataTypeConflictHandler.REPLACE_HANDLER);
    }

    private DataType composite(CategoryPath at, boolean union, int size, String body) throws Exception {
        DataType old = dtm.getDataType(new DataTypePath(at.getParent(), at.getName()));
        if (body == null && old instanceof Composite) return old;
        Composite made = union ? new UnionDataType(at.getParent(), at.getName(), dtm)
            : new StructureDataType(at.getParent(), at.getName(), size, dtm);
        // Filled where it is: what holds it or points at it stays with it,
        // and it can point at itself.
        Composite c = old instanceof Composite o && (o instanceof Union) == union ? o
            : (Composite) dtm.addDataType(made, DataTypeConflictHandler.REPLACE_HANDLER);
        if (body == null) return c;
        if (c instanceof Structure s) {
            s.deleteAll();
            s.setPackingEnabled(false);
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
            if (d == null) throw Err.badArgs("a member needs a type and a name: " + member);
            if (d.type == null) throw Err.notFound("type not found: " + d.typeText + " (member " + d.name + ")");
            if (!(c instanceof Structure s)) {
                if (colon < 0) c.add(d.type, d.name, null);
                else c.addBitField(d.type, number(decl.substring(colon + 3).trim(), member), d.name, null);
                continue;
            }
            int off = placed ? number(a.group(1), member) : next;
            int len = d.type.getLength();
            if (placed && a.group(2) != null && colon > 0) {
                s.insertBitFieldAt(off, number(a.group(2), member), number(a.group(3), member), d.type,
                    number(decl.substring(colon + 3).trim(), member), d.name, null);
                continue;
            }
            if (colon >= 0) throw Err.badArgs("a bit field needs its place, __at(OFFSET, BYTES, BIT): " + member);
            if (len < 0 || off + len > size) {
                throw Err.badArgs(d.name + " ends past the structure's " + Bytes.hex(size) + " bytes: " + member);
            }
            if (len == 0) s.insertAtOffset(off, d.type, 0, d.name, null);
            else s.replaceAtOffset(off, d.type, len, d.name, null);
            next = off + len;
        }
        return c;
    }

    /** `TYPE NAME[DIMS]`: the name, and the type (null: none of its name). */
    private record Declared(DataType type, String typeText, String name) {}

    private Declared declared(String s) {
        Matcher m = NAMED.matcher(s.trim());
        if (!m.matches()) return null;
        String text = m.group(1).trim() + m.group(3);
        return new Declared(Resolve.dataType(p, text), text, m.group(2));
    }

    /** `RET [CONVENTION] NAME(PARAMS)`; null when a type isn't known. */
    public FunctionDefinitionDataType function(String s) throws InvalidInputException, InvalidNameException {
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
        if (f == null || f.type == null) return null;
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
            DataType bare = Resolve.dataType(p, a);
            Declared d = bare != null ? new Declared(bare, a, null) : declared(a);
            if (d == null || d.type == null) return null;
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
