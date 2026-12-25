package bridge.objc;

import java.util.ArrayList;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import ghidra.program.model.listing.Program;

/** The compiler's type encodings (`@encode`) as C has the types: a
 *  variable's (`@"NSString"`), a method's (`v20@0:8i16`, the result and
 *  each argument with its offset). */
final class TypeCode {
    private static final Pattern OBJECT = Pattern.compile("@\"([\\w$.]+)(?:<.*>)?\"");

    private final String s;
    /** A `long` is as wide as a `long long`, and both are `q`. */
    private final boolean wide;
    private int i;

    private TypeCode(Program p, String s) {
        this.s = s;
        wide = p.getDefaultPointerSize() == 8;
    }

    /** The class an object is declared of; null for any other type, and for
     *  an object of any class (`@`, `@"<Protocol>"`). */
    static String className(String type) {
        Matcher m = type == null ? null : OBJECT.matcher(type);
        return m != null && m.matches() ? m.group(1) : null;
    }

    /** A type as C writes it: `NSString *`, `unsigned int`. */
    static String c(Program p, String type) {
        return type == null || type.isEmpty() ? null : new TypeCode(p, type).next(0);
    }

    /** A method's declaration without its arguments' names: `- (void)copy:
     *  (id)to:(int)`; null without its types. */
    static String declaration(Program p, Metadata.Method m) {
        List<String> types = new ArrayList<>();
        TypeCode t = new TypeCode(p, m.types() == null ? "" : m.types());
        while (t.i < t.s.length()) {
            types.add(t.next(0));
            while (t.i < t.s.length() && "+-0123456789".indexOf(t.s.charAt(t.i)) >= 0) t.i++;
        }
        if (types.isEmpty()) return null;
        StringBuilder out = new StringBuilder(m.meta() ? "+ (" : "- (").append(types.get(0)).append(')');
        String[] parts = m.selector().split("(?<=:)");
        for (int k = 0; k < parts.length; k++) {
            if (k > 0) out.append(' ');
            out.append(parts[k]);
            // after the result, self and the selector
            if (parts[k].endsWith(":")) out.append('(').append(k + 3 < types.size() ? types.get(k + 3) : "?").append(')');
        }
        return out.toString();
    }

    /** The type at `i`, past it. */
    private String next(int depth) {
        if (i >= s.length() || depth > 32) {
            i = s.length();
            return "?";
        }
        char c = s.charAt(i++);
        return switch (c) {
            case 'r' -> "const " + next(depth + 1);
            case 'n', 'N', 'o', 'O', 'R', 'V', 'A', 'j' -> next(depth + 1); // in, inout, out, …
            case 'c' -> "char";
            case 'i' -> "int";
            case 's' -> "short";
            case 'l' -> "long";
            case 'q' -> wide ? "long" : "long long";
            case 't' -> "__int128";
            case 'C' -> "unsigned char";
            case 'I' -> "unsigned int";
            case 'S' -> "unsigned short";
            case 'L' -> "unsigned long";
            case 'Q' -> wide ? "unsigned long" : "unsigned long long";
            case 'T' -> "unsigned __int128";
            case 'f' -> "float";
            case 'd' -> "double";
            case 'D' -> "long double";
            case 'B' -> "bool";
            case 'v' -> "void";
            case '*' -> "char *";
            case '#' -> "Class";
            case ':' -> "SEL";
            case '?' -> "void"; // a function's: only behind a pointer
            case '@' -> object();
            case '^' -> pointer(next(depth + 1));
            case 'b' -> "int:" + digits();
            case '[' -> {
                String n = digits(), of = next(depth + 1);
                if (i < s.length() && s.charAt(i) == ']') i++;
                yield of + "[" + n + "]";
            }
            case '{' -> "struct " + tag('{', '}');
            case '(' -> "union " + tag('(', ')');
            default -> "?";
        };
    }

    private static String pointer(String to) {
        return to + (to.endsWith("*") ? "*" : " *");
    }

    private String digits() {
        int from = i;
        while (i < s.length() && Character.isDigit(s.charAt(i))) i++;
        return s.substring(from, i);
    }

    /** `@`, `@?` (a block), `@"NSString"`, `@"<Protocol>"`. */
    private String object() {
        if (i < s.length() && s.charAt(i) == '?') {
            i++;
            if (i < s.length() && s.charAt(i) == '<') skip('<', '>');
            return "block";
        }
        int end = i < s.length() && s.charAt(i) == '"' ? s.indexOf('"', i + 1) : -1;
        if (end < 0) return "id";
        String name = s.substring(i + 1, end);
        i = end + 1;
        return name.startsWith("<") ? "id" + name : name + " *";
    }

    /** The name of `{name=members}`, past its end. */
    private String tag(char open, char close) {
        int from = i;
        while (i < s.length() && s.charAt(i) != '=' && s.charAt(i) != close) i++;
        String name = s.substring(from, i);
        i--;
        while (++i < s.length() && s.charAt(i) != close) {
            if (s.charAt(i) == open) {
                skip(open, close);
                i--;
            }
        }
        i = Math.min(i + 1, s.length());
        return name.isEmpty() ? "?" : name;
    }

    /** Past the brackets opening at `i`, those within them too. */
    private void skip(char open, char close) {
        int depth = 0;
        for (; i < s.length(); i++) {
            if (s.charAt(i) == open) depth++;
            else if (s.charAt(i) == close && --depth == 0) {
                i++;
                return;
            }
        }
    }
}
