package bridge.cxx;

import java.util.*;

/** Itanium mangled names of methods and vtables, read only as far as
 *  arm64e's discriminators need: a method's class, its own name, and the
 *  same method's name in another class. */
public final class Mangled {
    private Mangled() {}

    /** A method's mangled name around its class: `_ZN` and qualifiers
     *  (`head`), the class's nested-name components (`cls`), and the
     *  method's own name, `E` and the parameters (`rest`). */
    record Method(String head, String cls, String rest) {
        String name() {
            return head + cls + rest;
        }

        /** The method's own name component (`12bootFirmware`, `D1`). */
        String own() {
            int e = component(rest, 0);
            return e < 0 ? rest : rest.substring(0, e);
        }

        /** The same method's name in class `cls` (nested-name components);
         *  null for a form not read here (Substitutions). */
        String renamed(String cls) {
            return Substitutions.renamed(this, cls);
        }
    }

    /** `mangled` (a Mach-O symbol's extra `_` allowed) as a method's name,
     *  or null: not `_ZN…`, no class, or a form not read here. */
    static Method method(String mangled) {
        String s = itanium(mangled);
        if (s == null || !s.startsWith("_ZN")) return null;
        int i = 3;
        while (i < s.length() && "rVKRO".indexOf(s.charAt(i)) >= 0) i++;
        int head = i, last = -1;
        while (i < s.length() && s.charAt(i) != 'E') {
            last = i;
            i = component(s, i);
            if (i < 0) return null;
        }
        if (i >= s.length() || last <= head) return null;
        return new Method(s.substring(0, head), s.substring(head, last), s.substring(last));
    }

    /** The class a vtable symbol names, as nested-name components
     *  (`11AGXFirmware` for `_ZTV11AGXFirmware`, `3foo3Bar` for
     *  `_ZTVN3foo3BarE`), or null. */
    public static String vtableClass(String mangled) {
        String s = itanium(mangled);
        if (s == null || !s.startsWith("_ZTV")) return null;
        String t = s.substring(4);
        if (t.startsWith("N") && t.endsWith("E")) t = t.substring(1, t.length() - 1);
        for (int i = 0; i < t.length(); ) {
            i = component(t, i);
            if (i < 0) return null;
        }
        return t.isEmpty() ? null : t;
    }

    /** `mangled` without a Mach-O symbol's extra `_` or a clone's suffix
     *  (`.3365`, `.cold.1`). */
    public static String itanium(String mangled) {
        if (mangled == null) return null;
        String s = mangled.startsWith("__Z") ? mangled.substring(1) : mangled;
        int dot = s.indexOf('.');
        return dot < 0 ? s : s.substring(0, dot);
    }

    /** Past the nested-name component at `i`: a source name (`11AGXFirmware`)
     *  with any template arguments, a constructor or destructor (`C1`,
     *  `D0`) or an operator (`eq`); -1 for anything else. */
    private static int component(String s, int i) {
        if (i >= s.length()) return -1;
        char c = s.charAt(i);
        int j;
        if (Character.isDigit(c)) {
            j = sourceName(s, i);
        } else if ((c == 'C' || c == 'D') && i + 1 < s.length() && Character.isDigit(s.charAt(i + 1))) {
            j = i + 2;
        } else if (Character.isLowerCase(c) && i + 1 < s.length() && Character.isLowerCase(s.charAt(i + 1)) && !s.startsWith("cv", i)) {
            j = i + 2;
        } else {
            return -1;
        }
        return j >= 0 && j < s.length() && s.charAt(j) == 'I' ? templateArgs(s, j) : j;
    }

    private static int sourceName(String s, int i) {
        int j = i;
        while (j < s.length() && Character.isDigit(s.charAt(j))) j++;
        if (j - i > 9) return -1; // no name is that long
        int len = Integer.parseInt(s.substring(i, j));
        return j + len <= s.length() ? j + len : -1;
    }

    /** Past the template arguments `I…E` at `i`, or -1. */
    private static int templateArgs(String s, int i) {
        int depth = 0;
        while (i < s.length()) {
            char c = s.charAt(i);
            if (Character.isDigit(c)) {
                i = sourceName(s, i);
                if (i < 0) return -1;
                continue;
            }
            switch (c) {
                case 'I', 'N', 'X', 'J', 'F' -> depth++;
                case 'A' -> { // an array: its bound is no name's length
                    while (i + 1 < s.length() && Character.isDigit(s.charAt(i + 1))) i++;
                }
                case 'E' -> {
                    if (--depth == 0) return i + 1;
                }
                case 'L' -> { // a literal: L, its type, its digits, E
                    int j = i + 1;
                    if (j < s.length() && s.charAt(j) == '_') return -1;
                    j += j < s.length() && s.charAt(j) == 'D' ? 2 : 1;
                    while (j < s.length() && (Character.isDigit(s.charAt(j)) || s.charAt(j) == 'n')) j++;
                    if (j >= s.length() || s.charAt(j) != 'E') return -1;
                    i = j;
                }
                case 'S', 'T' -> { // a substitution or template parameter: S_, S3_, T_, or St
                    int j = i + 1;
                    if (c == 'S' && j < s.length() && Character.isLowerCase(s.charAt(j))) {
                        i = j;
                    } else {
                        while (j < s.length() && s.charAt(j) != '_') j++;
                        if (j >= s.length()) return -1;
                        i = j;
                    }
                }
                case 'D' -> i++; // Dn, Dp, Ds…: two letters
                default -> {}
            }
            i++;
        }
        return -1;
    }
}
