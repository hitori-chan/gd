package bridge.program;

import java.util.*;

import ghidra.program.model.data.DataType;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Program;
import ghidra.program.model.symbol.Symbol;

/** What a name that matched nothing may have meant, for the error: names a
 *  few edits away ("chek_serial" → check_serial). Error paths only. */
public final class Suggest {
    private Suggest() {}

    static final int MAX = 5;

    /** A hint naming functions close to `typo`, or holding it; "" if none. */
    static String functions(Program p, String typo) {
        List<String> names = new ArrayList<>();
        for (Function f : p.getFunctionManager().getFunctions(true)) {
            if (!Prog.inExternalBlock(f)) names.add(Names.qn(f));
        }
        List<String> out = close(names, typo);
        // Part of a name: the names holding it.
        String q = typo.toLowerCase(Locale.ROOT);
        for (String n : names) {
            if (out.size() >= MAX) break;
            if (!out.contains(n) && n.toLowerCase(Locale.ROOT).contains(q)) out.add(n);
        }
        return hint(out);
    }

    /** As functions, over symbol names. */
    public static String symbols(Program p, String typo) {
        List<String> names = new ArrayList<>();
        for (Symbol s : p.getSymbolTable().getSymbolIterator()) names.add(Names.qn(s));
        return hint(close(names, typo));
    }

    /** As functions, over type names (with their paths). */
    static String types(Program p, String typo) {
        Map<String, String> paths = new LinkedHashMap<>();
        for (Iterator<DataType> it = p.getDataTypeManager().getAllDataTypes(); it.hasNext(); ) {
            DataType dt = it.next();
            paths.putIfAbsent(dt.getName(), dt.getPathName());
        }
        List<String> out = new ArrayList<>();
        for (String n : close(paths.keySet(), typo)) out.add(paths.get(n));
        return hint(out);
    }

    /** "did you mean: a, b?" for an error's hint, or "" (no hint). */
    public static String hint(List<String> names) {
        return names.isEmpty() ? "" : "did you mean: " + String.join(", ", names) + "?";
    }

    /** Up to MAX of `names` within a few edits of `typo` (case-insensitive),
     *  closest first. */
    public static List<String> close(Iterable<String> names, String typo) {
        String q = typo.toLowerCase(Locale.ROOT);
        int limit = Math.max(2, q.length() / 4);
        TreeMap<Integer, Set<String>> byDistance = new TreeMap<>();
        for (String n : names) {
            if (Math.abs(n.length() - q.length()) > limit) continue;
            int d = distance(n.toLowerCase(Locale.ROOT), q, limit);
            if (d <= limit) byDistance.computeIfAbsent(d, k -> new LinkedHashSet<>()).add(n);
        }
        List<String> out = new ArrayList<>();
        for (Set<String> s : byDistance.values()) {
            for (String n : s) if (out.size() < MAX) out.add(n);
        }
        return out;
    }

    /** Edit distance where swapping two neighbours is one edit (optimal
     *  string alignment); past `limit`, just limit + 1. */
    public static int distance(String a, String b, int limit) {
        int[] before = new int[b.length() + 1], prev = new int[b.length() + 1], cur = new int[b.length() + 1];
        for (int j = 0; j <= b.length(); j++) prev[j] = j;
        for (int i = 1; i <= a.length(); i++) {
            cur[0] = i;
            int best = i;
            for (int j = 1; j <= b.length(); j++) {
                int sub = prev[j - 1] + (a.charAt(i - 1) == b.charAt(j - 1) ? 0 : 1);
                cur[j] = Math.min(sub, Math.min(cur[j - 1], prev[j]) + 1);
                if (i > 1 && j > 1 && a.charAt(i - 1) == b.charAt(j - 2) && a.charAt(i - 2) == b.charAt(j - 1)) {
                    cur[j] = Math.min(cur[j], before[j - 2] + 1);
                }
                best = Math.min(best, cur[j]);
            }
            if (best > limit) return limit + 1;
            int[] t = before;
            before = prev;
            prev = cur;
            cur = t;
        }
        return prev[b.length()];
    }
}
