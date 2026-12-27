package bridge.cmd;

import java.util.*;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import com.google.gson.JsonArray;
import com.google.gson.JsonObject;

import bridge.Err;
import bridge.Json;
import bridge.Registry;
import bridge.Req;
import bridge.code.Declared;
import bridge.code.Decompiler;
import bridge.code.Unreached;
import bridge.objc.Messages;
import bridge.program.Bytes;
import bridge.program.Names;
import bridge.program.Prog;
import bridge.recover.Outlined;

import ghidra.app.decompiler.ClangCaseToken;
import ghidra.app.decompiler.ClangLine;
import ghidra.app.decompiler.ClangToken;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.decompiler.component.DecompilerUtils;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.pcode.JumpTable;

/** Decompilation: a function's C, its lines' addresses. */
public final class DecompileCmds {
    private DecompileCmds() {}

    public static void register(Registry r) {
        r.prog("decompile", "Decompile a function to C", DecompileCmds::decompile);
        r.prog("decompile_multi", "Decompile several functions", DecompileCmds::decompileMulti);
    }

    /** Decompile with the program's own decompiler process; a function
     *  unchanged since its last decompilation is not decompiled again. */
    public static DecompileResults decompile(Req r, Function f, int timeoutSecs) {
        return r.programs.decompile(r.p, f, timeoutSecs, r.m);
    }

    public static boolean completed(DecompileResults dr) {
        return dr != null && dr.decompileCompleted();
    }

    /** The C of a completed decompilation: constants are hex (the
     *  decompiler is set to it), except 0x0..0x9, printed as the digit (the
     *  same value in either base). Objective-C's messages are written as
     *  such (Messages), calls the decompiler left out are named (Unreached),
     *  and variables have their comments (Declared). */
    public static String c(DecompileResults dr) {
        List<ClangLine> lines = dr.getCCodeMarkup() == null ? List.of() : DecompilerUtils.toLines(dr.getCCodeMarkup());
        Messages messages = Messages.of(dr, lines);
        if (!messages.any()) return whole(dr, lines, dr.getDecompiledFunction().getC());
        StringBuilder sb = new StringBuilder();
        for (ClangLine ln : lines) {
            int start = sb.length();
            sb.append(ln.getIndentString());
            for (ClangToken t : ln.getAllTokens()) sb.append(messages.c(t));
            while (sb.length() > start && sb.charAt(sb.length() - 1) == ' ') sb.setLength(sb.length() - 1);
            sb.append('\n');
        }
        return whole(dr, lines, sb.toString());
    }

    /** That a function is in place (Outlined): a line each, two or three
     *  where its name is long. */
    private static final Pattern IN_PLACE;
    static {
        String any = "(?:(?!\\*/)[\\s\\S])*?";
        IN_PLACE = Pattern.compile("(?m)^/\\* WARNING: (?:Inlined\\s+function:|Function:\\s" + any
            + "\\sreplaced\\s+with\\s+injection:\\s+outlined_)" + any + "\\*/\n");
    }

    private static String whole(DecompileResults dr, List<ClangLine> lines, String c) {
        return Declared.noted(dr, lines, Unreached.named(dr, unsaid(plainDigits(c))));
    }

    /** Without those lines; as many empty ones before the C, which `dec`
     *  leaves out: the others stay on theirs, by which they have addresses. */
    private static String unsaid(String c) {
        Matcher m = IN_PLACE.matcher(c);
        long n = m.results().flatMapToInt(r -> r.group().chars()).filter(ch -> ch == '\n').count();
        return n == 0 ? c : "\n".repeat((int) n) + m.replaceAll("");
    }

    /** `0x0`..`0x9` (with any U/L suffix) as their digit, outside string
     *  and character literals and comments. */
    public static String plainDigits(String c) {
        StringBuilder sb = new StringBuilder(c.length());
        int n = c.length();
        for (int i = 0; i < n; ) {
            char ch = c.charAt(i);
            int skip = -1;
            if (ch == '"' || ch == '\'') {
                int j = i + 1;
                while (j < n && c.charAt(j) != ch && c.charAt(j) != '\n') j += c.charAt(j) == '\\' ? 2 : 1;
                skip = Math.min(n, j + 1);
            } else if (ch == '/' && i + 1 < n && c.charAt(i + 1) == '/') {
                int j = c.indexOf('\n', i);
                skip = j < 0 ? n : j;
            } else if (ch == '/' && i + 1 < n && c.charAt(i + 1) == '*') {
                int j = c.indexOf("*/", i + 2);
                skip = j < 0 ? n : j + 2;
            }
            if (skip >= 0) {
                sb.append(c, i, skip);
                i = skip;
            } else if (ch == '0' && i + 2 < n && c.charAt(i + 1) == 'x' && Character.isDigit(c.charAt(i + 2))
                    && (i == 0 || !identChar(c.charAt(i - 1))) && numberEnds(c, i + 3)) {
                sb.append(c.charAt(i + 2));
                i += 3;
            } else {
                sb.append(ch);
                i++;
            }
        }
        return sb.toString();
    }

    private static boolean identChar(char ch) {
        return Character.isLetterOrDigit(ch) || ch == '_' || ch == '.';
    }

    /** Whether a number ends at `at`, past any U/L suffix. */
    private static boolean numberEnds(String c, int at) {
        while (at < c.length() && "uUlL".indexOf(c.charAt(at)) >= 0) at++;
        return at >= c.length() || !identChar(c.charAt(at));
    }

    private static JsonObject decompile(Req r) {
        Function f = r.function("target");
        String noCode = Prog.noCode(f);
        if (noCode != null) throw Err.badArgs(noCode);
        DecompileResults dr = decompile(r, f, r.integer("timeout_secs", 60));
        if (!completed(dr)) {
            throw Err.internal("decompile failed for " + Names.qn(f)
                + (dr != null && dr.getErrorMessage() != null ? ": " + dr.getErrorMessage() : ""));
        }
        JsonObject d = data(f, dr, false);
        lines(r, dr, d, r.opt("at") != null ? r.addr("at") : null);
        apart(r, dr);
        return d;
    }

    private static void apart(Req r, DecompileResults dr) {
        String lacks = Unreached.apart(dr);
        if (lacks != null) r.notes.add(lacks);
        String part = Outlined.note(dr.getFunction());
        if (part != null) r.notes.add(part);
        if (Decompiler.second(dr)) r.second.add(Names.qn(dr.getFunction()));
    }

    private static JsonObject decompileMulti(Req r) throws Exception {
        String[] targets = r.strs("targets");
        if (targets == null || targets.length == 0) throw Err.badArgs("targets required");
        Address at = r.opt("at") != null ? r.addr("at") : null;
        JsonArray rows = new JsonArray();
        for (String t : targets) {
            r.checkCancelled();
            Function f;
            try {
                f = r.functionOf(t);
            } catch (Err e) {
                rows.add(e.row("name", t));
                continue;
            }
            if (Prog.noCode(f) != null) {
                rows.add(Json.obj("name", Names.qn(f), "address", f.getEntryPoint(), "error", Prog.noCode(f)));
                continue;
            }
            DecompileResults dr = decompile(r, f, r.integer("timeout_secs", 60));
            JsonObject row = completed(dr) ? data(f, dr, true) : null;
            if (row != null) {
                lines(r, dr, row, at);
                apart(r, dr);
            }
            rows.add(row != null ? row
                : Json.obj("name", Names.qn(f), "address", f.getEntryPoint(), "error",
                    dr != null && dr.getErrorMessage() != null ? dr.getErrorMessage() : "decompile failed"));
        }
        return Json.rows(rows);
    }

    /** `line_addrs`: each line's instruction addresses; `cases`: the line
     *  (1-based) and value of each case label, which may print an enum's
     *  member; `at`: the line of the statement holding it (`at_line`,
     *  1-based), else none. */
    private static void lines(Req r, DecompileResults dr, JsonObject d, Address at) {
        if (r.bool("cases", false)) d.add("cases", caseLabels(dr));
        if (!r.bool("line_addrs", false) && at == null) return;
        List<TreeSet<Address>> per = lineAddrs(dr);
        if (r.bool("line_addrs", false)) {
            JsonArray out = new JsonArray();
            for (TreeSet<Address> line : per) {
                JsonArray row = new JsonArray();
                for (Address a : line) row.add(a.toString());
                out.add(row);
            }
            d.add("line_addrs", out);
        }
        if (at == null) return;
        // The line whose instructions span ADDR; else the nearest one (an
        // instruction the decompiler folded away, as an argument's set-up
        // into its call), the one before it on a tie.
        int best = -1;
        long bestGap = Long.MAX_VALUE;
        for (int i = 0; i < per.size(); i++) {
            TreeSet<Address> line = per.get(i);
            if (line.isEmpty() || !line.first().getAddressSpace().equals(at.getAddressSpace())) continue;
            long gap = at.compareTo(line.first()) < 0 ? line.first().subtract(at)
                : at.compareTo(line.last()) > 0 ? at.subtract(line.last()) : 0;
            if (gap < bestGap || (gap == bestGap && at.compareTo(line.last()) > 0)) {
                best = i;
                bestGap = gap;
            }
        }
        if (best >= 0) d.addProperty("at_line", best + 1);
    }

    /** The table's entry for what no other has. */
    private static final int NO_CASE = 0xbad1abe1;

    /** [line, value] of each case label; of a `default`, those its switch's
     *  table sends there, which the C has no labels for. */
    private static JsonArray caseLabels(DecompileResults dr) {
        JsonArray out = new JsonArray();
        Map<Address, Set<Integer>> left = new HashMap<>(); // a switch → its table's values with no label
        for (JumpTable t : dr.getHighFunction().getJumpTables()) {
            left.put(t.getSwitchAddress(), new TreeSet<>(Arrays.asList(t.getLabelValues())));
        }
        Map<ClangLine, Address> rest = new LinkedHashMap<>(); // a default's line → its switch
        for (ClangLine line : DecompilerUtils.toLines(dr.getCCodeMarkup())) {
            for (ClangToken t : line.getAllTokens()) {
                if (!(t instanceof ClangCaseToken c)) continue;
                Address at = c.getSwitchOp() == null ? null : c.getSwitchOp().getSeqnum().getTarget();
                if (c.getText().equals("default")) {
                    rest.put(line, at);
                    continue;
                }
                out.add(label(line, Bytes.hex(c.getValue())));
                if (left.containsKey(at)) left.get(at).remove((int) c.getValue());
            }
        }
        for (Map.Entry<ClangLine, Address> e : rest.entrySet()) {
            for (int v : left.getOrDefault(e.getValue(), Set.of())) if (v != NO_CASE) out.add(label(e.getKey(), Bytes.hex(v & 0xffffffffL)));
        }
        return out;
    }

    private static JsonArray label(ClangLine line, String value) {
        JsonArray label = new JsonArray();
        label.add(line.getLineNumber());
        label.add(value);
        return label;
    }

    private static JsonObject data(Function f, DecompileResults dr, boolean compact) {
        JsonObject r = Json.obj("name", Names.qn(f), "address", f.getEntryPoint(), "size", Prog.bodySize(f.getBody()));
        if (!compact) {
            try { r.addProperty("signature", plainDigits(dr.getDecompiledFunction().getSignature())); } catch (Exception ignored) {}
        }
        r.addProperty("code", c(dr));
        return r;
    }

    /** Per line of the C (as `code` has them), the addresses of the
     *  instructions it comes from; none for a line from none (a
     *  declaration, a brace). */
    private static List<TreeSet<Address>> lineAddrs(DecompileResults dr) {
        List<TreeSet<Address>> out = new ArrayList<>();
        List<ClangLine> lines;
        try {
            lines = DecompilerUtils.toLines(dr.getCCodeMarkup());
        } catch (Exception e) {
            return out;
        }
        for (ClangLine ln : lines) {
            while (out.size() < ln.getLineNumber() - 1) out.add(new TreeSet<>());
            TreeSet<Address> at = new TreeSet<>();
            for (ClangToken t : ln.getAllTokens()) {
                Address a = t.getMinAddress();
                if (a != null) at.add(a);
            }
            out.add(at);
        }
        return out;
    }
}
