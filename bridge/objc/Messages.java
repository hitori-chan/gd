package bridge.objc;

import java.util.*;

import bridge.code.Markup;

import ghidra.app.decompiler.ClangCommentToken;
import ghidra.app.decompiler.ClangFieldToken;
import ghidra.app.decompiler.ClangFuncNameToken;
import ghidra.app.decompiler.ClangLabelToken;
import ghidra.app.decompiler.ClangLine;
import ghidra.app.decompiler.ClangToken;
import ghidra.app.decompiler.ClangTypeToken;
import ghidra.app.decompiler.ClangVariableToken;
import ghidra.app.decompiler.DecompileResults;
import ghidra.program.model.address.Address;
import ghidra.program.model.data.DataType;
import ghidra.program.model.data.Pointer;
import ghidra.program.model.lang.Register;
import ghidra.program.model.listing.Program;
import ghidra.program.model.pcode.HighSymbol;
import ghidra.program.model.pcode.LocalSymbolMap;
import ghidra.program.model.pcode.PcodeOp;
import ghidra.program.model.pcode.Varnode;
import ghidra.program.model.symbol.IllegalCharCppTransformer;
import ghidra.program.model.symbol.NameTransformer;
import ghidra.program.model.symbol.Symbol;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

/** The C's messages as Objective-C writes them: `[self getValueForKey:x]`
 *  for `objc_stub::getValueForKey_((ID)self,x)`, `[super init]`,
 *  `NSString` for `PTR__OBJC_CLASS___NSString_10008e9c8`, `@"seed"` for
 *  `&cf_seed`. Only what tokens
 *  print changes: each stays on its line, so a line's addresses, and what
 *  is read from the tokens (Markup), stay true. */
public final class Messages {
    private static final NameTransformer LEGAL = new IllegalCharCppTransformer();

    private final Program p;
    private final Metadata md;
    private final DecompileResults dr;
    private final List<ClangToken> tokens = new ArrayList<>();
    private final List<Integer> line = new ArrayList<>();
    private final Map<ClangToken, String> shown = new IdentityHashMap<>();
    private final Map<PcodeOp, List<String>> arguments = new IdentityHashMap<>();

    private Messages(DecompileResults dr, List<ClangLine> lines) {
        this.dr = dr;
        p = dr.getFunction().getProgram();
        md = lines.isEmpty() ? null : Metadata.of(p);
        for (ClangLine ln : lines) {
            for (ClangToken t : ln.getAllTokens()) {
                tokens.add(t);
                line.add(ln.getLineNumber());
            }
        }
    }

    /** Whether the C has any: else its text is what the decompiler gives. */
    public boolean any() {
        return !shown.isEmpty();
    }

    /** What a token prints. */
    public String text(ClangToken t) {
        String s = shown.isEmpty() ? null : shown.get(t);
        return s != null ? s : t.getText();
    }

    /** The same in the function's whole C, where a name's characters C has
     *  no place for are `_`, as in the decompiler's own text. */
    public String c(ClangToken t) {
        String s = shown.get(t);
        if (s != null) return s;
        boolean name = t instanceof ClangFuncNameToken || t instanceof ClangVariableToken || t instanceof ClangTypeToken
            || t instanceof ClangFieldToken || t instanceof ClangLabelToken;
        return name && t.getSyntaxType() != ClangToken.CONST_COLOR ? LEGAL.simplify(t.getText()) : t.getText();
    }

    /** What the message `op` prints passes: the receiver, the selector if
     *  the call does pass it, the arguments; null for any other call. */
    public List<String> arguments(PcodeOp op) {
        return arguments.get(op);
    }

    /** The messages in a function's C, `lines`. */
    public static Messages of(DecompileResults dr, List<ClangLine> lines) {
        Sends sends = Sends.of(dr.getFunction().getProgram());
        if (sends == null) return new Messages(dr, List.of());
        Messages m = new Messages(dr, lines);
        m.constants();
        Map<Address, Sends.Send> at = new HashMap<>();
        try {
            Set<Address> several = new HashSet<>(); // selectors: the C has a variable
            for (Sends.Send s : sends.in(dr.getFunction(), TaskMonitor.DUMMY)) if (at.put(s.at(), s) != null) several.add(s.at());
            at.keySet().removeAll(several);
        } catch (CancelledException e) {
            throw new IllegalStateException(e); // the dummy monitor never cancels
        }
        // inner messages first: an outer one's receiver may be moved whole
        for (int i = m.tokens.size() - 1; i >= 0 && !at.isEmpty(); i--) {
            PcodeOp op = m.tokens.get(i).getPcodeOp();
            int code = op == null ? 0 : op.getOpcode();
            Sends.Send s = code == PcodeOp.CALL || code == PcodeOp.CALLIND ? at.get(op.getSeqnum().getTarget()) : null;
            if (s == null) continue;
            if (m.tokens.get(i) instanceof ClangFuncNameToken) m.message(m.qualified(i), i, op, s);
            else if (code == PcodeOp.CALLIND && m.is(i, "*") && m.is(m.previous(i), "(")) { // `(*(code *)PTR__objc_msgSend)(…)`
                m.message(m.previous(i), m.closing(m.previous(i)), op, s);
            }
        }
        m.methods();
        return m;
    }

    // ── a message ──────────────────────────────────────────────────────────

    /** The call `op` prints, its callee's tokens `start` to `i`. */
    private void message(int start, int i, PcodeOp op, Sends.Send s) {
        int open = next(i + 1), close = closing(open);
        if (i < 0 || close < 0 || next(open + 1) == close) return;
        List<Integer> cuts = new ArrayList<>(); // the commas between its arguments
        for (int j = open, depth = 0; j < close; j++) {
            depth += nesting(j);
            if (depth == 1 && is(j, ",")) cuts.add(j);
        }
        String[] parts = s.selector().split("(?<=:)", -1); // `a:`, `b:`, and nothing
        int colons = Methods.colons(s.selector());
        boolean selector = !s.form().equals("stub"); // it is an argument too
        int args = Math.min(cuts.size() - (selector ? 1 : 0), colons);
        if (args < 0) return;
        // what the sender passes on as it got it, the decompiler leaves out
        List<String> rest = new ArrayList<>();
        for (int k = args; k < colons; k++) {
            String name = k < s.passed().size() ? parameter(s.passed().get(k)) : null;
            if (name == null) return;
            rest.add(name);
        }
        int from = open + 1, end = cuts.isEmpty() ? close : cuts.get(0);
        if (s.form().equals("super")) {
            for (int j = from; j < end; j++) hide(j);
            set(from, "super");
        } else {
            uncast(from, end, false);
        }
        for (int k = selector ? 1 : 0; k < cuts.size(); k++) uncast(cuts.get(k) + 1, k + 1 < cuts.size() ? cuts.get(k + 1) : close, true);
        List<String> given = new ArrayList<>();
        for (int k = 0, at = from; k <= cuts.size(); k++) {
            int to = k < cuts.size() ? cuts.get(k) : close;
            given.add(Markup.text(tokens, line::get, this::text, at, to));
            at = to + 1;
        }
        given.addAll(rest);
        if (colons == 0) given.subList(selector ? 2 : 1, given.size()).clear(); // a register's leftover
        arguments.put(op, given);
        if (selector) for (int j = cuts.get(0); j < (cuts.size() > 1 ? cuts.get(1) : close); j++) hide(j);
        List<Integer> own = cuts.subList(selector ? 1 : 0, cuts.size());
        set(close, "]");
        if (colons == 0) { // an argument it seems to have is a register's leftover
            for (int j = own.isEmpty() ? close : own.get(0); j < close; j++) hide(j);
            set(close, " " + s.selector() + "]");
        } else {
            StringBuilder more = new StringBuilder();
            for (int k = args; k < colons; k++) more.append(' ').append(parts[k]).append(rest.get(k - args));
            set(close, more + "]");
            for (int k = 0; k < args; k++) {
                boolean starts = !line.get(own.get(k)).equals(line.get(previous(own.get(k))));
                set(own.get(k), (starts ? "" : " ") + parts[k]);
                int first = next(own.get(k) + 1);
                if (first < tokens.size() && !line.get(first).equals(line.get(own.get(k)))) { // the part goes with its argument
                    set(own.get(k), "");
                    set(first, parts[k] + text(first));
                }
            }
        }
        // the callee's name, its namespace's before it, and the `(`
        for (int j = start; j <= i; j++) hide(j);
        boolean broken = !line.get(open).equals(line.get(i));
        boolean first = previous(start) < 0 || !line.get(previous(start)).equals(line.get(start));
        if (broken && first && args > 0) { // a line of its own: the receiver goes up to it
            StringBuilder to = new StringBuilder("[");
            for (int j = from; j < end; j++) {
                to.append(text(j));
                hide(j);
            }
            set(open, "");
            set(i, to.toString());
            set(own.get(0), text(own.get(0)).strip());
        } else {
            set(broken ? open : i, "[");
            if (!broken) hide(open);
        }
    }

    /** `(ID)self`: an object is one to every message, and the receiver's
     *  other types (not `id`) are no news. */
    private void uncast(int from, int end, boolean id) {
        int a = next(from);
        if (!is(a, "(") || !(next(a + 1) < end && tokens.get(next(a + 1)) instanceof ClangTypeToken)) return;
        int b = a;
        while (b < end && !is(b, ")")) b++;
        if (id && !text(next(a + 1)).equals("ID")) return;
        int then = next(b + 1);
        // `(ID)a + 8` is not `a + 8`: only a name, a call or `(…)` after it
        if (then >= end || !(tokens.get(then) instanceof ClangVariableToken || is(then, "(") || is(then, "&"))) return;
        for (int j = then, depth = 0; j < end; j++) {
            depth += nesting(j);
            if (depth == 0 && is(j, " ")) return; // an operator's
        }
        for (int j = a; j <= b; j++) hide(j);
    }

    /** The C's name of the function's own argument in the `n`th register. */
    private String parameter(int n) {
        Sends sends = Sends.of(p);
        Register r = n < 0 || n >= sends.registers().size() ? null : sends.registers().get(n);
        LocalSymbolMap all = r == null || dr.getHighFunction() == null ? null : dr.getHighFunction().getLocalSymbolMap();
        for (int i = 0; all != null && i < all.getNumParams(); i++) {
            Register at = all.getParamSymbol(i).getStorage().getRegister();
            if (at != null && r.contains(at)) return all.getParamSymbol(i).getName();
        }
        return null;
    }

    /** A method by its own name where the C defines it or calls its code. */
    private void methods() {
        for (int i = 0; i < tokens.size(); i++) {
            if (!(tokens.get(i) instanceof ClangFuncNameToken t) || shown.containsKey(t)) continue;
            PcodeOp op = t.getPcodeOp();
            Address a = op == null ? dr.getFunction().getEntryPoint()
                : op.getOpcode() == PcodeOp.CALL ? op.getInput(0).getAddress() : null;
            Symbol s = a == null ? null : p.getSymbolTable().getPrimarySymbol(a);
            String name = s == null || !s.getName().equals(t.getText()) ? null : Methods.name(p, s);
            if (name == null) continue;
            for (int j = qualified(i); j < i; j++) hide(j);
            set(i, name);
        }
    }

    // ── a class, a string ──────────────────────────────────────────────────

    /** A class object, or the cell the linker keeps its address in, as the
     *  class's name; a constant string as `@"text"`. */
    private void constants() {
        for (int i = 0; i < tokens.size(); i++) {
            if (!(tokens.get(i) instanceof ClangVariableToken t) || t.getPcodeOp() == null || dr.getHighFunction() == null) continue;
            String name = t.getText();
            if (name == null) continue;
            Varnode v = t.getVarnode();
            if (v != null && v.isConstant() && name.startsWith("0x")) { // where it is an object, the C has the number
                String known = object(v);
                if (known != null) set(i, known);
                continue;
            }
            boolean string = name.startsWith("cf_");
            if (!(string || name.startsWith("PTR_") || name.contains("OBJC_CLASS") || md.classes.containsKey(name))) continue;
            HighSymbol s = t.getHighSymbol(dr.getHighFunction());
            Address a = s == null || s.getStorage() == null ? null : s.getStorage().getMinAddress();
            if (a == null || !a.isMemoryAddress()) continue;
            int start = qualified(i);
            int amp = back(start - 1);
            if (string) {
                String text = is(amp, "&") ? md.constant(a) : null;
                for (int j = amp; text != null && j < i; j++) hide(j);
                if (text != null) set(i, text);
                continue;
            }
            Metadata.Object o;
            if (is(amp, "&")) {
                o = md.object(a);
                start = amp;
            } else {
                o = md.settled(a) ? md.object(md.pointer(a)) : null;
            }
            if (o == null || o.meta()) continue;
            for (int j = start; j < i; j++) hide(j);
            set(i, o.cls());
        }
    }

    /** The class or the string at a number the C takes for an object. */
    private String object(Varnode v) {
        DataType t = v.getHigh() == null ? null : v.getHigh().getDataType();
        if (t == null || !(t.getName().equals("ID") || t instanceof Pointer)) return null;
        Metadata.Object o = md.object(md.address(v.getOffset()));
        return o == null ? md.constant(md.address(v.getOffset())) : o.meta() ? null : o.cls();
    }

    // ── tokens ─────────────────────────────────────────────────────────────

    /** The `)` of the `(` at `i`, or -1. */
    private int closing(int i) {
        if (!is(i, "(")) return -1;
        for (int j = i, depth = 0; j < tokens.size(); j++) {
            depth += nesting(j);
            if (depth == 0) return j;
        }
        return -1;
    }

    private int nesting(int i) {
        if (tokens.get(i) instanceof ClangCommentToken) return 0;
        return is(i, "(") || is(i, "[") ? 1 : is(i, ")") || is(i, "]") ? -1 : 0;
    }

    private String text(int i) {
        return text(tokens.get(i));
    }

    private void set(int i, String s) {
        shown.put(tokens.get(i), s);
    }

    private void hide(int i) {
        if (!(tokens.get(i) instanceof ClangCommentToken)) set(i, "");
    }

    private boolean is(int i, String s) {
        return i >= 0 && i < tokens.size() && s.equals(tokens.get(i).getText());
    }

    /** The first token from `i` on that prints more than space. */
    private int next(int i) {
        while (i < tokens.size() && blank(i)) i++;
        return i;
    }

    /** The last such up to `i`, or -1. */
    private int back(int i) {
        while (i >= 0 && blank(i)) i--;
        return i;
    }

    /** Where the name at `i` starts, its namespaces before it. */
    private int qualified(int i) {
        while (i >= 2 && is(back(i - 1), "::") && back(back(i - 1) - 1) >= 0) i = back(back(i - 1) - 1);
        return i;
    }

    private int previous(int i) {
        return back(i - 1);
    }

    private boolean blank(int i) {
        String t = tokens.get(i).getText();
        return t == null || t.isBlank();
    }
}
