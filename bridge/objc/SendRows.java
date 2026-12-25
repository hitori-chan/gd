package bridge.objc;

import java.util.*;

import com.google.gson.JsonArray;
import com.google.gson.JsonObject;

import bridge.Err;
import bridge.Json;
import bridge.Req;
import bridge.program.Names;
import bridge.program.Prog;
import bridge.program.Resolve;
import bridge.program.Suggest;

import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Program;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.Symbol;
import ghidra.util.exception.CancelledException;

/** Message sends as rows beside a function's other calls (`xref to`,
 *  `find calls`, `cg`). A send names a selector, so it is a possible call
 *  of every method with it: `maybe`, unless its receiver settles which. */
public final class SendRows {
    private SendRows() {}

    /** The sends `t` names when it is no function's name: those of a
     *  selector (`save:`, `sel_save:`, a stub's name), or of a method whose
     *  code is in another image. Null when it names neither. */
    public static JsonArray named(Req r, String t) throws Exception {
        Sends sends = t == null ? null : Sends.of(r.p);
        if (sends == null) return null;
        Methods.Name n = Methods.parse(t);
        if (n == null) {
            String sel = selector(r.p, sends, t);
            return sel == null ? null : rows(r, sends, sends.of(sel, r.m));
        }
        if (Methods.method(sends.md, n) != null) return null;
        if (!sends.knows(n.selector())) {
            throw Err.notFound("no method " + t + ", and nothing sends " + n.selector()).hint(close(sends, n.selector()));
        }
        List<Sends.Send> all = sends.of(n.selector(), r.m), out = new ArrayList<>();
        for (Sends.Send s : all) if (Reach.mayBe(sends.md, s, n)) out.add(s);
        others(r, all.size() - out.size(), n.selector());
        return rows(r, sends, out);
    }

    /** `t` as a selector, unless something here that is no Objective-C
     *  method is called that. */
    private static String selector(Program p, Sends sends, String t) {
        for (String prefix : new String[] {"sel_", Metadata.STUB, Metadata.STUB.substring(1)}) {
            if (t.startsWith(prefix) && sends.knows(t.substring(prefix.length()))) return t.substring(prefix.length());
        }
        if (!sends.knows(t)) return null;
        for (Symbol s : Resolve.symbolsNamed(p, t)) {
            Address a = s.getAddress();
            var b = p.getMemory().getBlock(a);
            if (b != null && !b.isExternalBlock() && sends.stub(a) == null && sends.md.at(a) == null) return null;
        }
        return t;
    }

    /** Close selectors, for an error about a name like one. */
    public static String close(Program p, String t) {
        Sends sends = t.contains(":") && !t.contains("::") ? Sends.of(p) : null;
        return sends == null ? "" : close(sends, t);
    }

    private static String close(Sends sends, String selector) {
        return Suggest.hint(Suggest.close(sends.selectors(), selector));
    }

    /** Add to the calls of a function (`rows`) the sends that may be calls
     *  of it, when it is a method. A reference Ghidra's analyzer made from a
     *  guess of the receiver isn't among `rows` (isGuess). */
    public static void add(Req r, Function f, JsonArray rows) throws CancelledException {
        Sends sends = f == null ? null : Sends.of(r.p);
        if (sends == null) return;
        Metadata.Method m = sends.md.at(f.getEntryPoint());
        if (m == null) return;
        List<Sends.Send> all = sends.of(m.selector(), r.m), out = new ArrayList<>();
        for (Sends.Send s : all) if (Reach.of(sends.md, s).methods().contains(m)) out.add(s);
        others(r, all.size() - out.size(), m.selector());
        rows.addAll(rows(r, sends, out));
    }

    private static void others(Req r, int n, String selector) {
        if (n > 0) {
            r.notes.add(n + (n == 1 ? " send of " : " sends of ") + selector + (n == 1 ? " goes" : " go")
                + " to another class's method (`gd find calls " + selector + "` has every one)");
        }
    }

    /** A row per send: `send`, its form; `method`, what its receiver's class
     *  says it calls; `maybe`, when that isn't settled. */
    private static JsonArray rows(Req r, Sends sends, List<Sends.Send> all) throws CancelledException {
        JsonArray out = new JsonArray();
        for (Sends.Send s : all) {
            r.checkCancelled();
            Instruction in = r.p.getListing().getInstructionAt(s.at());
            JsonObject row = Json.obj("from", s.at(), "function", Prog.fnName(r.p, s.at()), "loc", Names.locOf(r.p, s.at()),
                "kind", (in != null && in.getFlowType().isComputed() ? "computed_" : "unconditional_") + (s.jump() ? "jump" : "call"));
            Reach to = Reach.of(sends.md, s);
            row.addProperty("send", s.form());
            if (to.name() != null) row.addProperty("method", to.name());
            if (!to.sure()) row.addProperty("maybe", true);
            out.add(row);
        }
        return out;
    }

    /** How many arguments of the call in a row aren't the selector's: the
     *  receiver, and the selector where the call passes it. */
    public static int leading(JsonObject row) {
        return !row.has("send") ? 0 : row.get("send").getAsString().equals("stub") ? 1 : 2;
    }

    /** A reference from a send to a method the analyzer took for its
     *  receiver's: a guess, which the sends themselves answer better. */
    public static boolean isGuess(Reference ref) {
        return Sends.isGuess(ref);
    }

    /** Whether a caller's row (`send`) is of a call of `f` for certain, or as
     *  good as: its receiver's class has `f`, or no other method has the
     *  selector. */
    public static boolean likely(Program p, Function f, JsonObject row) {
        Metadata md = Metadata.of(p);
        Metadata.Method m = md.at(f.getEntryPoint());
        return m != null && (md.withSelector(m.selector()).size() == 1
            || (row.has("method") && row.get("method").getAsString().equals(m.toString())));
    }

    /** What a send calls: a method here (`f`), or by `name` one of another
     *  image (`outside`), or the selector when several methods have it, or
     *  none here; then `stub` is where its calls go. */
    public record Callee(Address site, Function f, String name, Address stub, JsonObject how) {}

    /** What the sends in `f` call. */
    public static List<Callee> callees(Req r, Function f) throws CancelledException {
        Sends sends = Sends.of(r.p);
        List<Callee> out = new ArrayList<>();
        for (Sends.Send s : sends == null ? List.<Sends.Send>of() : sends.in(f, r.m)) {
            Reach to = Reach.of(sends.md, s);
            Function g = to.method() == null ? null : r.p.getFunctionManager().getFunctionAt(to.method().at());
            JsonObject how = Json.obj("send", s.form());
            if (!to.sure()) how.addProperty("maybe", true);
            if (to.methods().size() > 1) how.addProperty("targets", to.methods().size());
            if (to.found() == null && to.name() != null) how.addProperty("outside", true);
            boolean selector = g == null && to.name() == null;
            out.add(new Callee(s.at(), g, g != null ? null : selector ? s.selector() : to.name(),
                selector ? sends.stubOf(s.selector()) : null, how));
        }
        return out;
    }
}
