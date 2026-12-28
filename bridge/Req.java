package bridge;

import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;
import java.util.concurrent.Callable;

import com.google.gson.JsonElement;
import com.google.gson.JsonObject;

import bridge.program.Names;
import bridge.program.Prog;
import bridge.program.Resolve;
import bridge.program.Revision;
import bridge.work.TypeC;

import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.address.AddressSpace;
import ghidra.program.model.data.DataType;
import ghidra.program.model.data.Structure;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Program;
import ghidra.program.model.symbol.Symbol;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

/** One lane request: its program, arguments and job monitor. Created only on
 *  the lane, so a handler holding a Req is on the lane. */
public final class Req {
    @FunctionalInterface
    public interface Body {
        void run() throws Exception;
    }

    /** A job's monitor, which is told when what the job changed stays, and
     *  when an import has read its file. */
    interface Keeps {
        void kept();
        void loaded();
    }

    public final Programs programs;
    /** The request's `prog` (null: the current program). */
    public final String prog;
    public final JsonObject a;
    public final TaskMonitor m;
    /** The target program; set before a `Registry.prog` handler runs. */
    public Program p;
    /** Said to the caller beside the reply (`notes`): a guess it made, or
     *  why an answer may be missing something. */
    public final List<String> notes = new ArrayList<>();
    /** Functions whose C the answer rests on, and that is the second
     *  decompiler's (`Decompiler`): said in a note. */
    public final Set<String> second = new LinkedHashSet<>();

    Req(Programs programs, String prog, JsonObject args, TaskMonitor m) {
        this.programs = programs;
        this.prog = prog;
        this.a = args;
        this.m = m;
    }

    /** Resolve (and probe) the target program. */
    public Program bind() {
        return p = programs.get(prog);
    }

    public void checkCancelled() throws CancelledException {
        m.checkCancelled();
    }

    // ── arguments ──────────────────────────────────────────────────────────

    private JsonElement prim(String key) {
        JsonElement e = a.get(key);
        return e != null && e.isJsonPrimitive() ? e : null;
    }

    /** An optional string arg (null when absent). */
    public String opt(String key) {
        JsonElement e = prim(key);
        return e == null ? null : e.getAsString();
    }

    /** A required string arg: bad_args "<key> required" when absent. */
    public String str(String key) {
        String v = opt(key);
        if (v == null) throw Err.badArgs(key + " required");
        return v;
    }

    /** A name for something: Ghidra takes an empty one for none, and makes
     *  one up. */
    public String name(String key) {
        String v = str(key);
        if (v.isBlank()) throw Err.badArgs("an empty name");
        return v;
    }

    public Integer integerOrNull(String key) {
        JsonElement e = prim(key);
        if (e == null) return null;
        try {
            return e.getAsBigDecimal().intValueExact(); // getAsInt cuts it to 32 bits
        } catch (ArithmeticException | NumberFormatException ex) {
            throw Err.badArgs(key + " " + e.getAsString() + " is no number up to " + Integer.MAX_VALUE);
        }
    }

    public int integer(String key, int dflt) {
        Integer v = integerOrNull(key);
        return v == null ? dflt : v;
    }

    public boolean bool(String key, boolean dflt) {
        JsonElement e = prim(key);
        try {
            return e == null ? dflt : e.getAsBoolean();
        } catch (Exception ex) {
            return dflt;
        }
    }

    /** A string-array arg (null when absent). */
    public String[] strs(String key) {
        JsonElement e = a.get(key);
        if (e == null || !e.isJsonArray()) return null;
        List<String> out = new ArrayList<>();
        for (JsonElement x : e.getAsJsonArray()) if (x.isJsonPrimitive()) out.add(x.getAsString());
        return out.toArray(new String[0]);
    }

    /** List row cap: absent → `def`; ≤ 0 → unlimited (the client sends 0
     *  when it needs every row: sort/count/--limit 0). */
    public int limit(int def) {
        int l = integer("limit", def);
        return l <= 0 ? Integer.MAX_VALUE : l;
    }

    public Page page(int defLimit) {
        return new Page(this, defLimit);
    }

    /** `start`/`end` as an address range (null when neither is given). */
    public AddressSetView range() {
        String s = opt("start"), e = opt("end");
        if (s == null && e == null) return null;
        Address from = s == null ? null : Resolve.addr(p, s), to = e == null ? null : Resolve.addr(p, e);
        if (from != null && to != null && !from.hasSameAddressSpace(to)) throw Err.badArgs(from + " and " + to + " are in two address spaces");
        AddressSpace in = (from != null ? from : to).getAddressSpace();
        return new AddressSet(from == null ? Prog.lowest(p, in) : from, to == null ? Prog.highest(p, in) : to);
    }

    // ── targets ────────────────────────────────────────────────────────────

    /** The address arg `key` (bad_args when absent; a name nothing has names
     *  close ones). */
    public Address addr(String key) {
        return addrOf(opt(key));
    }

    /** addr for a token. */
    public Address addrOf(String t) {
        Address a = Resolve.addr(p, t);
        oneOf(t, a);
        return a;
    }

    /** Says that `a`, which `t` names, is one of several: good enough to
     *  read, not to write. */
    public void oneOf(String t, Address a) {
        address(t);
        String name = Resolve.nameIn(p, t);
        if (name != null && !name.equals(t)) { // `init+0x10`
            t = name;
            a = Resolve.addr(p, name);
        }
        List<String> others = Resolve.others(p, t, a);
        if (others.isEmpty()) return;
        String is = Resolve.said(p, t, a), all = few(others);
        note(others.size() + 1 + " have the name " + t + ": this is " + is + ", not " + all);
        guessed = Err.badArgs(others.size() + 1 + " have the name '" + t + "': " + is + ", " + all).hint("use one with its parameters, or an address");
    }

    /** Says that `t` is the address, where something else has that name. */
    private void address(String t) {
        Address a = Resolve.printed(p, t);
        if (a == null) return;
        for (Symbol s : Resolve.symbolsNamed(p, t)) {
            if (!s.getAddress().equals(a)) note(t + " is the address, not what has that name at " + s.getAddress());
        }
    }

    /** addr, which must be in the program's memory (an edit there would
     *  attach to nothing). */
    public Address memAddr(String key) {
        return inMemory(addr(key));
    }

    private void note(String text) {
        if (!notes.contains(text)) notes.add(text);
    }

    /** What refuses a write: a target of its that was taken for another. */
    private Err guessed;

    /** `a`, or the only address in memory it may be written for
     *  (Resolve.meant), with a note: good enough to read, not to write. */
    public Address meant(Address a) {
        if (p.getMemory().contains(a) || !a.isLoadedMemoryAddress()) return a;
        Set<Address> full = Resolve.meant(p, a);
        if (full.size() != 1) return a;
        guessed = Resolve.notInMemory(p, a);
        Address one = full.iterator().next();
        note(a + " is not in memory: taken for " + one);
        return one;
    }

    /** `meant`, which must be in memory. */
    public Address inMemory(Address a) {
        Address one = meant(a);
        if (!p.getMemory().contains(one)) throw Resolve.notInMemory(p, one);
        return one;
    }

    /** The function arg `key` (an address or an exact name), or
     *  not_found. */
    public Function function(String key) {
        return functionOf(str(key));
    }

    /** function for a token. One of several with the name: the others are
     *  said. */
    public Function functionOf(String t) {
        if (Resolve.isAddr(p, t) && Resolve.function(p, t) == null) {
            Address a = Resolve.addr(p, t), one = meant(a);
            if (!one.equals(a)) return Resolve.functionFor(p, one.toString());
        }
        Function f = Resolve.functionFor(p, t);
        if (!f.isExternal()) oneOf(t, f.getEntryPoint());
        return f;
    }

    /** The function arg `key` for mutations: an address or an exact,
     *  unambiguous name. */
    public Function functionExact(String key) {
        address(opt(key));
        return Resolve.functionExact(p, opt(key));
    }

    /** `functionExact`, for what is done to the whole of it: an address in
     *  it, where another function may have been, is no order for that. */
    public Function functionItself(String key) {
        String t = opt(key);
        Function f = functionExact(key);
        if (Resolve.isAddr(p, t) && !codeAt(Resolve.addr(p, t)).equals(f.getEntryPoint())) {
            throw Err.badArgs(t.trim() + " is in " + Names.qn(f) + ", not its start, " + f.getEntryPoint());
        }
        return f;
    }

    /** `a`, or the instruction a pointer of that value is to: on ARM, Thumb
     *  code's has its lowest bit set. */
    public Address codeAt(Address a) {
        if (a.getOffset() % 2 == 0 || !p.getLanguage().getProcessor().toString().equals("ARM")) return a;
        return p.getListing().getInstructionAt(a.previous()) != null ? a.previous() : a;
    }

    public Symbol symbol(String key) {
        String t = opt(key);
        Symbol s = Resolve.symbol(p, t);
        if (s == null) throw t == null ? Err.badArgs(key + " required") : Resolve.nothing(p, t);
        if (!s.isExternal()) oneOf(t, s.getAddress());
        return s;
    }

    /** The type arg `key`; not_found "<what> not found: name". One of
     *  several that aren't alike is good enough to read, not to write. */
    public DataType type(String key, String what) {
        DataType dt = Resolve.type(p, opt(key), what);
        oneOf(opt(key), dt, false);
        return dt;
    }

    /** The type arg `key`, to change that one: another alike is another. */
    public DataType own(String key) {
        return ownNamed(opt(key));
    }

    public DataType ownNamed(String t) {
        DataType dt = Resolve.type(p, t, "type");
        oneOf(t, dt, true);
        return dt;
    }

    public Structure struct(String key) {
        Structure s = Resolve.struct(p, opt(key));
        oneOf(opt(key), s, true);
        return s;
    }

    private void oneOf(String t, DataType dt, boolean alike) {
        List<DataType> all = Resolve.sameNamed(p, t);
        if (all.isEmpty()) return;
        DataType base = TypeC.base(dt), is = all.contains(base) ? base : all.get(0);
        List<String> others = all.stream().filter(o -> o != is && (alike || !o.isEquivalent(is))).map(DataType::getPathName).toList();
        if (others.isEmpty()) return;
        String not = few(others);
        note(others.size() + 1 + " types have the name " + is.getName() + ": this is " + is.getPathName() + ", not " + not);
        guessed = Err.badArgs(others.size() + 1 + " types have the name " + is.getName() + ": " + is.getPathName() + ", " + not).hint("use its path");
    }

    /** The first of them, for a message. */
    public static String few(List<String> all) {
        return String.join(", ", all.subList(0, Math.min(4, all.size()))) + (all.size() > 4 ? ", …" : "");
    }

    // ── transactions ───────────────────────────────────────────────────────

    /** Run `body` in a transaction on the target program: commit on success,
     *  roll back on any Throwable (Errors included) or when the job was
     *  cancelled meanwhile, then rethrow. */
    public <T> T tx(String name, Callable<T> body) throws Exception {
        if (guessed != null) throw guessed;
        T out = tx(p, name, () -> {
            T done = body.call();
            if (guessed != null) throw guessed;
            m.checkCancelled();
            return done;
        });
        kept();
        return out;
    }

    /** What the request has changed so far stays, cancelled or not. */
    public void kept() {
        if (m instanceof Keeps k) k.kept();
    }

    /** The file the request names is read: it may go. */
    public void loaded() {
        if (m instanceof Keeps k) k.loaded();
    }

    public void tx(String name, Body body) throws Exception {
        tx(name, () -> {
            body.run();
            return null;
        });
    }

    /** A write of a comment, a tag, a variable or a type: what is worked
     *  out from the code and its names stays ({@link Revision}). */
    public <T> T note(String name, Callable<T> body) throws Exception {
        long before = Revision.of(p);
        T out = tx(name, body);
        Revision.note(p, before);
        return out;
    }

    public void note(String name, Body body) throws Exception {
        note(name, () -> {
            body.run();
            return null;
        });
    }

    public static <T> T tx(Program p, String name, Callable<T> body) throws Exception {
        int id = p.startTransaction(name);
        T r;
        try {
            r = body.call();
            Prog.plainAddresses(p);
        } catch (Throwable t) {
            try {
                p.endTransaction(id, false);
            } catch (RuntimeException e) {
                t.addSuppressed(e); // what went wrong first says why
            }
            throw t;
        }
        p.endTransaction(id, true);
        return r;
    }
}
