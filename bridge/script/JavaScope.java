package bridge.script;

import java.io.PrintStream;
import java.lang.reflect.Array;
import java.util.ArrayList;
import java.util.Collection;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import bridge.Err;
import bridge.Req;
import bridge.cmd.DecompileCmds;
import bridge.code.Decompiler;
import bridge.program.Bytes;
import bridge.program.Names;
import bridge.program.Prog;
import bridge.program.Resolve;

import ghidra.app.decompiler.DecompileResults;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.CodeUnit;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.symbol.Symbol;
import ghidra.util.task.TaskMonitor;

/** What `gd java` code has in scope without an import (`import static`): the
 *  program and gd's helpers. Static, so that the code's
 *  own methods and records see them too; one run at a time, on the lane.
 *  `gd help java` lists them. */
public final class JavaScope {
    private JavaScope() {}

    /** The program. */
    public static Program p;
    /** The job's monitor, for Ghidra calls that take one. */
    public static TaskMonitor monitor;
    /** The words after `--`. */
    public static String[] args;

    private static Req r;
    private static PrintStream out;

    static void enter(Req r, PrintStream out) {
        String[] a = r.strs("args");
        JavaScope.r = r;
        JavaScope.out = out;
        p = r.p;
        monitor = r.m;
        args = a == null ? new String[0] : a;
    }

    static void leave() {
        r = null;
        out = null;
        p = null;
        monitor = null;
        args = null;
    }

    // ── targets ────────────────────────────────────────────────────────────

    /** The address of a target as commands take it (`main`, `Foo::vtable+8`,
     *  `0x401000`), an offset, or something that has one. */
    public static Address resolve(Object t) {
        return switch (t) {
            case null -> throw Err.badArgs("resolve(null): a target is a name, an address or an offset");
            case Address a -> a;
            case Function f -> f.getEntryPoint();
            case Symbol s -> s.getAddress();
            case CodeUnit u -> u.getMinAddress();
            case MemoryBlock b -> b.getStart();
            case Number n -> p.getAddressFactory().getDefaultAddressSpace().getAddress(n.longValue());
            default -> r.addrOf(t.toString());
        };
    }

    /** The function a target names, or the one holding it. */
    public static Function func(Object t) {
        if (t instanceof Function f) return f;
        if (t instanceof CharSequence s) return Resolve.functionFor(p, s.toString());
        Address a = resolve(t);
        Function at = p.getFunctionManager().getFunctionAt(a), f = at != null ? at : Prog.containing(p, a);
        if (f == null) throw Err.notFound("no function contains " + a);
        return f;
    }

    // ── printed forms ──────────────────────────────────────────────────────

    /** An address as gd prints it: "00101159". */
    public static String addr(Object x) {
        return resolve(x).toString();
    }

    /** "0x10"; a negative number as its own width's bits. */
    public static String hx(long v) { return Bytes.hex(v); }
    public static String hx(int v) { return Bytes.hex(v & 0xffff_ffffL); }
    public static String hx(short v) { return Bytes.hex(v & 0xffffL); }
    public static String hx(byte v) { return Bytes.hex(v & 0xffL); }

    /** "main+0x2c"; null when nothing names it. */
    public static String loc(Object a) {
        return Names.locOf(p, resolve(a));
    }

    /** A function's or a symbol's name as gd prints it ("Foo::bar"); for an
     *  address, of what is there. */
    public static String qualified(Object f) {
        if (f instanceof Function fn) return Names.qn(fn);
        if (f instanceof Symbol s) return Names.qn(s);
        Address a = resolve(f);
        Symbol s = p.getSymbolTable().getPrimarySymbol(a);
        return s != null ? Names.qn(s) : loc(a);
    }

    /** A row from key, value pairs, without its empty fields: null, "",
     *  false, an empty list. */
    public static Map<String, Object> row(Object... kv) {
        if (kv.length % 2 != 0) throw Err.badArgs("row(key, value, …) takes pairs, not " + kv.length + " arguments");
        Map<String, Object> m = new LinkedHashMap<>();
        for (int i = 0; i < kv.length; i += 2) if (!empty(kv[i + 1])) m.put(String.valueOf(kv[i]), kv[i + 1]);
        return m;
    }

    private static boolean empty(Object v) {
        return v == null || v.equals("") || v.equals(false) || (v instanceof Collection<?> c && c.isEmpty())
            || (v instanceof Map<?, ?> m && m.isEmpty()) || (v.getClass().isArray() && Array.getLength(v) == 0);
    }

    // ── the program's ──────────────────────────────────────────────────────

    /** The functions `gd fn ls` lists, by address. */
    public static List<Function> functions() {
        List<Function> all = new ArrayList<>();
        for (Function f : p.getFunctionManager().getFunctions(true)) if (!Prog.inExternalBlock(f)) all.add(f);
        return all;
    }

    /** The memory blocks. */
    public static List<MemoryBlock> blocks() {
        return List.of(p.getMemory().getBlocks());
    }

    /** A function's C, as `gd dec` prints it. */
    public static String decompile(Object f) {
        Function fn = func(f);
        String noCode = Prog.noCode(fn);
        if (noCode != null) throw Err.badArgs(noCode);
        DecompileResults dr = DecompileCmds.decompile(r, fn, r.integer("timeout_secs", 60));
        if (Decompiler.second(dr)) r.second.add(Names.qn(fn));
        if (DecompileCmds.completed(dr)) return DecompileCmds.c(dr).strip();
        String why = dr == null ? null : dr.getErrorMessage();
        throw Err.internal("decompile failed for " + Names.qn(fn) + (why == null || why.isBlank() ? "" : ": " + why.strip()));
    }

    // ── output ─────────────────────────────────────────────────────────────

    public static void print(Object x) { out.print(x); }
    public static void println(Object x) { out.println(x); }
    public static void println() { out.println(); }
    public static void printf(String format, Object... a) { out.printf(format, a); }
}
