package bridge.objc;

import java.util.*;
import java.util.concurrent.ConcurrentHashMap;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import bridge.program.Prog;
import bridge.program.Revision;

import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.lang.Register;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionManager;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.symbol.RefType;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.ReferenceManager;
import ghidra.program.model.symbol.SourceType;
import ghidra.program.model.symbol.Symbol;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

/** Objective-C message sends: the calls a method gets, which name its
 *  selector and leave the class to the receiver. Three forms (`form`):
 *
 *    stub     a call of a selector's stub (`_objc_msgSend$save:`), which
 *             sets the selector and jumps to objc_msgSend
 *    msgSend  a call of objc_msgSend itself, the selector in its register
 *    super    the same through objc_msgSendSuper: `[super save:7]`
 *
 *  The selector and the receiver are what the function's own code puts in
 *  the registers (Flow). Kept until the program changes. */
public final class Sends {
    /** A send; `receiver`: what it is sent to, when the code says (for one
     *  to `super`, the superclass, where the search for the method starts);
     *  `passed`: by argument, which of the sender's own it is, or -1. */
    public record Send(Address at, boolean jump, String form, String selector, Flow.Obj receiver, List<Integer> passed) {}

    private static final Pattern SELECTOR = Pattern.compile("[\\w$.]+|(?:[\\w$.]*:)+");
    static final Pattern FAMILY = Pattern.compile("_*objc_msgSend(Super2?)?(_stret|_fpret|_fp2ret|_uncached)?");
    /** The namespace of the stubs, as Ghidra has it. */
    static final String STUBS = "objc_stub";
    /** Calls that give back what they are given. */
    private static final Pattern SAME = Pattern.compile(
        "_*objc_(?:retain(?:_x\\d+|Autorelease\\w*)?|autorelease\\w*|(?:unsafeC|c)laimAutoreleasedReturnValue|opt_self)");
    /** Calls that make an instance of the class they are given. */
    private static final Pattern MAKES = Pattern.compile("_*objc_(?:alloc|alloc_init|allocWithZone|opt_new)");

    final Program p;
    final Metadata md;
    private final Flow flow;
    private final long mod;
    /** The selector of each stub, and the stubs and references of each
     *  selector. */
    private final Map<Address, String> stubs = new HashMap<>();
    private final Map<String, Set<Address>> uses = new HashMap<>();
    /** All of those: what a function that sends refers to. */
    private final Set<Address> marks = new HashSet<>();
    /** Selectors with a cell no code is known to read: in an object file,
     *  whose addresses are too low for Ghidra to take for any. */
    private final Set<String> unread = new HashSet<>();
    /** The functions that call objc_msgSend itself, once one is asked for. */
    private Map<Address, Function> direct;
    private final Map<Address, List<Send>> byFunction = new ConcurrentHashMap<>();

    private static final PerProgram<Sends> CACHE = new PerProgram<>();

    /** The program's sends; null when it has no Objective-C. */
    public static synchronized Sends of(Program p) {
        Sends s = CACHE.get(p);
        if (s != null && s.mod == Revision.of(p)) return s;
        if (!Metadata.in(p)) return null;
        return CACHE.put(p, new Sends(p));
    }

    private Sends(Program p) {
        this.p = p;
        mod = Revision.of(p);
        md = Metadata.of(p);
        flow = new Flow(p, md);
        FunctionManager fm = p.getFunctionManager();
        for (MemoryBlock b : Metadata.section(p, "__objc_stubs")) {
            for (Function f : fm.getFunctions(new AddressSet(b.getStart(), b.getEnd()), true)) stub(f.getEntryPoint(), selectorOf(f));
        }
        for (Iterator<Symbol> it = p.getSymbolTable().scanSymbolsByName(Metadata.STUB); it.hasNext(); ) {
            Symbol s = it.next();
            if (!s.getName().startsWith(Metadata.STUB)) break;
            stub(s.getAddress(), s.getName().substring(Metadata.STUB.length()));
        }
        for (Function f : fm.getExternalFunctions()) { // an object file's, not linked yet
            if (!f.getName().startsWith(Metadata.STUB)) continue;
            stub(f.getEntryPoint(), f.getName().substring(Metadata.STUB.length()));
            Address[] thunks = f.getFunctionThunkAddresses(true);
            for (Address a : thunks == null ? new Address[0] : thunks) if (!code(p, a)) stub(a, f.getName().substring(Metadata.STUB.length()));
        }
        int w = p.getDefaultPointerSize();
        for (MemoryBlock b : Metadata.section(p, "__objc_selrefs")) {
            for (long i = 0; i + w <= b.getSize(); i += w) {
                Address cell = b.getStart().add(i), name = md.pointer(cell);
                String sel = md.selector(name);
                if (sel == null) continue;
                uses.computeIfAbsent(sel, k -> new LinkedHashSet<>()).addAll(List.of(cell, name));
                if (!p.getReferenceManager().hasReferencesTo(cell)) unread.add(sel);
            }
        }
        uses.values().forEach(marks::addAll);
        for (Function f : family()) {
            marks.add(f.getEntryPoint());
            Address[] thunks = f.getFunctionThunkAddresses(true);
            if (thunks != null) marks.addAll(List.of(thunks));
        }
    }

    /** Whether there is code at `a`: a function that is one jump to a stub
     *  elsewhere, not the place of an object file's import. */
    static boolean code(Program p, Address a) {
        MemoryBlock b = p.getMemory().getBlock(a);
        return b != null && b.isInitialized();
    }

    private void stub(Address at, String selector) {
        if (selector == null) return;
        stubs.putIfAbsent(at, selector);
        uses.computeIfAbsent(selector, k -> new LinkedHashSet<>()).add(at);
    }

    /** What a stub's code puts in the selector's register, else its name. */
    private String selectorOf(Function f) {
        String[] found = {null};
        try {
            flow.follow(f, null, (call, target, s) -> {
                List<String> all = selectors(flow.argument(s, 1));
                if (all.size() == 1) found[0] = all.get(0);
                return null;
            }, TaskMonitor.DUMMY);
        } catch (CancelledException e) {
            throw new IllegalStateException(e);
        }
        String n = f.getName();
        if (found[0] != null || n.startsWith(Metadata.STUB)) return found[0] != null ? found[0] : n.substring(Metadata.STUB.length());
        return f.getParentNamespace().getName().equals(STUBS) ? n : null; // named so before (Prototypes)
    }

    private List<String> selectors(Flow.Value v) {
        List<String> out = new ArrayList<>();
        for (long a : Flow.numbers(v)) {
            String sel = md.selector(md.address(a));
            if (sel == null || !SELECTOR.matcher(sel).matches()) return List.of();
            out.add(sel);
        }
        return out;
    }

    /** Where a call's arguments go, in order. */
    List<Register> registers() {
        return flow.in;
    }

    /** Every stub, with its selector. */
    Map<Address, String> stubs() {
        return stubs;
    }

    /** The selector of the stub at `a`, or null. */
    public String stub(Address a) {
        return stubs.get(a);
    }

    /** A stub of the selector, or null. */
    Address stubOf(String selector) {
        Address found = null;
        for (Address a : uses.getOrDefault(selector, Set.of())) {
            if (stubs.containsKey(a) && (found == null || !found.isMemoryAddress())) found = a;
        }
        return found;
    }

    /** The program sends this selector, or has a reference to it. */
    public boolean knows(String selector) {
        return uses.containsKey(selector) || !md.withSelector(selector).isEmpty();
    }

    public Set<String> selectors() {
        Set<String> out = new TreeSet<>(uses.keySet());
        out.addAll(md.selectors());
        return out;
    }

    /** Every send of a selector, by address. */
    public List<Send> of(String selector, TaskMonitor m) throws CancelledException {
        Map<Address, Function> in = new TreeMap<>();
        List<Send> out = new ArrayList<>();
        FunctionManager fm = p.getFunctionManager();
        for (Address use : uses.getOrDefault(selector, Set.of())) {
            m.checkCancelled();
            Function stub = stubs.containsKey(use) ? fm.getFunctionAt(use) : null;
            Iterable<Reference> refs = stub != null ? Prog.refsTo(p, stub) : p.getReferenceManager().getReferencesTo(use);
            for (Reference r : refs) {
                Function f = fm.getFunctionContaining(r.getFromAddress());
                if (f != null) in.put(f.getEntryPoint(), f);
                else if (stub != null && r.getReferenceType().isFlow()) { // code in no function
                    out.add(new Send(r.getFromAddress(), r.getReferenceType().isJump(), "stub", selector, null, List.of()));
                }
            }
        }
        if (unread.contains(selector)) in.putAll(direct());
        for (Function f : in.values()) for (Send s : in(f, m)) if (s.selector.equals(selector)) out.add(s);
        out.sort(Comparator.comparing(Send::at));
        return out;
    }

    private synchronized Map<Address, Function> direct() {
        if (direct != null) return direct;
        Map<Address, Function> out = new TreeMap<>();
        FunctionManager fm = p.getFunctionManager();
        for (Function f : family()) {
            for (Reference r : Prog.refsTo(p, f)) {
                Function from = fm.getFunctionContaining(r.getFromAddress());
                if (from != null) out.put(from.getEntryPoint(), from);
            }
        }
        return direct = out;
    }

    /** objc_msgSend and its variants. */
    private List<Function> family() {
        List<Function> out = new ArrayList<>();
        for (Function f : p.getFunctionManager().getExternalFunctions()) if (FAMILY.matcher(f.getName()).matches()) out.add(f);
        for (String n : new String[] {"_objc_msgSend", "_objc_msgSendSuper2"}) { // in the runtime itself
            for (Symbol s : p.getSymbolTable().getGlobalSymbols(n)) {
                Function f = p.getFunctionManager().getFunctionAt(s.getAddress());
                if (f != null && !f.isThunk()) out.add(f);
            }
        }
        return out;
    }

    /** The sends a function makes, by address. */
    public List<Send> in(Function f, TaskMonitor m) throws CancelledException {
        List<Send> known = byFunction.get(f.getEntryPoint());
        if (known != null) return known;
        NavigableMap<Address, List<Send>> out = new TreeMap<>();
        if (!stubs.containsKey(f.getEntryPoint()) && !f.isThunk() && sends(f)) {
            Metadata.Method in = md.at(f.getEntryPoint());
            flow.follow(f, in == null ? null : new Flow.Obj(in.cls().name, in.meta(), false), (call, target, s) -> at(call, target, s, out), m);
        }
        known = out.values().stream().flatMap(List::stream).toList();
        byFunction.put(f.getEntryPoint(), known);
        return known;
    }

    /** A callee: a stub (`form` stub, `selector`), one of objc_msgSend's
     *  family, or a function by name. */
    private record Callee(String form, String selector, boolean stret, String name) {}

    /** The function names a selector, or sends one: following it is worth
     *  the time. */
    private boolean sends(Function f) {
        ReferenceManager rm = p.getReferenceManager();
        for (Address from : rm.getReferenceSourceIterator(f.getBody(), true)) {
            for (Reference r : rm.getReferencesFrom(from)) if (marks.contains(r.getToAddress())) return true;
        }
        return false;
    }

    /** The analyzer's guess of the method a send reaches (`xref` and the
     *  decompiler take it for a call of it). */
    public static boolean isGuess(Reference r) {
        return r.getReferenceType() == RefType.CALL_OVERRIDE_UNCONDITIONAL && r.getSource() == SourceType.ANALYSIS;
    }

    /** What a call goes to: by its references, else `target`. */
    private Callee callee(Address from, Address target) {
        Callee named = null;
        for (Reference r : p.getReferenceManager().getReferencesFrom(from)) {
            if (!r.getReferenceType().isFlow() || isGuess(r)) continue;
            Callee c = callee(r.getToAddress());
            if (c != null && c.form != null) return c;
            if (c != null) named = c;
        }
        return named != null || target == null ? named : callee(target);
    }

    private Callee callee(Address to) {
        String stub = stubs.get(to);
        if (stub != null) return new Callee("stub", stub, false, null);
        Function f = p.getFunctionManager().getFunctionAt(to);
        Symbol s = f == null ? p.getSymbolTable().getPrimarySymbol(to) : Prog.thunkBase(f).getSymbol();
        if (s == null) return null;
        String name = s.getName();
        Matcher family = FAMILY.matcher(name);
        if (!family.matches()) return new Callee(null, null, false, name);
        return new Callee(family.group(1) == null ? "msgSend" : "super", null, "_stret".equals(family.group(2)), name);
    }

    /** The send at a call, into `out`, one per selector when the paths to it
     *  bring another each; and what the call returns. */
    private Flow.Value at(Instruction call, Address target, Flow.State s, Map<Address, List<Send>> out) {
        Callee c = callee(call.getMinAddress(), target);
        if (c == null) return null;
        if (c.form == null) return runtime(c.name, s);
        int first = c.stret ? 1 : 0; // after where a structure is returned
        List<String> all = c.selector != null ? List.of(c.selector) : selectors(flow.argument(s, first + 1));
        if (all.isEmpty()) {
            out.remove(call.getMinAddress());
            return null; // through a variable
        }
        Flow.Value to = flow.argument(s, first);
        Flow.Obj receiver = c.form.equals("super") ? superclass(s, to, c.name) : object(to);
        List<Send> sends = new ArrayList<>();
        for (String sel : all) {
            List<Integer> passed = new ArrayList<>();
            for (int i = 0; i < Methods.colons(sel); i++) passed.add(flow.argument(s, first + 2 + i) instanceof Flow.Param x ? x.n() : -1);
            sends.add(new Send(call.getMinAddress(), call.getFlowType().isJump(), c.form, sel, receiver, passed));
        }
        out.put(call.getMinAddress(), sends);
        // what super's method returns is still the sender's own object
        return all.size() > 1 ? null : returned(all.get(0), !c.form.equals("super") ? receiver
            : to instanceof Flow.Stack x && s.frame.get(x.off()) instanceof Flow.Obj o ? o : null);
    }

    /** The class a call to super starts at: `struct objc_super` has the
     *  receiver and, for objc_msgSendSuper2, the class whose method sends
     *  (the search starts at its superclass). */
    private Flow.Obj superclass(Flow.State s, Flow.Value struct, String name) {
        if (!(struct instanceof Flow.Stack x)) return null;
        Flow.Obj cls = object(s.frame.get(x.off() + p.getDefaultPointerSize()));
        if (cls == null) return null;
        // a class method's holds the metaclass
        boolean meta = s.frame.get(x.off()) instanceof Flow.Obj self ? self.meta() : isMetaclass(s.frame.get(x.off() + p.getDefaultPointerSize()));
        if (!name.contains("Super2")) return new Flow.Obj(cls.cls(), meta, true);
        Metadata.Cls c = md.classes.get(cls.cls());
        return c == null || c.base == null ? null : new Flow.Obj(c.base, meta, true);
    }

    private boolean isMetaclass(Flow.Value v) {
        return v instanceof Flow.Const c && md.object(md.address(c.v())) instanceof Metadata.Object o && o.meta();
    }

    /** A value as an object: a class's address is its class object. */
    private Flow.Obj object(Flow.Value v) {
        if (v instanceof Flow.Obj o) return o;
        if (!(v instanceof Flow.Const c) || c.v() == 0) return null;
        Metadata.Object o = md.object(md.address(c.v()));
        return o == null ? null : new Flow.Obj(o.cls(), true, true);
    }

    /** What a function of the runtime returns. */
    private Flow.Value runtime(String name, Flow.State s) {
        if (!name.contains("objc_")) return null;
        Register in = flow.in.isEmpty() ? null : flow.in.get(0);
        int at = name.indexOf("_x");
        if (at > 0 && name.startsWith("_objc_retain_x")) in = p.getRegister(name.substring(at + 1));
        Flow.Obj o = object(flow.get(s, in));
        if (o == null) return null;
        if (SAME.matcher(name).matches()) return o;
        if (MAKES.matcher(name).matches()) return o.meta() ? new Flow.Obj(o.cls(), false, o.exact() && name.contains("alloc") && !name.contains("init")) : null;
        return name.endsWith("objc_opt_class") ? new Flow.Obj(o.cls(), true, o.exact()) : null;
    }

    /** What a message returns, where every class answers alike: an init
     *  method may give back another object than it was sent to, of the
     *  class or one deriving from it. */
    private static Flow.Value returned(String selector, Flow.Obj to) {
        if (to == null) return null;
        return switch (selector) {
            case "alloc", "allocWithZone:" -> to.meta() ? new Flow.Obj(to.cls(), false, to.exact()) : null;
            case "new" -> to.meta() ? new Flow.Obj(to.cls(), false, false) : null;
            case "self", "retain", "autorelease" -> to;
            case "class" -> new Flow.Obj(to.cls(), true, to.exact());
            default -> !to.meta() && isInit(selector) ? new Flow.Obj(to.cls(), false, false) : null;
        };
    }

    /** `init`, `initWithName:`, not `initialize`. */
    static boolean isInit(String s) {
        return s.startsWith("init") && (s.length() == 4 || !Character.isLowerCase(s.charAt(4)));
    }
}
