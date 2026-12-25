package bridge.recover;

import java.util.ArrayList;
import java.util.Collection;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.TreeMap;
import java.util.stream.StreamSupport;

import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;

import bridge.Err;
import bridge.Json;

import ghidra.app.cmd.function.CreateFunctionCmd;
import ghidra.program.database.ProgramDB;
import ghidra.program.database.map.AddressMap;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Program;
import ghidra.program.model.pcode.HighFunction;
import ghidra.program.model.pcode.PcodeOp;
import ghidra.program.model.symbol.Namespace;
import ghidra.program.model.symbol.Symbol;
import ghidra.program.model.util.StringPropertyMap;
import ghidra.util.exception.CancelledException;
import ghidra.util.exception.DuplicateNameException;
import ghidra.util.task.TaskMonitor;

/** Switches whose cases gd found (`Cases.give`), or someone gave: Ghidra has
 *  them as labels, a namespace of the function for each jump. Its decompiler
 *  dies (12.2) of one it doesn't come to: once the code goes elsewhere they
 *  are put away, and given again when it goes there again. */
public final class CasesAway {
    /** The cases of those put away, by the jump's address. */
    private static final String AWAY = "gd switches";
    /** Ghidra's name of the label at the jump. */
    private static final String JUMP = "switch";

    private final Program p;
    private final AddressMap map;
    private final TaskMonitor m;
    private final Cases cases;

    /** The cases there were before the change: by function, by jump. */
    private final Map<Address, Map<Address, List<Address>>> were = new HashMap<>();

    private CasesAway(Program p, TaskMonitor m) {
        this.p = p;
        this.m = m;
        map = ((ProgramDB) p).getAddressMap();
        cases = new Cases(p);
    }

    /** Before a change that may take a function away, or make it a thunk:
     *  Ghidra then drops all that is in its namespace. */
    public static CasesAway before(Program p, TaskMonitor m) throws CancelledException {
        CasesAway s = new CasesAway(p, m);
        for (Symbol jump : p.getSymbolTable().getSymbols(JUMP)) {
            m.checkCancelled();
            Namespace of = jump.getParentNamespace().getParentNamespace();
            if (of == null || !HighFunction.isOverrideNamespace(of) || !(of.getParentNamespace() instanceof Function f)) continue;
            s.were.computeIfAbsent(f.getEntryPoint(), k -> s.given(f));
        }
        return s;
    }

    /** The code of `functions` was changed (in the write's transaction);
     *  what was read as code, of cases that are back. */
    public static AddressSetView settle(Program p, Collection<Function> functions, TaskMonitor m) throws CancelledException {
        return new CasesAway(p, m).settle(functions);
    }

    public AddressSetView settle(Collection<Function> functions) throws CancelledException {
        AddressSet read = new AddressSet();
        for (Function f : functions) {
            m.checkCancelled();
            if (f.isDeleted()) continue;
            putAway(f);
            read.add(bringBack(f));
        }
        were.forEach((entry, had) -> {
            if (p.getFunctionManager().getFunctionAt(entry) == null) had.forEach((jump, to) -> keep(entry, jump, to));
        });
        return read;
    }

    /** An analysis is done, which may have ended code at a call since it
     *  found where that went (in a transaction). */
    public static void after(Program p, TaskMonitor m) throws CancelledException {
        CasesAway s = before(p, m);
        s.settle(s.were.keySet().stream().map(p.getFunctionManager()::getFunctionAt).filter(Objects::nonNull).toList());
        back(p, m);
    }

    /** Code is back, or a function: give the cases put away of any there is
     *  (in the write's transaction); what was read as code by that. */
    public static AddressSetView back(Program p, TaskMonitor m) throws CancelledException {
        CasesAway s = new CasesAway(p, m);
        StringPropertyMap away = p.getUsrPropertyManager().getStringPropertyMap(AWAY);
        AddressSet read = new AddressSet(), of = new AddressSet();
        if (away != null) for (Address a : away.getPropertyIterator()) of.add(s.map.decodeAddress(said(away, a).get("in").getAsLong()));
        for (Address entry : of.getAddresses(true)) {
            m.checkCancelled();
            if (p.getFunctionManager().getFunctionAt(entry) instanceof Function f) read.add(s.bringBack(f));
        }
        return read;
    }

    /** `code` comes to a jump at `a` that goes where it computes. */
    private boolean jumps(AddressSetView code, Address a) {
        Instruction in = code.contains(a) ? p.getListing().getInstructionAt(a) : null;
        if (in != null) for (PcodeOp op : in.getPcode()) if (op.getOpcode() == PcodeOp.BRANCHIND) return true;
        return false;
    }

    private AddressSetView code(Function f) throws CancelledException {
        return CreateFunctionCmd.getFunctionBody(p, f.getEntryPoint(), m);
    }

    /** The cases `f` has now, by jump. */
    private Map<Address, List<Address>> given(Function f) {
        Map<Address, List<Address>> out = new HashMap<>();
        for (Namespace of : jumps(f)) {
            Address jump = null;
            TreeMap<Integer, Address> to = new TreeMap<>();
            for (Symbol l : in(of)) {
                if (l.getName().equals(JUMP)) jump = l.getAddress();
                else if (l.getName().matches("case_\\d+")) to.put(Integer.valueOf(l.getName().substring(5)), l.getAddress());
            }
            if (jump != null && !to.isEmpty()) out.put(jump, List.copyOf(to.values()));
        }
        return out;
    }

    private void putAway(Function f) throws CancelledException {
        Map<Address, List<Address>> had = were.getOrDefault(f.getEntryPoint(), given(f));
        if (had.isEmpty()) return;
        AddressSetView code = code(f);
        Set<Address> gone = new HashSet<>(had.keySet());
        gone.removeIf(jump -> jumps(code, jump));
        for (Address jump : gone) keep(f.getEntryPoint(), jump, had.get(jump));
        for (Namespace of : jumps(f)) {
            List<Symbol> labels = in(of);
            if (labels.stream().noneMatch(l -> l.getName().equals(JUMP) && gone.contains(l.getAddress()))) continue;
            labels.forEach(Symbol::delete);
            of.getSymbol().delete();
        }
    }

    private void keep(Address entry, Address jump, List<Address> to) {
        JsonArray keys = new JsonArray();
        for (Address a : to) keys.add(map.getKey(a, true));
        StringPropertyMap away = p.getUsrPropertyManager().getStringPropertyMap(AWAY);
        try {
            if (away == null) away = p.getUsrPropertyManager().createStringPropertyMap(AWAY);
        } catch (DuplicateNameException e) {
            throw Err.internal(AWAY + ": " + e.getMessage());
        }
        away.add(jump, Json.obj("in", map.getKey(entry, true), "cases", keys).toString());
    }

    /** A namespace for each of `f`'s jumps whose cases are given. */
    private List<Namespace> jumps(Function f) {
        Namespace all = HighFunction.findOverrideSpace(f);
        List<Namespace> out = new ArrayList<>();
        if (all != null) for (Symbol s : in(all)) if (s.getObject() instanceof Namespace of) out.add(of);
        return out;
    }

    /** A case may lead to the next jump, once it is code of `f`. */
    private AddressSet bringBack(Function f) throws CancelledException {
        AddressSet read = new AddressSet();
        StringPropertyMap away = p.getUsrPropertyManager().getStringPropertyMap(AWAY);
        if (away == null) return read;
        List<Address> left = new ArrayList<>();
        for (Address a : away.getPropertyIterator()) if (said(away, a).get("in").getAsLong() == map.getKey(f.getEntryPoint(), true)) left.add(a);
        for (boolean more = !left.isEmpty(); more; ) {
            AddressSetView code = code(f);
            more = false;
            for (Address a : List.copyOf(left)) {
                m.checkCancelled();
                if (!jumps(code, a)) continue;
                // Ghidra takes the cases of a jump in the function's body only
                if (!f.getBody().contains(a)) CreateFunctionCmd.fixupFunctionBody(p, f, m);
                List<Address> to = new ArrayList<>();
                for (JsonElement key : said(away, a).getAsJsonArray("cases")) to.add(map.decodeAddress(key.getAsLong()));
                away.remove(a);
                left.remove(a);
                more = true;
                read.add(cases.set(f, p.getListing().getInstructionAt(a), to));
            }
            // the cases may be code still, and no function's
            if (more && !f.getBody().contains(code(f))) CreateFunctionCmd.fixupFunctionBody(p, f, m);
        }
        return read;
    }

    private static JsonObject said(StringPropertyMap away, Address a) {
        return JsonParser.parseString(away.getString(a)).getAsJsonObject();
    }

    private List<Symbol> in(Namespace of) {
        return StreamSupport.stream(p.getSymbolTable().getSymbols(of).spliterator(), false).toList();
    }
}
