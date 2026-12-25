package bridge.program;

import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Deque;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Stream;

import bridge.Err;
import bridge.Req;

import ghidra.app.plugin.assembler.sleigh.parse.AssemblyParseAcceptResult;
import ghidra.app.plugin.assembler.sleigh.parse.AssemblyParseResult;
import ghidra.app.plugin.assembler.sleigh.symbol.AssemblyNumericTerminal;
import ghidra.app.plugin.assembler.sleigh.tree.AssemblyParseBranch;
import ghidra.app.plugin.assembler.sleigh.tree.AssemblyParseNumericToken;
import ghidra.app.plugin.assembler.sleigh.tree.AssemblyParseSymbolToken;
import ghidra.app.plugin.assembler.sleigh.tree.AssemblyParseTreeNode;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSpace;
import ghidra.program.model.listing.Data;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Program;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.Symbol;
import ghidra.program.model.symbol.SymbolType;

/** What the names and numbers in an instruction's text stand for. Ghidra's
 *  assembler takes any place of a name: of an import also the one it made up
 *  outside the file, of two methods either; and it reads a number as C does,
 *  so that an address as gd prints it, `00101173`, is octal. */
final class Operands {
    private final Program p;
    /** The numbers a name doesn't stand for, though a symbol has it. */
    private final Map<String, Set<Long>> others = new HashMap<>();

    Operands(Program p) {
        this.p = p;
    }

    /** Of `all`, readings of one text, those that have a name for the place
     *  it is meant for; refused where the file has none, or the text doesn't
     *  say which. */
    List<AssemblyParseResult> meant(Collection<AssemblyParseResult> all) {
        return all.stream().filter(r -> !(r instanceof AssemblyParseAcceptResult read) || meant(read.getTree())).toList();
    }

    private boolean meant(AssemblyParseBranch tree) {
        boolean is = true;
        Deque<AssemblyParseTreeNode> todo = new ArrayDeque<>(List.of(tree));
        while (!todo.isEmpty()) {
            AssemblyParseTreeNode node = todo.poll();
            if (node instanceof AssemblyParseBranch b) todo.addAll(b.getSubstitutions());
            else if (node instanceof AssemblyParseSymbolToken name) is &= !others.computeIfAbsent(name.getString(), this::others).contains(name.getNumericValue());
            else if (node instanceof AssemblyParseNumericToken number) check(number);
        }
        return is;
    }

    private void check(AssemblyParseNumericToken number) {
        String text = number.getString().replaceFirst("^[+-]", "");
        if (text.matches("0\\d+")) throw Err.badArgs(text + " is octal here").hint("write 0x" + text + ", or a decimal number without the 0 before it");
        AddressSpace in = number.getSym() instanceof AssemblyNumericTerminal t ? t.getSpace() : null;
        if (in == null || !in.isMemorySpace()) return;
        Address at = in.getTruncatedAddress(number.getNumericValue(), true);
        if (Imports.outside(p, at)) throw outside(Names.locOf(p, at), Set.of(at));
    }

    /** Of what `name` is a symbol of, all but the place it is: what the file
     *  has of that name, or a stub that goes there. */
    private Set<Long> others(String name) {
        Map<Address, Function> own = new TreeMap<>(), stubs = new TreeMap<>();
        Set<Address> outside = new TreeSet<>();
        for (Symbol s : p.getSymbolTable().getSymbols(name)) {
            if (s.getSymbolType() != SymbolType.FUNCTION && s.getSymbolType() != SymbolType.LABEL) continue;
            List<Address> at = new ArrayList<>(List.of(s.getAddress()));
            if (s.getObject() instanceof Function f && f.getFunctionThunkAddresses(true) instanceof Address[] thunks) at.addAll(List.of(thunks));
            for (Address a : at) {
                Function f = p.getFunctionManager().getFunctionAt(a);
                if (a.isExternalAddress() || Imports.outside(p, a)) outside.add(a);
                else (f != null && f.isThunk() ? stubs : own).put(a, f);
            }
        }
        if (own.isEmpty() && stubs.isEmpty() && !outside.isEmpty()) throw outside(name, outside);
        Map<Address, Function> in = own.isEmpty() ? stubs : own;
        if (own.size() > 1 || own.isEmpty() && stubs.values().stream().map(Prog::thunkBase).distinct().count() > 1) {
            throw Err.badArgs(name + " names several places: " + Req.few(in.keySet().stream().map(Address::toString).toList())).hint("write the address, with 0x");
        }
        Set<Long> out = new TreeSet<>();
        Stream.of(own.keySet(), stubs.keySet(), outside).flatMap(Set::stream).forEach(a -> out.add(a.getAddressableWordOffset()));
        in.keySet().stream().findFirst().ifPresent(a -> out.remove(a.getAddressableWordOffset()));
        return out;
    }

    /** `text` can't be read: as one of its words is an import that is nowhere
     *  in memory, if that is why. */
    void unread(String text) {
        for (Matcher word = Pattern.compile("[A-Za-z_$][\\w$]*").matcher(text); word.find(); ) others(word.group());
    }

    /** `name`, at `at`, is another file's. */
    private Err outside(String name, Set<Address> at) {
        for (Address a : at) {
            Address stub = p.getFunctionManager().getFunctionAt(a) instanceof Function f ? Prog.stub(f) : null;
            if (stub != null && !Imports.outside(p, stub)) return Err.badArgs(name + " is in another file").hint("this one's stub that goes there is at 0x" + stub);
        }
        Err no = Err.badArgs(name + " is in another file, and this one has no stub that goes there");
        for (Address a : at) {
            for (Reference r : p.getReferenceManager().getReferencesTo(a)) {
                Data d = p.getListing().getDefinedDataAt(r.getFromAddress());
                if (d != null && d.isPointer() && !Imports.outside(p, d.getMinAddress())) return no.hint("its address is at 0x" + d.getMinAddress());
            }
        }
        return no;
    }
}
