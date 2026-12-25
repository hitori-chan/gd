package bridge.code;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import bridge.program.Constants;
import bridge.program.Prog;

import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Data;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Program;
import ghidra.program.model.scalar.Scalar;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.Symbol;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

/** Which functions' C is likely to have a text, told without the C: those
 *  that refer to what it names or to a string that has it, and those whose
 *  code has its numbers. For a search that may not get to every function. */
final class Likely {
    /** One thing the text says, and the functions that may say it: `exact`
     *  as it is written, `loose` in a form the C may write so. */
    private record Hint(Set<Function> exact, Set<Function> loose) {
        Hint() {
            this(new HashSet<>(), new HashSet<>());
        }
    }

    private static final Pattern WORD = Pattern.compile("0x[0-9a-fA-F]+|\\d+|[A-Za-z_$][\\w$]*");
    /** The decompiler's own names, and C's. */
    private static final Pattern OWN = Pattern.compile("(param_|local_|in_|unaff_|extraout_|undefined|[a-z]{1,3}Var\\d).*"
        + "|void|u?int|u?long|u?short|u?char|byte|bool|code|if|else|while|for|return|switch|case|goto|break|default|true|false|this");
    /** A name Ghidra makes of an address: `DAT_00104010`. */
    private static final Pattern PLACE = Pattern.compile("[A-Za-z]\\w*_([0-9a-fA-F]{6,16})");
    /** What the C divides an offset by to index a pointer of a type. */
    private static final int[] SCALES = {2, 4, 8, 16};
    /** Fewer letters are in too many names. */
    private static final int SHORT = 3;

    private final Program p;
    private final TaskMonitor m;
    private final List<Hint> hints = new ArrayList<>();

    private Likely(Program p, TaskMonitor m) {
        this.p = p;
        this.m = m;
    }

    /** `in`, the likely ones first: by how much of `text` they may have,
     *  then by how few others may, then the small ones. What `m` leaves no
     *  time to look at is no hint. */
    static List<Function> first(Program p, List<Function> in, String text, boolean regex, TaskMonitor m) {
        Likely l = new Likely(p, m);
        try {
            l.look(regex ? text.replaceAll("\\\\[A-Za-z]|[\\[\\](){}?*+^$.|]", " ").replace("\\", "") : text);
        } catch (CancelledException e) {
            // by what it found
        }
        record Rank(Function f, int hits, int rarest, long size) {}
        List<Rank> out = new ArrayList<>(in.size());
        for (Function f : in) {
            int hits = 0, rarest = Integer.MAX_VALUE;
            for (Hint h : l.hints) {
                boolean exact = h.exact.contains(f);
                if (!exact && !h.loose.contains(f)) continue;
                hits++;
                rarest = Math.min(rarest, exact ? h.exact.size() : in.size() + h.loose.size());
            }
            out.add(new Rank(f, hits, rarest, Prog.bodySize(f.getBody())));
        }
        out.sort(Comparator.comparingInt((Rank r) -> -r.hits).thenComparingInt(Rank::rarest).thenComparingLong(Rank::size));
        return out.stream().map(Rank::f).toList();
    }

    private void look(String text) throws CancelledException {
        Map<String, Hint> names = new HashMap<>();
        Map<Long, Hint> exact = new HashMap<>(), scaled = new HashMap<>();
        for (Matcher w = WORD.matcher(text); w.find(); ) {
            String word = w.group();
            if (Character.isDigit(word.charAt(0))) {
                long v;
                try {
                    v = word.startsWith("0x") ? Long.parseUnsignedLong(word.substring(2), 16) : Long.parseLong(word);
                } catch (NumberFormatException e) {
                    continue;
                }
                if (v < 0x10 && v >= 0 || exact.containsKey(v)) continue; // in any code
                Hint h = add();
                exact.put(v, h);
                if (v > 0 && v < Integer.MAX_VALUE) for (int by : SCALES) scaled.putIfAbsent(v * by, h);
                continue;
            }
            Matcher place = PLACE.matcher(word);
            if (place.matches()) {
                Address a = p.getAddressFactory().getAddress(place.group(1));
                if (a != null) at(a, add().exact);
            } else if (word.length() >= SHORT && !OWN.matcher(word).matches()) {
                names.putIfAbsent(word.toLowerCase(Locale.ROOT), new Hint());
            }
        }
        hints.addAll(names.values());
        if (!names.isEmpty()) names(names);
        if (text.strip().length() >= SHORT) strings(text.strip());
        if (!exact.isEmpty()) numbers(exact, scaled);
    }

    private Hint add() {
        Hint h = new Hint();
        hints.add(h);
        return h;
    }

    /** The functions that refer to `a`, and the one there. */
    private void at(Address a, Set<Function> to) throws CancelledException {
        Function own = p.getFunctionManager().getFunctionAt(a);
        if (own != null) to.add(own); // its C starts with its name
        for (Reference r : p.getReferenceManager().getReferencesTo(a)) {
            m.checkCancelled();
            Function f = Prog.containing(p, r.getFromAddress());
            if (f != null) to.add(f);
        }
    }

    private void names(Map<String, Hint> wanted) throws CancelledException {
        for (Symbol s : p.getSymbolTable().getDefinedSymbols()) {
            m.checkCancelled();
            String name = s.getName().toLowerCase(Locale.ROOT);
            for (Map.Entry<String, Hint> e : wanted.entrySet()) {
                if (!name.contains(e.getKey())) continue;
                if (s.getParentNamespace() instanceof Function f) e.getValue().exact.add(f); // its variable, or a label in it
                else at(s.getAddress(), name.equals(e.getKey()) ? e.getValue().exact : e.getValue().loose);
            }
        }
    }

    private void strings(String text) throws CancelledException {
        String quoted = text.startsWith("\"") ? text.substring(1) : text;
        String low = (quoted.endsWith("\"") ? quoted.substring(0, quoted.length() - 1) : quoted).toLowerCase(Locale.ROOT);
        Hint h = add();
        for (Data d : p.getListing().getDefinedData(true)) {
            m.checkCancelled();
            String v = Prog.stringDataValue(d);
            if (v != null && !low.isEmpty() && v.toLowerCase(Locale.ROOT).contains(low)) at(d.getMinAddress(), h.exact);
        }
    }

    private void numbers(Map<Long, Hint> exact, Map<Long, Hint> scaled) throws CancelledException {
        Function f = null;
        for (Instruction in : p.getListing().getInstructions(true)) {
            m.checkCancelled();
            for (int i = 0; i < in.getNumOperands(); i++) {
                for (Object o : in.getOpObjects(i)) {
                    if (!(o instanceof Scalar s)) continue;
                    Hint is = exact.getOrDefault(s.getUnsignedValue(), exact.get(s.getSignedValue()));
                    Hint may = is == null ? scaled.get(s.getUnsignedValue()) : null;
                    if (is == null && may == null) continue;
                    if (f == null || !f.getBody().contains(in.getMinAddress())) f = Prog.containing(p, in.getMinAddress());
                    if (f != null) (is != null ? is.exact : may.loose).add(f);
                }
            }
        }
        // one no instruction holds whole: `mov` and `movk`, `lui` and `addi`
        for (Map.Entry<Long, Hint> e : exact.entrySet()) {
            if (Long.compareUnsigned(e.getKey(), 0x1000) < 0 || !e.getValue().exact.isEmpty()) continue;
            Constants.find(p, new Constants.Want(e.getKey(), e.getKey() >>> 32 == 0 ? 4 : 8), Set.of("built", "address", "operand", "displacement"), m, hit -> {
                Function in = Prog.containing(p, hit.in().getMinAddress());
                if (in != null) e.getValue().exact.add(in);
                return true;
            });
        }
    }
}
