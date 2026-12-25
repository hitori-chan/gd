package bridge.recover;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import bridge.program.Calls;

import ghidra.program.model.address.Address;
import ghidra.program.model.data.CharDataType;
import ghidra.program.model.data.DataType;
import ghidra.program.model.data.FunctionDefinitionDataType;
import ghidra.program.model.data.IntegerDataType;
import ghidra.program.model.data.LongDataType;
import ghidra.program.model.data.LongLongDataType;
import ghidra.program.model.data.ParameterDefinition;
import ghidra.program.model.data.ParameterDefinitionImpl;
import ghidra.program.model.data.PointerDataType;
import ghidra.program.model.data.UnsignedIntegerDataType;
import ghidra.program.model.data.UnsignedLongDataType;
import ghidra.program.model.data.UnsignedLongLongDataType;
import ghidra.program.model.data.VoidDataType;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Program;
import ghidra.util.exception.CancelledException;
import ghidra.util.exception.InvalidInputException;
import ghidra.util.task.TaskMonitor;

/** Linux's warnings with a message, on x86-64: calls of `__WARN_trap(bug,
 *  ...)`, whose message is no argument but in the table behind `bug`. The
 *  decompiler finds a variadic call's arguments by the registers written
 *  before it, and leaves one out that it takes for something else; the
 *  message says how many there are, and of what types. */
public final class Warnings {
    private Warnings() {}

    /** `%-5.*lu`: the width, the precision, the size, the letter. */
    private static final Pattern ASKS = Pattern.compile("%(?:%|[-+ #0]*(\\*|\\d*)(?:\\.(\\*|\\d*))?(hh|h|ll|l|L|z|t|j)?(.)?)", Pattern.DOTALL);

    public static void arguments(Program p, TaskMonitor m) throws CancelledException {
        for (Map.Entry<Address, String> e : Linux.messages(p, m).entrySet()) {
            m.checkCancelled();
            Function f = p.getFunctionManager().getFunctionContaining(e.getKey());
            List<DataType> asked = f == null ? null : asked(p, e.getValue());
            if (asked == null) continue;
            FunctionDefinitionDataType type = new FunctionDefinitionDataType("__WARN_trap", p.getDataTypeManager());
            List<ParameterDefinition> all = new ArrayList<>(List.of(new ParameterDefinitionImpl("bug", pointer(p, VoidDataType.dataType), null)));
            for (DataType t : asked) all.add(new ParameterDefinitionImpl(null, t, null));
            type.setArguments(all.toArray(ParameterDefinition[]::new));
            type.setReturnType(VoidDataType.dataType);
            try {
                Calls.type(f, e.getKey(), type);
            } catch (InvalidInputException x) {
                // it has the arguments the decompiler finds
            }
        }
    }

    /** What the kernel's printk takes for `format`, or null for one it
     *  doesn't know. `%pS` and its like are a pointer and more letters. */
    private static List<DataType> asked(Program p, String format) {
        List<DataType> out = new ArrayList<>();
        for (Matcher a = ASKS.matcher(format); a.find();) {
            if (a.group().equals("%%")) continue;
            for (int star = 1; star <= 2; star++) if ("*".equals(a.group(star))) out.add(IntegerDataType.dataType);
            String size = a.group(3) == null ? "" : a.group(3);
            // z, t and j are as wide as a long where a warning is a call
            int wide = size.equals("ll") || size.equals("L") ? 2 : size.isEmpty() || size.startsWith("h") ? 0 : 1;
            switch (a.group(4) == null ? "" : a.group(4)) {
                case "d", "i" -> out.add(List.of(IntegerDataType.dataType, LongDataType.dataType, LongLongDataType.dataType).get(wide));
                case "u", "x", "X", "o" -> out.add(List.of(UnsignedIntegerDataType.dataType, UnsignedLongDataType.dataType, UnsignedLongLongDataType.dataType).get(wide));
                case "c" -> out.add(IntegerDataType.dataType);
                case "s" -> out.add(pointer(p, CharDataType.dataType));
                case "p" -> out.add(pointer(p, VoidDataType.dataType));
                default -> {
                    return null;
                }
            }
        }
        return out;
    }

    private static DataType pointer(Program p, DataType to) {
        return new PointerDataType(to, p.getDataTypeManager());
    }
}
