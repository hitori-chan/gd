package bridge.program;

import ghidra.program.model.address.Address;
import ghidra.program.model.data.FunctionDefinitionDataType;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Program;
import ghidra.program.model.pcode.HighFunctionDBUtil;
import ghidra.program.model.symbol.SourceType;
import ghidra.program.model.symbol.Symbol;
import ghidra.util.exception.InvalidInputException;

/** A call's own prototype, where the one of what it calls doesn't do. */
public final class Calls {
    private Calls() {}

    /** Give the call in `f` one, unless it has. */
    public static void type(Function f, Address call, FunctionDefinitionDataType type) throws InvalidInputException {
        if (typed(f.getProgram(), call)) return;
        HighFunctionDBUtil.writeOverride(f, call, type);
        for (Symbol s : f.getProgram().getSymbolTable().getSymbols(call)) { // nobody's own name
            if (Names.signature(s)) s.setSource(SourceType.ANALYSIS);
        }
    }

    public static boolean typed(Program p, Address call) {
        for (Symbol s : p.getSymbolTable().getSymbols(call)) if (Names.signature(s)) return true;
        return false;
    }
}
