package bridge.golang;

import java.lang.reflect.Field;

import ghidra.app.util.bin.format.golang.rtti.GoRttiMapper;
import ghidra.program.model.lang.PrototypeModel;
import ghidra.program.model.listing.Program;

/** Calling conventions Ghidra describes wrongly, put right for this JVM. */
public final class GoConventions {
    private GoConventions() {}

    /** Ghidra 12.2's Go conventions for arm64 are like x86-64's: a
     *  call there leaves the stack pointer 8 bytes higher, as if it had
     *  pushed its return address. It is in x30, so every local after a call
     *  would be read from a wrong place. Programs share the model objects. */
    public static void correct(Program p) {
        if (!GoRttiMapper.isGolangProgram(p) || !p.getLanguage().getProcessor().toString().equals("AARCH64")) return;
        for (PrototypeModel model : p.getCompilerSpec().getCallingConventions()) {
            if (model.getStackshift() == 0) continue;
            try {
                for (String field : new String[] {"stackshift", "extrapop"}) {
                    Field f = PrototypeModel.class.getDeclaredField(field);
                    f.setAccessible(true);
                    f.setInt(model, 0);
                }
            } catch (ReflectiveOperationException | RuntimeException e) {
                System.err.println("bridge: the convention " + model.getName() + " stays as Ghidra has it: " + e);
            }
        }
    }
}
