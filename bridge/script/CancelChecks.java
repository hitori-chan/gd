package bridge.script;

import java.io.ByteArrayInputStream;
import java.lang.classfile.ClassFile;
import java.lang.classfile.ClassHierarchyResolver;
import java.lang.classfile.ClassTransform;
import java.lang.classfile.CodeBuilder;
import java.lang.classfile.CodeElement;
import java.lang.classfile.CodeTransform;
import java.lang.classfile.Label;
import java.lang.classfile.instruction.BranchInstruction;
import java.lang.classfile.instruction.InvokeInstruction;
import java.lang.classfile.instruction.LabelTarget;
import java.lang.constant.ClassDesc;
import java.lang.constant.ConstantDescs;
import java.util.HashSet;
import java.util.Set;
import java.util.function.Function;

import bridge.Err;

import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

/** Makes compiled user code stop when its job is cancelled, though it never
 *  looks at its monitor (`while (true) {}`): a check goes into its class
 *  files at each method's start and each jump back, so every loop turn and
 *  every call of its own passes one. A call into Ghidra or Java is only as
 *  cancellable as that code is. Nor can it end the bridge: `System.exit`
 *  is an error in it. */
public final class CancelChecks {
    private CancelChecks() {}

    /** The running job's, which user code's checks look at. */
    static volatile TaskMonitor monitor = TaskMonitor.DUMMY;

    /** What the inserted call runs. */
    public static void check() throws CancelledException {
        if (monitor.isCancelled()) throw new CancelledException();
    }

    /** What a `System.exit` runs instead: the exit would wait for this very
     *  job, and lose what the open programs hold unsaved. */
    public static void exit(int status) {
        throw Err.badArgs("System.exit(" + status + ") would end the bridge").hint("return ends the code");
    }

    private static final ClassDesc SELF = ClassDesc.of(CancelChecks.class.getName());

    /** `classFile` with the checks. `bytes` finds the class files it names
     *  (`java/util/List`; null when it can't): the verifier's stack maps
     *  are made anew, from which class extends which. */
    static byte[] into(byte[] classFile, Function<String, byte[]> bytes) {
        ClassHierarchyResolver types = ClassHierarchyResolver.ofResourceParsing(c -> {
            byte[] b = bytes.apply(internalName(c));
            return b == null ? null : new ByteArrayInputStream(b);
        }).orElse(ClassHierarchyResolver.defaultResolver()).cached();
        ClassFile cf = ClassFile.of(ClassFile.ClassHierarchyResolverOption.of(types));
        return cf.transformClass(cf.parse(classFile),
            ClassTransform.transformingMethodBodies(CodeTransform.ofStateful(Inserter::new)));
    }

    private static String internalName(ClassDesc c) {
        String d = c.descriptorString();
        return d.substring(1, d.length() - 1);
    }

    private static final class Inserter implements CodeTransform {
        private final Set<Label> passed = new HashSet<>();

        @Override public void atStart(CodeBuilder b) {
            b.invokestatic(SELF, "check", ConstantDescs.MTD_void);
        }

        @Override public void accept(CodeBuilder b, CodeElement e) {
            if (e instanceof LabelTarget l) passed.add(l.label());
            if (e instanceof BranchInstruction j && passed.contains(j.target())) atStart(b);
            if (e instanceof InvokeInstruction i && i.owner().name().equalsString("java/lang/System")
                    && i.name().equalsString("exit")) {
                b.invokestatic(SELF, "exit", i.typeSymbol());
            } else {
                b.with(e);
            }
        }
    }
}
