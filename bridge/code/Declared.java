package bridge.code;

import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import java.util.stream.Stream;

import bridge.Req;
import bridge.work.Baseline;

import ghidra.app.decompiler.ClangLine;
import ghidra.app.decompiler.ClangNode;
import ghidra.app.decompiler.ClangToken;
import ghidra.app.decompiler.ClangVariableDecl;
import ghidra.app.decompiler.ClangVariableToken;
import ghidra.app.decompiler.DecompileResults;
import ghidra.program.model.data.DataType;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.LocalVariableImpl;
import ghidra.program.model.listing.Parameter;
import ghidra.program.model.listing.Variable;
import ghidra.program.model.symbol.SourceType;
import ghidra.util.exception.DuplicateNameException;
import ghidra.util.exception.InvalidInputException;

/** The comments people gave a function's variables, which Ghidra keeps and
 *  its C leaves out: each beside its variable's declaration. */
public final class Declared {
    private Declared() {}

    /** `c`, whose lines are `lines`, with them: at the ends of lines, which
     *  so keep their numbers. An argument's says whose it is. */
    public static String noted(DecompileResults dr, List<ClangLine> lines, String c) {
        Map<String, Variable> noted = new HashMap<>();
        for (Variable v : dr.getFunction().getAllVariables()) if (comment(v) != null) noted.put(v.getName(), v);
        if (noted.isEmpty()) return c;
        Map<Integer, String> at = new TreeMap<>(); // a line → what goes behind it
        for (ClangLine line : lines) {
            for (ClangToken t : line.getAllTokens()) {
                Variable v = t instanceof ClangVariableToken && declares(t) ? noted.remove(t.getText()) : null;
                if (v == null) continue;
                String text = comment(v).strip().replaceAll("\\s*\\R\\s*", " ");
                at.merge(line.getLineNumber() - 1, v instanceof Parameter ? v.getName() + ": " + text : text, (a, b) -> a + "; " + b);
            }
        }
        String[] all = c.split("\n", -1);
        at.forEach((n, text) -> all[n] += "  // " + text);
        return String.join("\n", all);
    }

    private static boolean declares(ClangToken t) {
        for (ClangNode up = t.Parent(); up != null; up = up.Parent()) if (up instanceof ClangVariableDecl) return true;
        return false;
    }

    /** What someone said of `v`, or null: a comment may be an analysis's. */
    public static String comment(Variable v) {
        String c = v == null ? null : v.getComment();
        return c == null || Baseline.ownComment(v) ? null : c;
    }

    /** Run `body`, which has Ghidra make `f`'s arguments anew, without their
     *  comments; and give those back. */
    public static void keepingComments(Function f, Req.Body body) throws Exception {
        List<String> comments = passed(f).stream().map(Parameter::getComment).toList();
        body.run();
        List<Parameter> now = passed(f);
        for (int i = 0; i < Math.min(comments.size(), now.size()); i++) if (comments.get(i) != null) now.get(i).setComment(comments.get(i));
    }

    /** Run `body`, which has Ghidra make `f`'s variables on the stack anew,
     *  without their comments; and give those back, with a variable that
     *  isn't made again. */
    public static void keepingLocals(Function f, Runnable body) {
        List<Noted> noted = Stream.of(f.getLocalVariables()).filter(v -> v.isStackVariable() && v.getComment() != null)
            .map(v -> new Noted(v.getName(), v.getDataType(), v.getStackOffset(), v.getSource(), v.getComment())).toList();
        body.run();
        for (Noted n : noted) {
            Variable now = Stream.of(f.getLocalVariables()).filter(v -> v.isStackVariable() && v.getStackOffset() == n.offset()).findFirst().orElse(null);
            try {
                if (now == null) now = f.addLocalVariable(new LocalVariableImpl(n.name(), n.type(), n.offset(), f.getProgram(), n.source()), n.source());
                if (now.getComment() == null) now.setComment(n.comment());
            } catch (InvalidInputException | DuplicateNameException e) {
                // another has its place
            }
        }
    }

    private record Noted(String name, DataType type, int offset, SourceType source, String comment) {}

    /** The arguments a prototype lists. */
    private static List<Parameter> passed(Function f) {
        return Stream.of(f.getParameters()).filter(a -> !a.isAutoParameter()).toList();
    }

    /** The variable `name` as the database has it, or null. */
    public static Variable of(Function f, String name) {
        for (Variable v : f.getAllVariables()) if (v.getName().equals(name)) return v;
        return null;
    }
}
