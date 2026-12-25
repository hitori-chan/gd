package bridge.golang;

import java.io.IOException;

import ghidra.app.util.bin.format.golang.rtti.GoName;
import ghidra.app.util.bin.format.golang.rtti.GoRttiMapper;
import ghidra.app.util.bin.format.golang.rtti.types.GoStructField;
import ghidra.app.util.bin.format.golang.rtti.types.GoStructType;
import ghidra.app.util.bin.format.golang.rtti.types.GoType;
import ghidra.program.model.data.DataType;
import ghidra.program.model.data.DataTypeComponent;
import ghidra.program.model.data.Structure;
import ghidra.util.task.TaskMonitor;

/** Each structure field's tag (`json:"id,omitempty"`) as its comment: what
 *  the program calls it where it is written out. */
final class GoTags {
    private GoTags() {}

    /** Set them; how many. */
    static int all(GoRttiMapper go, TaskMonitor m) throws Exception {
        int n = 0;
        for (GoType t : go.getGoTypes().allTypes()) {
            m.checkCancelled();
            if (!(t instanceof GoStructType s)) continue;
            Structure in = null;
            for (GoStructField f : s.getFields()) {
                GoName name = f.getGoName();
                String tag = name == null ? "" : name.getTag();
                if (tag.isEmpty()) continue;
                if (in == null) in = structure(go, s);
                if (in == null) break;
                DataTypeComponent c = in.getDefinedComponentAtOrAfterOffset((int) f.getOffset());
                if (c == null || c.getOffset() != f.getOffset() || !f.getName().equals(c.getFieldName()) || tag.equals(c.getComment())) continue;
                c.setComment(tag);
                n++;
            }
        }
        return n;
    }

    /** The program's own type for it; null when it has none. */
    private static Structure structure(GoRttiMapper go, GoStructType t) throws IOException {
        DataType d = go.getGoTypes().getDataType(t);
        return d != null && go.getDTM().getDataType(d.getDataTypePath()) instanceof Structure s ? s : null;
    }
}
