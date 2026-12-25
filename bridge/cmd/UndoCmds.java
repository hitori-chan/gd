package bridge.cmd;

import com.google.gson.JsonArray;
import com.google.gson.JsonObject;

import bridge.Err;
import bridge.Json;
import bridge.Registry;
import bridge.Req;

import ghidra.framework.model.TransactionInfo;
import ghidra.program.model.listing.Program;
import ghidra.util.Swing;

/** Undo and redo: Ghidra's own history of the program's transactions, one
 *  per write. Analysis leaves none behind (ProgramCmds clears it), so the
 *  history is the writes made since the program opened. In a GUI it is the
 *  one its Undo has, the user's edits and analyses in it. */
public final class UndoCmds {
    private UndoCmds() {}

    public static void register(Registry r) {
        r.prog("undo", "Undo the last n writes (redo: bring back what undo reverted; list: the writes)", UndoCmds::undo);
    }

    private static JsonObject undo(Req r) throws Exception {
        Program p = r.p;
        if (r.bool("list", false)) {
            JsonArray rows = new JsonArray();
            int n = 0;
            for (String w : p.getAllUndoNames()) rows.add(Json.obj("n", ++n, "write", w));
            return Json.rows(rows);
        }
        boolean redo = r.bool("redo", false);
        int n = r.integer("n", 1);
        if (n < 1) throw Err.badArgs("n must be 1 or more");
        JsonArray done = new JsonArray();
        for (int i = 0; i < n; i++) {
            settled(r);
            String name = step(p, redo);
            if (name == null) break;
            done.add(name);
        }
        if (done.isEmpty()) {
            throw Err.badState(redo ? "nothing to redo" : "nothing to undo")
                .hint(redo ? null : "the history starts when the bridge opens the program, and again with each save");
        }
        return Json.obj(redo ? "redone" : "undone", done);
    }

    /** Wait for Ghidra's own open transaction: in its GUI an analysis or an
     *  edit may be at work, and nothing is undone before it ends. */
    private static void settled(Req r) throws Exception {
        TransactionInfo t = r.p.getCurrentTransactionInfo();
        for (int i = 0; t != null && i < 50; i++) { // 5 s
            r.checkCancelled();
            Thread.sleep(100);
            t = r.p.getCurrentTransactionInfo();
        }
        if (t != null) {
            throw Err.badState("Ghidra is changing the program: " + t.getDescription()).hint("try again when it is done");
        }
    }

    /** Undo or redo one write, where Ghidra's own undo runs: in a GUI on
     *  the Swing thread, as its tools go back with it. Its name; null: there
     *  is none. */
    private static String step(Program p, boolean redo) throws Exception {
        String[] name = new String[1];
        Exception[] failed = new Exception[1];
        Swing.runNow(() -> {
            if (redo ? !p.canRedo() : !p.canUndo()) return;
            name[0] = redo ? p.getRedoName() : p.getUndoName();
            try {
                if (redo) p.redo();
                else p.undo();
            } catch (Exception e) {
                failed[0] = e;
            }
        });
        if (failed[0] != null) throw failed[0];
        return name[0];
    }
}
