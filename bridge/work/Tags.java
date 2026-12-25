package bridge.work;

import java.util.Iterator;
import java.util.List;
import java.util.TreeMap;
import java.util.TreeSet;

import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Bookmark;
import ghidra.program.model.listing.BookmarkManager;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionManager;
import ghidra.program.model.listing.FunctionTag;
import ghidra.program.model.listing.FunctionTagManager;
import ghidra.program.model.listing.Program;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

/** Tags: words on addresses, to track work. A function's are Ghidra's own;
 *  another address's are bookmarks of a type of their own, a category per
 *  tag. */
public final class Tags {
    private static final String TYPE = "Tag";

    private Tags() {}

    /** Every tagged address's, in order. */
    public static TreeMap<Address, TreeSet<String>> all(Program p, TaskMonitor m) throws CancelledException {
        TreeMap<Address, TreeSet<String>> out = new TreeMap<>();
        FunctionManager fm = p.getFunctionManager();
        for (Iterator<Function> it : List.of(fm.getFunctions(true), fm.getExternalFunctions())) {
            while (it.hasNext()) {
                m.checkCancelled();
                Function f = it.next();
                for (FunctionTag t : f.getTags()) out.computeIfAbsent(f.getEntryPoint(), k -> new TreeSet<>()).add(t.getName());
            }
        }
        for (var it = p.getBookmarkManager().getBookmarksIterator(TYPE); it.hasNext(); ) {
            m.checkCancelled();
            Bookmark b = it.next();
            out.computeIfAbsent(b.getAddress(), k -> new TreeSet<>()).add(b.getCategory());
        }
        return out;
    }

    /** Those at `a`, where `f` starts, or null. */
    public static TreeSet<String> at(Program p, Address a, Function f) {
        TreeSet<String> out = new TreeSet<>();
        if (f != null) for (FunctionTag t : f.getTags()) out.add(t.getName());
        for (Bookmark b : p.getBookmarkManager().getBookmarks(a, TYPE)) out.add(b.getCategory());
        return out;
    }

    public static void add(Program p, Address a, Function f, String tag) {
        if (f == null) {
            p.getBookmarkManager().setBookmark(a, TYPE, tag, "");
            return;
        }
        FunctionTagManager tags = p.getFunctionManager().getFunctionTagManager();
        if (tags.getFunctionTag(tag) == null) tags.createFunctionTag(tag, null);
        f.addTag(tag);
    }

    public static void remove(Program p, Address a, Function f, String tag) {
        if (f != null) f.removeTag(tag);
        BookmarkManager marks = p.getBookmarkManager();
        Bookmark b = marks.getBookmark(a, TYPE, tag);
        if (b != null) marks.removeBookmark(b);
    }
}
