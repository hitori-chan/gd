package bridge.work;

import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.TreeSet;
import java.util.function.LongPredicate;

import ghidra.program.disassemble.Disassembler;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressRange;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.lang.Register;
import ghidra.program.model.lang.RegisterValue;
import ghidra.program.model.listing.Bookmark;
import ghidra.program.model.listing.BookmarkManager;
import ghidra.program.model.listing.BookmarkType;
import ghidra.program.model.listing.CodeUnitComments;
import ghidra.program.model.listing.CommentType;
import ghidra.program.model.listing.ContextChangeException;
import ghidra.program.model.listing.Listing;
import ghidra.program.model.listing.Program;
import ghidra.program.model.util.PropertyMap;
import ghidra.program.model.util.PropertyMapManager;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

/** What people set at addresses, kept while Ghidra clears code, which takes
 *  along all that is there: comments, tags, and what gd noted of their work.
 *  And the relocations its loader noted that it couldn't apply.
 *  Also how the code is to be read again: as Thumb, say, which the context
 *  register has. */
public final class Kept {
    private final Program p;
    private final Map<Address, CodeUnitComments> comments = new LinkedHashMap<>();
    private final Map<Address, TreeSet<String>> tags = new HashMap<>();
    private record Failed(Address at, String category, String why) {}

    private final List<Failed> failed = new ArrayList<>();
    private final Map<String, Map<Address, Object>> notes = new HashMap<>();
    private final Register context;
    private final Map<AddressRange, RegisterValue> modes = new LinkedHashMap<>();

    public Kept(Program p, TaskMonitor m) throws CancelledException {
        this.p = p;
        Listing l = p.getListing();
        for (Address a : l.getCommentAddressIterator(p.getMemory(), true)) {
            m.checkCancelled();
            comments.put(a, l.getAllComments(a));
        }
        for (Iterator<Bookmark> it = p.getBookmarkManager().getBookmarksIterator(Tags.TYPE); it.hasNext(); ) {
            Bookmark b = it.next();
            tags.computeIfAbsent(b.getAddress(), k -> new TreeSet<>()).add(b.getCategory());
        }
        for (Iterator<Bookmark> it = p.getBookmarkManager().getBookmarksIterator(BookmarkType.ERROR); it.hasNext(); ) {
            m.checkCancelled();
            Bookmark b = it.next();
            if (!b.getCategory().equals(Disassembler.ERROR_BOOKMARK_CATEGORY)) failed.add(new Failed(b.getAddress(), b.getCategory(), b.getComment()));
        }
        PropertyMapManager maps = p.getUsrPropertyManager();
        for (Iterator<String> it = maps.propertyManagers(); it.hasNext(); ) {
            String name = it.next();
            if (!name.startsWith("gd ")) continue;
            Map<Address, Object> all = new HashMap<>();
            PropertyMap<?> map = maps.getPropertyMap(name);
            for (Address a : map.getPropertyIterator()) {
                m.checkCancelled();
                all.put(a, map.get(a));
            }
            notes.put(name, all);
        }
        context = p.getLanguage().getContextBaseRegister();
        for (Iterator<AddressRange> it = modes(); it.hasNext(); ) {
            m.checkCancelled();
            AddressRange at = it.next();
            modes.put(at, p.getProgramContext().getNonDefaultValue(context, at.getMinAddress()));
        }
    }

    /** Where the context isn't the language's default: a range per value. */
    private Iterator<AddressRange> modes() {
        if (context == null || context == Register.NO_CONTEXT) return Collections.emptyIterator();
        return p.getProgramContext().getRegisterValueAddressRanges(context);
    }

    /** Set again what is gone of it (in a transaction). */
    public void back() {
        Listing l = p.getListing();
        AddressSet now = new AddressSet();
        modes().forEachRemaining(now::add);
        modes.forEach((at, value) -> {
            for (AddressRange gone : new AddressSet(at).subtract(now)) {
                try {
                    p.getProgramContext().setRegisterValue(gone.getMinAddress(), gone.getMaxAddress(), value);
                } catch (ContextChangeException e) {
                    // read again already, by a mode of its own
                }
            }
        });
        List<Runnable> theirs = new ArrayList<>(), found = new ArrayList<>();
        LongPredicate byHand = Baseline.byHand(p);
        comments.forEach((a, c) -> {
            for (CommentType t : CommentType.values()) {
                if (c.getComment(t) == null || l.getComment(t, a) != null) continue;
                (Baseline.byHand(l, a, t, byHand) ? theirs : found).add(() -> l.setComment(a, t, c.getComment(t)));
            }
        });
        if (!found.isEmpty()) Baseline.again(p, () -> found.forEach(Runnable::run));
        theirs.forEach(Runnable::run);
        BookmarkManager marks = p.getBookmarkManager();
        for (Failed f : failed) {
            if (marks.getBookmark(f.at, BookmarkType.ERROR, f.category) == null) marks.setBookmark(f.at, BookmarkType.ERROR, f.category, f.why);
        }
        tags.forEach((a, all) -> all.forEach(tag -> Tags.add(p, a, null, tag)));
        notes.forEach((name, all) -> {
            PropertyMap<?> map = p.getUsrPropertyManager().getPropertyMap(name);
            all.forEach((a, value) -> {
                if (!map.hasProperty(a)) map.add(a, value);
            });
        });
    }
}
