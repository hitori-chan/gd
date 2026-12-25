package bridge.work;

import java.util.Collections;
import java.util.HashMap;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.TreeSet;

import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressRange;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.data.DataType;
import ghidra.program.model.data.DataUtilities;
import ghidra.program.model.data.DataUtilities.ClearDataMode;
import ghidra.program.model.lang.Register;
import ghidra.program.model.lang.RegisterValue;
import ghidra.program.model.listing.Bookmark;
import ghidra.program.model.listing.CodeUnitComments;
import ghidra.program.model.listing.CommentType;
import ghidra.program.model.listing.ContextChangeException;
import ghidra.program.model.listing.Data;
import ghidra.program.model.listing.Listing;
import ghidra.program.model.listing.Program;
import ghidra.program.model.util.CodeUnitInsertionException;
import ghidra.program.model.util.PropertyMap;
import ghidra.program.model.util.PropertyMapManager;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

/** What people set at addresses, kept while Ghidra clears code, which takes
 *  along all that is there: comments, tags, the types they applied, and what
 *  gd noted of their work. Also how the code is to be read again: as Thumb,
 *  say, which the context register has. */
public final class Kept {
    private record Typed(DataType type, int length) {}

    private final Program p;
    private final Map<Address, CodeUnitComments> comments = new LinkedHashMap<>();
    private final Map<Address, TreeSet<String>> tags = new HashMap<>();
    private final Map<Address, Typed> data = new HashMap<>();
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
        for (Address a : Baseline.applied(p).getAddresses(true)) {
            m.checkCancelled();
            Data d = l.getDefinedDataAt(a);
            if (d != null) data.put(a, new Typed(d.getDataType(), d.getLength()));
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
        comments.forEach((a, c) -> {
            for (CommentType t : CommentType.values()) {
                if (c.getComment(t) != null && l.getComment(t, a) == null) l.setComment(a, t, c.getComment(t));
            }
        });
        tags.forEach((a, all) -> all.forEach(tag -> Tags.add(p, a, null, tag)));
        data.forEach((a, d) -> {
            if (l.getDefinedDataAt(a) != null) return;
            try {
                DataUtilities.createData(p, a, d.type(), d.length(), ClearDataMode.CHECK_FOR_SPACE);
            } catch (CodeUnitInsertionException e) {
                // something else is there now
            }
        });
        notes.forEach((name, all) -> {
            PropertyMap<?> map = p.getUsrPropertyManager().getPropertyMap(name);
            all.forEach((a, value) -> {
                if (!map.hasProperty(a)) map.add(a, value);
            });
        });
    }
}
