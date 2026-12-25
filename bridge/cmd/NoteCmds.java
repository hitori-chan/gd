package bridge.cmd;

import java.util.*;
import java.util.function.BiFunction;

import com.google.gson.JsonArray;
import com.google.gson.JsonObject;

import bridge.Err;
import bridge.Json;
import bridge.Page;
import bridge.Registry;
import bridge.Req;
import bridge.program.Names;
import bridge.program.Prog;
import bridge.recover.Linux;
import bridge.work.Tags;

import ghidra.program.model.address.Address;
import ghidra.program.model.listing.CommentType;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Listing;
import ghidra.program.model.listing.Program;

/** Annotations: tags and comments. */
public final class NoteCmds {
    private NoteCmds() {}

    /** In listing order: above the code unit, then beside it, then below. */
    public static final CommentType[] ALL_COMMENTS = {CommentType.PLATE, CommentType.PRE, CommentType.EOL,
        CommentType.REPEATABLE, CommentType.POST};

    /** Comment kinds as gd names them: where each shows. */
    private static final Map<String, CommentType> KINDS = Map.of(
        "line", CommentType.EOL, "repeatable", CommentType.REPEATABLE, "func", CommentType.PLATE,
        "dec", CommentType.PRE, "post", CommentType.POST);

    public static void register(Registry r) {
        r.prog("tags", "Tagged addresses, or those with a tag", NoteCmds::tags);
        r.prog("tag_add", "Tag a function or another address", NoteCmds::tagAdd);
        r.prog("tag_remove", "Remove the tags at an address (none named: all)", NoteCmds::tagRemove);
        r.prog("comments", "List comments", NoteCmds::comments);
        r.prog("comment_set", "Set a comment (line, repeatable, func, dec, post) at an address", NoteCmds::commentSet);
        r.prog("comment_delete", "Delete the comments at an address (kind: one of them)", NoteCmds::commentDelete);
    }

    // ── tags ───────────────────────────────────────────────────────────────

    /** Rows per tagged address: {address, loc, tags}; `tag`: only those
     *  with it. */
    private static JsonObject tags(Req r) throws Exception {
        String want = r.opt("tag");
        Page pg = r.page(1000);
        for (Map.Entry<Address, TreeSet<String>> e : Tags.all(r.p, r.m).entrySet()) {
            if (want != null && !e.getValue().contains(want)) continue;
            JsonArray names = new JsonArray();
            e.getValue().forEach(names::add);
            if (!pg.add(() -> Json.obj("address", e.getKey(), "loc", Names.locOf(r.p, e.getKey()), "tags", names))) break;
        }
        return pg.done();
    }

    private static JsonObject tagAdd(Req r) throws Exception {
        String[] tags = r.strs("tags");
        if (r.opt("target") == null || tags == null || tags.length == 0) throw Err.badArgs("target and tags required");
        for (String t : tags) if (t.isBlank()) throw Err.badArgs("an empty tag");
        return change(r, "Tag ", "added", (a, f) -> {
            List<String> added = new ArrayList<>(new LinkedHashSet<>(Arrays.asList(tags)));
            added.removeAll(Tags.at(r.p, a, f));
            for (String t : added) Tags.add(r.p, a, f, t);
            return added;
        });
    }

    private static JsonObject tagRemove(Req r) throws Exception {
        String[] tags = r.strs("tags");
        if (r.opt("target") == null) throw Err.badArgs("target required");
        return change(r, "Untag ", "removed", (a, f) -> {
            Set<String> gone = Tags.at(r.p, a, f);
            if (tags != null && tags.length > 0) gone.retainAll(Arrays.asList(tags));
            for (String t : gone) Tags.remove(r.p, a, f, t);
            return gone;
        });
    }

    /** What `does` does to the tags at `target`, a function's or, in one or
     *  in data, an address's. */
    private static JsonObject change(Req r, String verb, String done, BiFunction<Address, Function, Collection<String>> does) throws Exception {
        Function named = null;
        try {
            named = r.functionExact("target");
        } catch (Err e) {
            // an address, or nothing: memAddr says so
        }
        // an import has no address in memory
        Address a = named != null && named.isExternal() ? named.getEntryPoint() : r.memAddr("target");
        Function f = named != null && named.isExternal() ? named : r.p.getFunctionManager().getFunctionAt(a);
        String loc = f == null ? Names.locOf(r.p, a) : Names.qn(f);
        JsonArray which = new JsonArray();
        r.note(verb + (loc == null ? a : loc), () -> does.apply(a, f).forEach(which::add));
        return Json.obj("address", a, "loc", loc, done, which);
    }

    // ── comments ───────────────────────────────────────────────────────────

    public static String kindOf(CommentType ct) {
        for (Map.Entry<String, CommentType> e : KINDS.entrySet()) {
            if (e.getValue() == ct) return e.getKey();
        }
        return ct.name().toLowerCase(Locale.ROOT);
    }

    private static CommentType kind(String k) {
        CommentType ct = KINDS.get(k.toLowerCase(Locale.ROOT));
        if (ct == null) throw Err.badArgs("unknown comment kind: " + k).hint("kinds: line, repeatable, func, dec, post");
        return ct;
    }

    /** Comments in address order (each address's kinds in listing order);
     *  the loader's (Prog.loaderNote) and Linux's only with `all`. */
    private static JsonObject comments(Req r) throws Exception {
        Program p = r.p;
        Page pg = r.page(1000);
        boolean all = r.bool("all", false);
        Listing l = p.getListing();
        Map<Address, String> linuxs = all ? Map.of() : Linux.says(p, r.m);
        outer:
        for (Address a : l.getCommentAddressIterator(p.getMemory(), true)) {
            r.checkCancelled();
            if (!all && Prog.loaderNote(p, a)) continue;
            for (CommentType ct : ALL_COMMENTS) {
                String c = l.getComment(ct, a);
                if (c == null || c.isEmpty() || !pg.matches(c) || ct == CommentType.EOL && c.equals(linuxs.get(a))) continue;
                if (!pg.add(() -> Json.obj("address", a, "loc", Names.locOf(p, a), "kind", kindOf(ct), "text", c))) break outer;
            }
        }
        return pg.done();
    }

    private static JsonObject commentSet(Req r) throws Exception {
        String text = r.opt("text"), k = r.opt("kind");
        if (r.opt("address") == null || text == null) throw Err.badArgs("address and text required");
        Address asked = r.memAddr("address"), addr = commented(r.p, asked);
        CommentType ct = k == null ? CommentType.EOL : kind(k);
        r.note("Set comment at " + addr, () -> r.p.getListing().setComment(addr, ct, text));
        if (!addr.equals(asked)) r.notes.add(asked + " is inside the instruction at " + addr + ": the comment is on that");
        return Json.obj("address", addr, "kind", kindOf(ct));
    }

    /** Where a comment on `a` goes: inside an instruction no listing has a
     *  line for it, so on that. */
    private static Address commented(Program p, Address a) {
        Instruction in = p.getListing().getInstructionContaining(a);
        return in == null ? a : in.getAddress();
    }

    private static JsonObject commentDelete(Req r) throws Exception {
        Address addr = commented(r.p, r.addr("address"));
        String k = r.opt("kind");
        CommentType[] kinds = k == null ? ALL_COMMENTS : new CommentType[] {kind(k)};
        JsonArray removed = new JsonArray();
        r.note("Remove comments at " + addr, () -> {
            for (CommentType ct : kinds) {
                String c = r.p.getListing().getComment(ct, addr);
                if (c == null || c.isEmpty()) continue;
                r.p.getListing().setComment(addr, ct, null);
                removed.add(kindOf(ct));
            }
        });
        return Json.obj("address", addr, "removed", removed);
    }
}
