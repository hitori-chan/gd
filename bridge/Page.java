package bridge;

import java.util.Locale;

import com.google.gson.JsonArray;
import com.google.gson.JsonObject;

import ghidra.util.exception.CancelledException;

/** One page of a filtered list: case-insensitive `filter`, `limit`
 *  (≤ 0 = all) and `count_only` (total only, no rows). `total` counts the
 *  matches seen — all of them unless the page filled first. */
public final class Page {
    @FunctionalInterface
    public interface RowFn {
        JsonObject get() throws Exception;
    }

    final JsonArray rows = new JsonArray();
    final String filter;
    public final int limit;
    final boolean countOnly;
    public int matched;
    /** The page filled while more matches remained. */
    boolean truncated;
    /** Matches whose row could not be built. */
    private int broken;
    private final Req r;

    Page(Req r, int defLimit) {
        this.r = r;
        String f = r.opt("filter");
        filter = f == null || f.isEmpty() ? null : f.toLowerCase(Locale.ROOT);
        limit = r.limit(defLimit);
        countOnly = r.bool("count_only", false);
    }

    /** Does any of the texts contain the filter (no filter: true)? */
    public boolean matches(String... texts) {
        if (filter == null) return true;
        for (String t : texts) if (t != null && t.toLowerCase(Locale.ROOT).contains(filter)) return true;
        return false;
    }

    /** Count one match and build its row when it falls on the page (one that
     *  can't be read is left out, and said). False = the page is full: stop. */
    public boolean add(RowFn row) {
        matched++;
        if (countOnly) return true;
        if (rows.size() >= limit) {
            truncated = true;
            return false;
        }
        try {
            JsonObject o = row.get();
            if (o != null) rows.add(o);
        } catch (Exception e) {
            if (broken++ == 0) e.printStackTrace();
        }
        return true;
    }

    public JsonObject done() throws CancelledException {
        r.checkCancelled();
        if (broken > 0) r.notes.add(broken + " rows left out: they can't be read (the bridge's log says why)");
        JsonObject d = Json.put(Json.rows(rows), "total", matched);
        if (countOnly) d.addProperty("count_only", true);
        if (truncated) d.addProperty("truncated", true);
        return d;
    }
}
