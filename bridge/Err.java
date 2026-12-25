package bridge;

import java.io.IOException;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

import com.google.gson.JsonArray;
import com.google.gson.JsonObject;

import ghidra.util.exception.UsrException;

/** A domain error with a stable wire code (unchecked: the lane turns it into
 *  an error reply). */
public final class Err extends RuntimeException {

    /** Wire error codes; the CLI mirrors them in `error::Code`. */
    public enum Code {
        UNKNOWN_CMD, BAD_ARGS, NO_PROGRAM, NOT_FOUND, CANCELLED, BUSY, IO, BAD_STATE, UNAUTHORIZED, INTERNAL;

        final String wire = name().toLowerCase(Locale.ROOT);
    }

    public final Code code;
    /** Ways on, each printed as a `tip:` line. */
    final List<String> hints = new ArrayList<>();
    /** `gd java`'s: what the code printed before it failed, and the lines of
     *  it that are wrong ({line, msg}). */
    public String output;
    public JsonArray at;

    public Err(Code code, String msg) {
        super(msg);
        this.code = code;
    }

    /** This error with a way on (none when `h` is null or empty). */
    public Err hint(String h) {
        if (h != null && !h.isEmpty()) hints.add(h);
        return this;
    }

    /** This error with the ways on that `from` has, or `other`. */
    public Err hint(Exception from, String other) {
        if (from instanceof Err e && !e.hints.isEmpty()) hints.addAll(e.hints);
        else hint(other);
        return this;
    }

    /** An answer's row for the one of several targets that failed: `at` is
     *  the row's name for it. */
    public JsonObject row(String at, String target) {
        JsonObject r = Json.obj(at, target, "error", getMessage());
        if (!hints.isEmpty()) r.addProperty("hint", String.join("; ", hints));
        return r;
    }

    public static Err badArgs(String msg) { return new Err(Code.BAD_ARGS, msg); }
    public static Err notFound(String msg) { return new Err(Code.NOT_FOUND, msg); }
    public static Err badState(String msg) { return new Err(Code.BAD_STATE, msg); }
    static Err noProgram(String msg) { return new Err(Code.NO_PROGRAM, msg); }
    static Err io(String msg) { return new Err(Code.IO, msg); }
    public static Err internal(String msg) { return new Err(Code.INTERNAL, msg); }

    /** The code for an exception a handler let escape. */
    static Code codeFor(Throwable t) {
        // Ghidra's for what the user gave it: a name taken or malformed, an
        // address outside memory.
        if (t instanceof UsrException || t instanceof IllegalArgumentException) return Code.BAD_ARGS;
        return t instanceof IOException ? Code.IO : Code.INTERNAL;
    }
}
