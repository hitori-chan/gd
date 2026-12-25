package bridge.objc;

import java.util.*;

import com.google.gson.JsonArray;
import com.google.gson.JsonObject;

import bridge.Json;
import bridge.program.Names;

import ghidra.program.model.listing.Program;

/** Objective-C classes in `class ls|get|slots|fields`, each command meaning
 *  what it does for a C++ class: the classes and what they derive from;
 *  what a call through the class reaches, by selector where C++ has a
 *  slot; the object's members. */
public final class ClassRows {
    private ClassRows() {}

    /** Every class's row, by name: `kind` tells it from a C++ one. A class
     *  of another image is one when a category here adds to it: `outside`,
     *  its superclass and size unknown. */
    public static Map<String, JsonObject> all(Program p) {
        Map<String, JsonObject> out = new TreeMap<>();
        for (Metadata.Cls c : Metadata.of(p).classes.values()) {
            JsonObject row = Json.obj("class", c.name, "kind", "objc", "bases", c.base == null ? null : strings(List.of(c.base)),
                "size", c.at == null ? null : c.size, "object", c.at, "methods", c.methods.size(),
                "ivars", c.ivars.isEmpty() ? null : c.ivars.size());
            if (!c.protocols.isEmpty()) row.add("protocols", strings(c.protocols));
            if (!c.categories.isEmpty()) row.add("categories", strings(c.categories));
            if (c.at == null) row.addProperty("outside", true);
            out.put(c.name, row);
        }
        return out;
    }

    /** One row per method of the class and its categories, as the runtime
     *  finds them: `slot`, the selector; null for no such class. */
    public static JsonArray slots(Program p, String cls) {
        Metadata.Cls c = Metadata.of(p).classes.get(cls);
        if (c == null) return null;
        JsonArray rows = new JsonArray();
        for (Metadata.Method m : c.methods) {
            rows.add(Json.obj("slot", m.selector(), "target", Names.locOf(p, m.at()), "address", m.at(),
                "type", TypeCode.declaration(p, m)));
        }
        return rows;
    }

    /** An instance variable, its type as C writes it. */
    public record Member(String name, String type, int size) {}

    /** The variables a class declares, by their offset; none for another
     *  language's class. */
    public static NavigableMap<Long, Member> members(Program p, String cls) {
        NavigableMap<Long, Member> out = new TreeMap<>();
        Metadata.Cls c = Metadata.of(p).classes.get(cls);
        for (Metadata.Ivar v : c == null ? List.<Metadata.Ivar>of() : c.ivars) {
            out.putIfAbsent(v.offset(), new Member(v.name(), TypeCode.c(p, v.type()), v.size()));
        }
        return out;
    }

    private static JsonArray strings(Collection<String> all) {
        JsonArray out = new JsonArray();
        all.forEach(out::add);
        return out;
    }
}
