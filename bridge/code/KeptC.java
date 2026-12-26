package bridge.code;

import java.io.BufferedInputStream;
import java.io.BufferedOutputStream;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.util.HashMap;
import java.util.Map;

import bridge.Programs;

import ghidra.framework.model.DomainFile;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Program;

/** CIndex's C on disk, for the bridges after this one: a file per program in
 *  the project's own directory (`PROJECT.rep/gd/`), so it moves and goes
 *  with the project. It is of one save, made by one build of the bridge;
 *  of any other it isn't read. */
public final class KeptC {
    private static final int MAGIC = 0x67644331; // "gdC1"

    private final Path file;
    private final String build;
    private final DomainFile df;
    /** The save the program was opened from; none of one a GUI changed
     *  since. */
    private String save;

    public KeptC(DomainFile df, Program p, String build) {
        this.df = df;
        this.build = build;
        file = path(df);
        save = p.isChanged() ? "" : save();
    }

    private static Path path(DomainFile df) {
        return df.getProjectLocator().getProjectDir().toPath().resolve("gd").resolve(df.getFileID() + ".c");
    }

    /** Which save the program's file holds now. */
    private String save() {
        return build + " " + Programs.save(df);
    }

    /** The program wasn't saved since the C on disk was read or written. */
    boolean current() {
        return save.equals(save());
    }

    public boolean exists() {
        return Files.isRegularFile(file);
    }

    /** Before `df` is deleted. */
    public static void delete(DomainFile df) {
        try {
            Files.deleteIfExists(path(df));
        } catch (IOException e) {
            System.err.println("bridge: " + path(df) + " not deleted: " + e);
        }
    }

    /** The C kept of the save the program was opened from; empty when there
     *  is none. */
    Map<Address, CIndex.Kept> read(Program p) {
        Map<Address, CIndex.Kept> out = new HashMap<>();
        try (DataInputStream i = new DataInputStream(new BufferedInputStream(Files.newInputStream(file), 1 << 16))) {
            if (i.readInt() != MAGIC || !i.readUTF().equals(save)) return out;
            long most = Files.size(file); // no count is more
            String[] types = new String[count(i, most)];
            for (int k = 0; k < types.length; k++) types[k] = CCode.string(i);
            for (int n = i.readInt(); n > 0; n--) {
                Address at = p.getAddressFactory().getAddress(i.readUTF());
                int size = i.readInt();
                byte[] code = size < 0 ? null : i.readNBytes(size);
                long[] names = new long[count(i, most)];
                for (int k = 0; k < names.length; k++) names[k] = i.readLong();
                String[] of = new String[count(i, most)];
                for (int k = 0; k < of.length; k++) of[k] = types[i.readInt()];
                boolean second = i.readBoolean();
                String failed = CCode.string(i);
                int secs = i.readInt();
                if (at == null || size >= 0 && code.length != size) throw new IOException("not whole");
                out.put(at, new CIndex.Kept(code, names, of, second, failed, secs));
            }
            return out;
        } catch (IOException | RuntimeException e) { // it can be made again
            if (exists()) System.err.println("bridge: " + file + " not read: " + e);
            return new HashMap<>();
        }
    }

    private static int count(DataInputStream i, long most) throws IOException {
        int n = i.readInt();
        if (n < 0 || n > most) throw new IOException("bad count " + n);
        return n;
    }

    /** Keep `made`, the C of the program as its file has it. */
    void write(Map<Address, CIndex.Kept> made) {
        Path part = null;
        try {
            if (made.isEmpty()) {
                Files.deleteIfExists(file);
                return;
            }
            Files.createDirectories(file.getParent());
            part = Files.createTempFile(file.getParent(), "c", ".part");
            Map<String, Integer> types = new HashMap<>();
            String now = save();
            try (DataOutputStream o = new DataOutputStream(new BufferedOutputStream(Files.newOutputStream(part), 1 << 16))) {
                o.writeInt(MAGIC);
                o.writeUTF(now);
                for (CIndex.Kept k : made.values()) for (String t : k.types()) types.putIfAbsent(t, types.size());
                String[] in = new String[types.size()];
                types.forEach((t, k) -> in[k] = t);
                o.writeInt(in.length);
                for (String t : in) CCode.string(o, t);
                o.writeInt(made.size());
                for (Map.Entry<Address, CIndex.Kept> e : made.entrySet()) {
                    CIndex.Kept k = e.getValue();
                    o.writeUTF(e.getKey().toString(true));
                    o.writeInt(k.code() == null ? -1 : k.code().length);
                    if (k.code() != null) o.write(k.code());
                    o.writeInt(k.names().length);
                    for (long a : k.names()) o.writeLong(a);
                    o.writeInt(k.types().length);
                    for (String t : k.types()) o.writeInt(types.get(t));
                    o.writeBoolean(k.second());
                    CCode.string(o, k.failed());
                    o.writeInt(k.secs());
                }
            }
            Files.move(part, file, StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING);
            save = now;
        } catch (IOException | RuntimeException e) { // a full disk costs time later, no work
            System.err.println("bridge: " + file + " not written: " + e);
            try {
                if (part != null) Files.deleteIfExists(part);
            } catch (IOException ignored) {}
        }
    }
}
