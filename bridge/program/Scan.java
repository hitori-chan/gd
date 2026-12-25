package bridge.program;

import java.util.Arrays;
import java.util.List;

import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.Memory;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.util.task.TaskMonitor;

/** A search of a program's bytes for any number of patterns, in one pass
 *  over its memory. */
public final class Scan {
    private Scan() {}

    /** Bytes that match where `byte & mask == value`: 0 bits of the mask
     *  match anything (`4?` is 40/f0). */
    public record Pattern(byte[] value, byte[] mask) {
        public static Pattern exact(byte[] value) {
            byte[] mask = new byte[value.length];
            Arrays.fill(mask, (byte) 0xff);
            return new Pattern(value, mask);
        }

        public int length() {
            return value.length;
        }

        private boolean at(byte[] b, int i) {
            for (int j = 0; j < value.length; j++) if ((b[i + j] & mask[j]) != value[j]) return false;
            return true;
        }
    }

    public interface Hit {
        /** Pattern `which` matches at `at`; false stops the search. */
        boolean at(int which, Address at) throws Exception;
    }

    private static final int CHUNK = 1 << 20;

    /** Where `patterns` match in the program's initialized memory (code
     *  too, the EXTERNAL block not), by address, then in their order. Read
     *  a chunk at a time, each with the next one's start. */
    public static void run(Program p, List<Pattern> patterns, TaskMonitor m, Hit hit) throws Exception {
        int longest = 1;
        int[][] by = new int[256][]; // a first byte → the patterns it may start
        for (int b = 0; b < 256; b++) {
            int first = b;
            by[b] = java.util.stream.IntStream.range(0, patterns.size())
                .filter(k -> (first & patterns.get(k).mask[0]) == (patterns.get(k).value[0] & 0xff)).toArray();
        }
        for (Pattern x : patterns) longest = Math.max(longest, x.length());
        Memory mem = p.getMemory();
        byte[] buf = new byte[CHUNK + longest - 1];
        for (MemoryBlock b : mem.getBlocks()) {
            if (!b.isInitialized() || b.isExternalBlock()) continue;
            for (long off = 0; off < b.getSize(); off += CHUNK) {
                m.checkCancelled();
                int got;
                try {
                    got = mem.getBytes(b.getStart().add(off), buf, 0, (int) Math.min(buf.length, b.getSize() - off));
                } catch (Exception e) {
                    continue; // no bytes there
                }
                for (int i = 0, end = Math.min(CHUNK, got); i < end; i++) {
                    for (int k : by[buf[i] & 0xff]) {
                        Pattern x = patterns.get(k);
                        if (i + x.length() <= got && x.at(buf, i) && !hit.at(k, b.getStart().add(off + i))) return;
                    }
                }
            }
        }
    }
}
