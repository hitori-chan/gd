package bridge.program;

import java.util.Arrays;
import java.util.List;
import java.util.ArrayList;

import bridge.Err;
import bridge.Req;

import ghidra.program.database.mem.AddressSourceInfo;
import ghidra.program.database.mem.FileBytes;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.mem.MemoryBlockSourceInfo;

/** The input file as the program keeps it: its bytes as they were, before
 *  relocations, patches and what the loader filled in. */
public final class InputFile {
    private InputFile() {}

    /** `a`'s offset in the file; -1 where the loader made the memory. */
    public static long offset(Program p, Address a) {
        AddressSourceInfo at = p.getMemory().getAddressSourceInfo(a);
        return at == null ? -1 : at.getFileOffset();
    }

    /** Where the file's byte `off` is loaded: in the program's own memory
     *  before a part kept beside it (headers, debug sections). */
    public static Address address(Req r, long off) {
        List<Address> loaded = new ArrayList<>(), beside = new ArrayList<>();
        for (MemoryBlock b : r.p.getMemory().getBlocks()) {
            for (MemoryBlockSourceInfo in : b.getSourceInfos()) {
                FileBytes f = in.getFileBytes().orElse(null);
                long start = f == null ? -1 : in.getFileBytesOffset();
                if (start < 0) continue;
                long into = off - f.getFileOffset() - start;
                if (into >= 0 && into < in.getLength()) (b.isLoaded() ? loaded : beside).add(in.getMinAddress().add(into));
            }
        }
        List<Address> all = loaded.isEmpty() ? beside : loaded;
        if (all.isEmpty()) {
            throw Err.notFound("file offset " + Bytes.hex(off) + " is loaded nowhere").hint("`gd mem map` shows each block's file_offset");
        }
        if (all.size() > 1) r.notes.add("file offset " + Bytes.hex(off) + " is loaded at " + all.size() + " addresses: this is " + all.get(0));
        return all.get(0);
    }

    /** Up to `n` bytes of the file from `at` on, as far as they are loaded
     *  in a row; at least one. */
    public static byte[] bytes(Req r, Address at, int n) throws Exception {
        byte[] out = new byte[n];
        int got = 0;
        while (got < n) {
            r.checkCancelled();
            Address a = at.add(got);
            AddressSourceInfo here = r.p.getMemory().getAddressSourceInfo(a);
            if (here == null || here.getFileOffset() < 0) break;
            MemoryBlockSourceInfo in = here.getMemoryBlockSourceInfo();
            FileBytes f = in.getFileBytes().orElse(null);
            if (f == null) { // a block mapped onto another
                out[got++] = here.getOriginalValue();
                continue;
            }
            int len = (int) Math.min(n - got, in.getMaxAddress().subtract(a) + 1);
            f.getOriginalBytes(in.getFileBytesOffset(a), out, got, len);
            got += len;
        }
        if (got == 0) {
            throw Err.notFound(at + " is in no part of the input file: the loader made that memory").hint("without --file-bytes: the program's bytes");
        }
        return got == n ? out : Arrays.copyOf(out, got);
    }
}
