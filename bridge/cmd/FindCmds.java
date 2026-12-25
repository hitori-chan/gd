package bridge.cmd;

import java.nio.charset.StandardCharsets;
import java.util.*;

import com.google.gson.JsonArray;
import com.google.gson.JsonObject;

import bridge.Err;
import bridge.Json;
import bridge.Registry;
import bridge.Req;
import bridge.program.Names;
import bridge.program.Prog;
import bridge.program.Resolve;
import bridge.program.Scan;

import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.symbol.Reference;

/** Searches of code: instructions, crypto. */
public final class FindCmds {
    private FindCmds() {}

    public static void register(Registry r) {
        r.prog("find_instruction", "Find instructions whose text contains a pattern", FindCmds::instruction);
        r.prog("find_crypto", "Find crypto and checksum constants, and functions named for crypto", FindCmds::crypto);
    }

    /** Instructions whose text contains `pattern`, any case and spacing
     *  (`ldr x8,[x8, #0x10]` finds `ldr x8,[x8,#0x10]`), or matches it as a
     *  regular expression (`regex`). */
    private static JsonObject instruction(Req r) throws Exception {
        Program p = r.p;
        String pattern = r.opt("pattern");
        int limit = r.limit(1000);
        String startS = r.opt("start"), endS = r.opt("end");
        if (pattern == null) throw Err.badArgs("pattern required");
        java.util.regex.Pattern rx = null;
        if (r.bool("regex", false)) {
            try {
                rx = java.util.regex.Pattern.compile(pattern, java.util.regex.Pattern.CASE_INSENSITIVE);
            } catch (java.util.regex.PatternSyntaxException e) {
                throw Err.badArgs("--regex " + pattern + ": " + e.getDescription());
            }
        }
        String pat = squeeze(pattern);
        AddressSet view = new AddressSet(startS != null ? Resolve.addr(p, startS) : Prog.ramMin(p),
            endS != null ? Resolve.addr(p, endS) : Prog.ramMax(p));
        JsonArray rows = new JsonArray();
        boolean truncated = false;
        for (var iit = p.getListing().getInstructions(view, true); iit.hasNext(); ) {
            r.checkCancelled();
            Instruction it = iit.next();
            String text = it.toString();
            if (rx != null ? rx.matcher(text).find() : squeeze(text).contains(pat)) {
                if (rows.size() >= limit) {
                    truncated = true;
                    break;
                }
                Address at = it.getMinAddress();
                rows.add(Json.obj("address", at, "function", Prog.fnName(p, at), "loc", Names.locOf(p, at), "text", text));
            }
        }
        return SearchCmds.truncated(rows, truncated);
    }

    /** Lower case without spaces: what a text match compares. */
    private static String squeeze(String s) {
        return s.replaceAll("\\s+", "").toLowerCase(Locale.ROOT);
    }

    /** A crypto/checksum fingerprint: consecutive `width`-byte words written
     *  big-endian in hex (byte-swapped per word for little-endian programs),
     *  or ASCII text. Multi-word signatures keep false positives rare; single
     *  words are distinctive magic numbers. */
    private record CryptoSig(String algo, int width, byte[] be) {
        static CryptoSig hex(String algo, int width, String hex) {
            return new CryptoSig(algo, width, HexFormat.of().parseHex(hex.replace(" ", "")));
        }

        static CryptoSig ascii(String algo, String text) {
            return new CryptoSig(algo, 1, text.getBytes(StandardCharsets.US_ASCII));
        }

        byte[] encode(boolean bigEndian) {
            byte[] out = be.clone();
            for (int i = 0; !bigEndian && i < out.length; i += width) {
                for (int j = 0; j < width; j++) out[i + j] = be[i + width - 1 - j];
            }
            return out;
        }
    }

    private static final CryptoSig[] CRYPTO_SIGS = {
        CryptoSig.hex("SHA-256 round constants", 4, "428a2f98 71374491 b5c0fbcf"),
        CryptoSig.hex("SHA-256 initial hash", 4, "6a09e667 bb67ae85 3c6ef372"),
        CryptoSig.hex("SHA-512 round constants", 8, "428a2f98d728ae22 7137449123ef65cd"),
        CryptoSig.hex("SHA-512 initial hash", 8, "6a09e667f3bcc908 bb67ae8584caa73b"),
        CryptoSig.hex("MD5/SHA-1 initial state", 4, "67452301 efcdab89 98badcfe"),
        CryptoSig.hex("MD5 sine table", 4, "d76aa478 e8c7b756 242070db"),
        CryptoSig.hex("SHA-1 round constant", 4, "5a827999"),
        CryptoSig.hex("AES S-box", 1, "637c777bf26b6fc53001672b"),
        CryptoSig.hex("AES inverse S-box", 1, "52096ad53036a538bf40"),
        CryptoSig.hex("AES T-table (Te0)", 4, "c66363a5 f87c7c84 ee777799"),
        CryptoSig.hex("AES T-table (Td0)", 4, "51f4a750 7e416553 1a17a4c3"),
        CryptoSig.hex("CRC-32 table", 4, "00000000 77073096 ee0e612c"),
        CryptoSig.hex("CRC-32 polynomial (reflected)", 4, "edb88320"),
        CryptoSig.hex("CRC-32 polynomial", 4, "04c11db7"),
        CryptoSig.hex("CRC-32C polynomial (reflected)", 4, "82f63b78"),
        CryptoSig.hex("Blowfish P-array", 4, "243f6a88 85a308d3 13198a2e"),
        CryptoSig.hex("TEA/XTEA delta", 4, "9e3779b9"),
        CryptoSig.ascii("ChaCha/Salsa20 constant", "expand 32-byte k"),
        CryptoSig.ascii("Base64 alphabet", "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"),
    };

    /** Words of a crypto-like name (Names.words): a short one is the word
     *  or its start before digits (sha256, des3), a long one in a word. */
    private static final String[] CRYPTO_NAME_HINTS = {
        "aes", "sha", "md5", "hmac", "des", "cipher", "encrypt", "decrypt", "crypt", "rot13", "rot47",
        "base64", "chacha", "ed25519", "rsa", "ecdh", "ecdsa", "blowfish", "twofish", "tea", "crc"
    };

    /** The word of `words` that `hint` matches, or null. */
    private static String hintWord(String hint, List<String> words) {
        for (String w : words) {
            if (hint.length() >= 5 ? w.contains(hint)
                : w.startsWith(hint) && (w.length() == hint.length() || Character.isDigit(w.charAt(hint.length())))) {
                return w;
            }
        }
        return null;
    }

    /** find_crypto: scan initialized memory (code included: immediates are
     *  encoded in the instruction bytes) for well-known crypto/checksum
     *  constants, then add functions whose names suggest crypto. */
    private static JsonObject crypto(Req r) throws Exception {
        Program p = r.p;
        int max = 16; // of a signature, in a block
        boolean big = p.getLanguage().isBigEndian(), truncated[] = {false};
        List<List<JsonObject>> hits = new ArrayList<>(); // by signature
        for (int i = 0; i < CRYPTO_SIGS.length; i++) hits.add(new ArrayList<>());
        Map<MemoryBlock, int[]> found = new HashMap<>();
        Scan.run(p, Arrays.stream(CRYPTO_SIGS).map(s -> Scan.Pattern.exact(s.encode(big))).toList(), r.m, (sig, hit) -> {
            MemoryBlock blk = p.getMemory().getBlock(hit);
            if (++found.computeIfAbsent(blk, k -> new int[CRYPTO_SIGS.length])[sig] > max) {
                truncated[0] = true;
                return true;
            }
            JsonObject row = Json.obj("address", hit, "algorithm", CRYPTO_SIGS[sig].algo(), "kind", "constant",
                "block", blk.getName(), "function", Prog.fnName(p, hit));
            Set<String> users = new LinkedHashSet<>();
            for (Reference ref : p.getReferenceManager().getReferencesTo(hit)) {
                String u = Prog.fnName(p, ref.getFromAddress());
                if (u != null) users.add(u);
                if (users.size() >= 8) break;
            }
            JsonArray usedBy = new JsonArray();
            users.forEach(usedBy::add);
            row.add("used_by", usedBy);
            hits.get(sig).add(row);
            return true;
        });
        JsonArray rows = new JsonArray();
        hits.forEach(list -> list.forEach(rows::add));
        Set<Address> seen = new HashSet<>();
        for (Function f : p.getFunctionManager().getFunctions(true)) {
            r.checkCancelled();
            try {
                List<String> words = Names.words(Names.qn(f));
                for (String pat : CRYPTO_NAME_HINTS) {
                    String w = hintWord(pat, words);
                    if (w != null && seen.add(f.getEntryPoint())) {
                        rows.add(Json.obj("address", f.getEntryPoint(), "algorithm", "name contains '" + w + "'",
                            "kind", "name", "function", Names.qn(f)));
                        break;
                    }
                }
            } catch (Exception e) {
                // skip broken function
            }
        }
        if (truncated[0]) r.notes.add("a constant's first " + max + " places in each block are listed: `gd find const VALUE` or `gd find bytes HEX` finds the rest");
        return Json.rows(rows);
    }
}
