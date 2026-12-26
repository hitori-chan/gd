package bridge;

import java.io.*;
import java.net.StandardProtocolFamily;
import java.net.UnixDomainSocketAddress;
import java.nio.channels.Channels;
import java.nio.channels.ServerSocketChannel;
import java.nio.channels.SocketChannel;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.*;
import java.util.concurrent.Semaphore;

import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;

import bridge.code.Decompiler;

/** The Unix socket, the endpoint file and request dispatch.
 *
 *  Wire protocol v1: newline-delimited JSON, one request line → one
 *  response line.
 *    → {"v":1,"id":N,"tok":"<hex>","cmd":"...","args":{...},"prog":"<name>","from":"<client>"}
 *    ← {"v":1,"id":N,"ok":true,"data":{...}}
 *    ← {"v":1,"id":N,"ok":false,"err":{"code":"...","msg":"..."}}
 *  Every request carries the token from the owner-only endpoint file.
 *  Control commands run on the connection thread; lane commands queue on the
 *  program lane. */
public final class Server {
    static final int MAX_CONNS = 1024, MAX_LINE = 4 * 1024 * 1024;

    private final Path endpointDir;
    private final Status status;
    private final Programs programs;
    private final Semaphore connSlots = new Semaphore(MAX_CONNS);
    private String token;
    private ServerSocketChannel server;
    private Path socketPath;

    Server(Path endpointDir, Status status, Programs programs) {
        this.endpointDir = endpointDir;
        this.status = status;
        this.programs = programs;
    }

    /** Owner-only permissions (0700 dirs, 0600 files). */
    private static void ownerOnly(Path p, boolean dir) {
        try {
            Files.setPosixFilePermissions(p, PosixFilePermissions.fromString(dir ? "rwx------" : "rw-------"));
        } catch (UnsupportedOperationException | IOException ignored) {
            // non-POSIX filesystem
        }
    }

    /** Bind the socket and publish the endpoint file (atomically). */
    void bindAndPublish() throws Exception {
        Files.createDirectories(endpointDir);
        ownerOnly(endpointDir, true);
        byte[] raw = new byte[16];
        new SecureRandom().nextBytes(raw);
        token = HexFormat.of().formatHex(raw);

        // $XDG_RUNTIME_DIR first (short: sun_path is ~108 bytes, and a deep
        // state dir may not fit), the endpoint dir when there is none (cron,
        // ssh without a login session, containers).
        List<Path> candidates = new ArrayList<>();
        String rt = System.getenv("XDG_RUNTIME_DIR");
        if (rt != null && !rt.isEmpty() && Files.isDirectory(Path.of(rt))) {
            candidates.add(Path.of(rt).resolve("ghidra-" + endpointDir.getFileName() + ".sock"));
        }
        candidates.add(endpointDir.resolve("bridge.sock"));
        for (Path sock : candidates) {
            ServerSocketChannel ch = null;
            try {
                Files.deleteIfExists(sock);
                ch = ServerSocketChannel.open(StandardProtocolFamily.UNIX);
                ch.bind(UnixDomainSocketAddress.of(sock));
                ownerOnly(sock, false);
                server = ch;
                socketPath = sock;
                break;
            } catch (Throwable t) {
                if (ch != null) try { ch.close(); } catch (IOException ignored) {}
                System.err.println("bridge: bind " + sock + " failed: " + t);
            }
        }
        if (server == null) throw new IllegalStateException("bridge: no socket bound");

        JsonObject ep = Json.obj("pid", ProcessHandle.current().pid(), "api", status.api, "build", status.build,
            "bridge", ControlCmds.BRIDGE_VERSION, "socket", socketPath, "token", token, "started", System.currentTimeMillis() / 1000);
        if (status.gui) ep.addProperty("gui", true);
        Path epFile = endpointDir.resolve("endpoint");
        Path tmp = endpointDir.resolve("endpoint.tmp");
        Files.deleteIfExists(tmp);
        Files.createFile(tmp, PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rw-------")));
        Files.writeString(tmp, Json.GSON.toJson(ep));
        Files.move(tmp, epFile, StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE);
        JsonObject pub = ep.deepCopy();
        pub.remove("token"); // the log is not a secret store
        System.out.println("BRIDGE_READY " + Json.GSON.toJson(pub).replace("\"", "'"));
        System.out.flush();
    }

    void startAcceptor() {
        daemon("bridge-accept", () -> {
            while (server.isOpen()) {
                SocketChannel ch;
                try {
                    ch = server.accept();
                } catch (IOException e) {
                    continue;
                }
                boolean slot = connSlots.tryAcquire();
                Thread.ofVirtual().name("bridge-conn").start(() -> {
                    if (slot) serve(ch);
                    else refuse(ch);
                });
            }
        });
    }

    void close() {
        if (server != null) try { server.close(); } catch (IOException ignored) {}
    }

    /** Remove the endpoint file (only if it is still ours) and the socket. */
    void deletePublishedFiles() {
        try {
            Path epFile = endpointDir.resolve("endpoint");
            if (Files.exists(epFile)) {
                JsonObject ep = JsonParser.parseString(Files.readString(epFile)).getAsJsonObject();
                if (ep.has("pid") && ep.get("pid").getAsLong() == ProcessHandle.current().pid()) {
                    Files.deleteIfExists(epFile);
                }
            }
        } catch (Exception ignored) {}
        if (socketPath != null) {
            try { Files.deleteIfExists(socketPath); } catch (IOException ignored) {}
        }
    }

    static void daemon(String name, Runnable r) {
        Thread t = new Thread(r, name);
        t.setDaemon(true);
        t.start();
    }

    private static final class LineTooLongException extends IOException {}

    /** Newline-framed reader with a growable buffer capped at MAX_LINE. An
     *  oversized line is drained to its newline and reported (the
     *  connection stays usable). */
    private static final class LineReader {
        private final InputStream in;
        private byte[] buf = new byte[8192];

        LineReader(InputStream in) { this.in = in; }

        /** Next line without its terminator; null at EOF. */
        String next() throws IOException {
            int len = 0;
            boolean tooLong = false;
            while (true) {
                int b = in.read();
                if (b == -1) {
                    if (len == 0 && !tooLong) return null;
                    break;
                }
                if (b == '\n') break;
                if (tooLong) continue;
                if (len == buf.length) {
                    if (len >= MAX_LINE) {
                        tooLong = true;
                        continue;
                    }
                    buf = Arrays.copyOf(buf, Math.min(MAX_LINE, len * 2));
                }
                buf[len++] = (byte) b;
            }
            if (tooLong) throw new LineTooLongException();
            if (len > 0 && buf[len - 1] == '\r') len--;
            return new String(buf, 0, len, StandardCharsets.UTF_8);
        }
    }

    /** Answer the one request of a connection too many. */
    private static void refuse(SocketChannel ch) {
        try (ch) {
            new LineReader(new BufferedInputStream(Channels.newInputStream(ch))).next();
            write(new OutputStreamWriter(Channels.newOutputStream(ch), StandardCharsets.UTF_8),
                Json.errResp(0, Err.Code.BUSY.wire, MAX_CONNS + " connections are open"));
        } catch (IOException ignored) {}
    }

    private void serve(SocketChannel ch) {
        try (ch) {
            InputStream in = new BufferedInputStream(Channels.newInputStream(ch), 64 * 1024);
            Writer out = new BufferedWriter(
                new OutputStreamWriter(Channels.newOutputStream(ch), StandardCharsets.UTF_8), 64 * 1024);
            LineReader lines = new LineReader(in);
            while (!status.stopped()) {
                String line;
                try {
                    line = lines.next();
                } catch (LineTooLongException e) {
                    write(out, Json.errResp(0, Err.Code.BAD_ARGS.wire, "request too large (max " + MAX_LINE + " bytes)"));
                    continue;
                }
                if (line == null) break;
                if (line.isBlank()) continue;
                JsonObject resp;
                try {
                    resp = handle(line);
                } catch (Throwable e) {
                    resp = Json.errResp(0, Err.Code.INTERNAL.wire, "bridge exception: " + e);
                }
                try {
                    write(out, resp);
                } finally {
                    status.answered();
                }
            }
        } catch (Throwable t) {
            // connection-level failure: drop
        } finally {
            connSlots.release();
        }
    }

    /** Stream the response straight to the socket (no intermediate String). */
    private static void write(Writer out, JsonObject resp) throws IOException {
        Json.GSON.toJson(resp, out);
        out.write('\n');
        out.flush();
    }

    private JsonObject handle(String line) {
        JsonObject req;
        try {
            req = JsonParser.parseString(line).getAsJsonObject();
        } catch (Exception e) {
            return Json.errResp(0, Err.Code.BAD_ARGS.wire, "malformed request: " + e.getMessage());
        }
        long id = 0;
        try { if (req.has("id")) id = req.get("id").getAsLong(); } catch (Exception ignored) {}
        try {
            if (!tokenOk(req)) return Json.errResp(id, Err.Code.UNAUTHORIZED.wire, "bad or missing token");
            String cmd = Objects.requireNonNullElse(text(req, "cmd"), "");
            String prog = text(req, "prog");
            JsonObject args = req.has("args") && req.get("args").isJsonObject()
                ? req.getAsJsonObject("args") : new JsonObject();
            Registry.Cmd<Registry.Control> ctl = status.registry.controls.get(cmd);
            if (ctl != null) {
                try {
                    return Json.okResp(id, ctl.handler().handle(status, args));
                } catch (Err e) {
                    return Json.errResp(id, e);
                }
            }
            Registry.Cmd<Registry.Handler> c = status.registry.lane.get(cmd);
            if (c == null) {
                return Json.errResp(id, Err.Code.UNKNOWN_CMD.wire, "unknown command '" + cmd + "'");
            }
            Lane.Task task = m -> {
                Req rq = new Req(programs, prog, args, m);
                try {
                    JsonObject d = c.handler().handle(rq);
                    programs.takeNotes(rq.notes);
                    if (!rq.second.isEmpty()) rq.notes.add(Decompiler.note(rq.second));
                    if (d != null && !rq.notes.isEmpty()) d.add("notes", Json.GSON.toJsonTree(rq.notes));
                    return d;
                } finally {
                    programs.done();
                }
            };
            return status.lane.submit(id, cmd, prog, text(req, "from"), task);
        } catch (Throwable t) {
            return Json.errResp(id, Err.Code.INTERNAL.wire, "bridge exception: " + t);
        }
    }

    private static String text(JsonObject req, String key) {
        JsonElement e = req.get(key);
        return e != null && e.isJsonPrimitive() ? e.getAsString() : null;
    }

    private boolean tokenOk(JsonObject req) {
        JsonElement t = req.get("tok");
        if (token == null || t == null || !t.isJsonPrimitive()) return false;
        return MessageDigest.isEqual(t.getAsString().getBytes(StandardCharsets.UTF_8),
            token.getBytes(StandardCharsets.UTF_8));
    }
}
