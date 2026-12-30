package com.safemessenger.app;

import com.safemessenger.app.Json.JsonArray;
import com.safemessenger.app.Json.JsonObject;

import java.io.BufferedInputStream;
import java.io.BufferedOutputStream;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.TimeUnit;

/** Local GUI/API/SSE server on 127.0.0.1 serving the embedded SafeMessenger web GUI. */
public final class LocalHttpServer implements MessengerApp.EventPublisher {
    private static final int MAX_HTTP_BODY = 8 * 1024 * 1024;
    private static final long MAX_VOICE = 100L * 1024 * 1024;

    private final MessengerApp app;
    private final String guiHtml;
    private final int requestedPort;
    private ServerSocket server;
    private volatile boolean running = false;
    public int port = 0;
    public final String token;

    public static final class SseClient {
        final ArrayBlockingQueue<String> q = new ArrayBlockingQueue<>(1500);
        volatile boolean overflow = false;
    }
    private final List<SseClient> clients = new ArrayList<>();

    public LocalHttpServer(MessengerApp app, String guiHtml, int requestedPort) {
        this.app = app;
        this.guiHtml = guiHtml;
        this.requestedPort = requestedPort;
        this.token = Crypto.b64e(Crypto.randomBytes(18)).replace('+', '-').replace('/', '_').replace("=", "");
    }

    public String entryUrl() {
        return "http://127.0.0.1:" + port + "/g/" + token + "/";
    }

    public void start() throws IOException {
        IOException last = null;
        for (int p = requestedPort; p < requestedPort + 20; p++) {
            try {
                ServerSocket ss = new ServerSocket();
                ss.setReuseAddress(true);
                ss.bind(new java.net.InetSocketAddress(InetAddress.getByName("127.0.0.1"), p), 64);
                server = ss;
                port = ss.getLocalPort();
                break;
            } catch (IOException e) { last = e; }
        }
        if (server == null) throw last != null ? last : new IOException("could not bind GUI port");
        running = true;
        app.publisher = this;
        app.guiBaseUrl = entryUrl();
        Thread t = new Thread(this::acceptLoop, "gui-accept");
        t.setDaemon(true);
        t.start();
    }

    public void stop() {
        running = false;
        try { if (server != null) server.close(); } catch (Exception ignored) {}
        synchronized (clients) { clients.clear(); }
    }

    private void acceptLoop() {
        while (running) {
            try {
                Socket s = server.accept();
                Thread t = new Thread(() -> handleSocket(s), "gui-conn");
                t.setDaemon(true);
                t.start();
            } catch (IOException e) {
                if (running) { try { Thread.sleep(30); } catch (Exception ignored) {} }
            }
        }
    }

    @Override public void publish(String event, JsonObject data) {
        String msg = "event: " + event + "\ndata: " + Json.stringify(data) + "\n\n";
        List<SseClient> list;
        synchronized (clients) { list = new ArrayList<>(clients); }
        for (SseClient c : list) {
            if (!c.q.offer(msg)) c.overflow = true;
        }
    }

    private static final class Req {
        String method, target, path, query = "";
        Map<String, String> headers = new LinkedHashMap<>();
        InputStream in;
        OutputStream out;
        boolean bodyRead = false;
        boolean sse = false;
        String q(String name) {
            if (query == null || query.isEmpty()) return "";
            for (String pair : query.split("&")) {
                int eq = pair.indexOf('=');
                String k = eq >= 0 ? pair.substring(0, eq) : pair;
                String v = eq >= 0 ? pair.substring(eq + 1) : "";
                try {
                    if (URLDecoder.decode(k, "UTF-8").equals(name)) return URLDecoder.decode(v, "UTF-8");
                } catch (Exception ignored) {}
            }
            return "";
        }
        String header(String name) { return headers.getOrDefault(name.toLowerCase(Locale.ROOT), ""); }
    }

    private void handleSocket(Socket sock) {
        try {
            sock.setSoTimeout(0);
            sock.setTcpNoDelay(true);
            BufferedInputStream in = new BufferedInputStream(sock.getInputStream());
            BufferedOutputStream out = new BufferedOutputStream(sock.getOutputStream());
            while (running && !sock.isClosed()) {
                String line = readLine(in, 60000);
                if (line == null) break;
                if (line.isEmpty()) continue;
                String[] parts = line.split(" ");
                if (parts.length < 2) break;
                Req req = new Req();
                req.method = parts[0].toUpperCase(Locale.ROOT);
                req.target = parts[1];
                int qi = req.target.indexOf('?');
                if (qi >= 0) { req.path = req.target.substring(0, qi); req.query = req.target.substring(qi + 1); }
                else req.path = req.target;
                while (true) {
                    String h = readLine(in, 60000);
                    if (h == null) { sock.close(); return; }
                    if (h.isEmpty()) break;
                    int c = h.indexOf(':');
                    if (c > 0) req.headers.put(h.substring(0, c).trim().toLowerCase(Locale.ROOT), h.substring(c + 1).trim());
                }
                req.in = in;
                req.out = out;
                boolean keep = handleRequest(req, sock);
                out.flush();
                if (!keep || req.sse) break;
            }
        } catch (Exception ignored) {
        } finally {
            try { sock.close(); } catch (Exception ignored) {}
        }
    }

    private static String readLine(InputStream in, int timeout) throws IOException {
        ByteArrayOutputStream b = new ByteArrayOutputStream();
        while (true) {
            int c = in.read();
            if (c < 0) return b.size() == 0 ? null : b.toString("ISO-8859-1");
            if (c == '\n') break;
            if (b.size() > 65536) throw new IOException("header too large");
            b.write(c);
        }
        String s = b.toString("ISO-8859-1");
        if (s.endsWith("\r")) s = s.substring(0, s.length() - 1);
        return s;
    }

    private static int contentLength(Req req) {
        String cl = req.header("content-length");
        if (cl.isEmpty()) return -1;
        try { return Integer.parseInt(cl); } catch (Exception e) { return -2; }
    }

    private static boolean wantsKeepAlive(Req req) {
        String conn = req.header("connection").toLowerCase(Locale.ROOT);
        return !conn.contains("close");
    }

    private static void writeResponse(Req req, int status, byte[] body, String ctype, Map<String, String> extra) throws IOException {
        StringBuilder sb = new StringBuilder();
        sb.append("HTTP/1.1 ").append(status).append(' ').append(reason(status)).append("\r\n");
        if (ctype != null) sb.append("Content-Type: ").append(ctype).append("\r\n");
        sb.append("Content-Length: ").append(body == null ? 0 : body.length).append("\r\n");
        sb.append("Connection: ").append(wantsKeepAlive(req) ? "keep-alive" : "close").append("\r\n");
        if (extra != null) for (Map.Entry<String, String> e : extra.entrySet()) sb.append(e.getKey()).append(": ").append(e.getValue()).append("\r\n");
        sb.append("\r\n");
        req.out.write(sb.toString().getBytes(StandardCharsets.ISO_8859_1));
        if (body != null && body.length > 0 && !"HEAD".equals(req.method)) req.out.write(body);
        req.out.flush();
    }

    private static String reason(int s) {
        switch (s) {
            case 200: return "OK";
            case 204: return "No Content";
            case 206: return "Partial Content";
            case 400: return "Bad Request";
            case 404: return "Not Found";
            case 405: return "Method Not Allowed";
            case 409: return "Conflict";
            case 413: return "Payload Too Large";
            case 416: return "Range Not Satisfiable";
            case 500: return "Internal Server Error";
            case 503: return "Service Unavailable";
            default: return s == 101 ? "Switching Protocols" : "OK";
        }
    }

    private static void respondJson(Req req, Object obj, int status) throws IOException {
        writeResponse(req, status, Json.stringify(obj).getBytes(StandardCharsets.UTF_8), "application/json; charset=utf-8", null);
    }

    private static void respondError(Req req, String msg, int status) throws IOException {
        JsonObject o = new JsonObject(); o.put("error", msg);
        respondJson(req, o, status);
    }

    private static byte[] readBody(Req req, int max) throws IOException {
        if (req.bodyRead) return new byte[0];
        req.bodyRead = true;
        if (req.header("transfer-encoding").toLowerCase(Locale.ROOT).contains("chunked"))
            throw new IOException("chunked request bodies are not supported");
        int n = contentLength(req);
        if (n == -1) return new byte[0];
        if (n < 0 || n > max) throw new IOException("request body too large");
        byte[] b = new byte[n];
        int off = 0;
        while (off < n) {
            int r = req.in.read(b, off, n - off);
            if (r < 0) throw new IOException("request ended early");
            off += r;
        }
        return b;
    }

    private static JsonObject readJsonBody(Req req) throws IOException {
        byte[] b = readBody(req, MAX_HTTP_BODY);
        if (b.length == 0) return new JsonObject();
        try {
            return Json.parseObject(new String(b, StandardCharsets.UTF_8));
        } catch (Exception e) {
            throw new IllegalArgumentException("bad JSON: " + e.getMessage());
        }
    }

    private boolean handleRequest(Req req, Socket sock) throws IOException {
        try {
            String path = req.path;
            if (path.startsWith("/g/")) {
                String rest = path.substring(3);
                int slash = rest.indexOf('/');
                String tok = slash >= 0 ? rest.substring(0, slash) : rest;
                String sub = slash >= 0 ? rest.substring(slash) : "/";
                if (!tok.equals(token)) { respondError(req, "not found", 404); return false; }
                if (sub.equals("/")) {
                    if (!(req.method.equals("GET") || req.method.equals("HEAD"))) { respondError(req, "method not allowed", 405); return false; }
                    String html = guiHtml.replace("__BASE__", "/g/" + token + "/");
                    Map<String, String> h = new LinkedHashMap<>();
                    h.put("Cache-Control", "no-store");
                    h.put("X-Content-Type-Options", "nosniff");
                    h.put("Referrer-Policy", "no-referrer");
                    writeResponse(req, 200, html.getBytes(StandardCharsets.UTF_8), "text/html; charset=utf-8", h);
                    return wantsKeepAlive(req);
                }
                if (sub.equals("/favicon.ico")) {
                    writeResponse(req, 204, new byte[0], null, null);
                    return wantsKeepAlive(req);
                }
                if (sub.equals("/events")) {
                    handleEvents(req);
                    return false;
                }
                if (sub.startsWith("/media/")) {
                    handleMedia(req, sub.substring("/media/".length()));
                    return false;
                }
                if (sub.startsWith("/api/")) {
                    return handleApi(req, sub.substring("/api/".length()));
                }
                respondError(req, "not found", 404);
                return false;
            }
            respondError(req, "not found", 404);
            return false;
        } catch (IllegalArgumentException e) {
            respondError(req, e.getMessage() == null ? "bad request" : e.getMessage(), 400);
            return wantsKeepAlive(req);
        } catch (IOException e) {
            if (e.getMessage() != null && e.getMessage().contains("peer is offline")) {
                respondError(req, e.getMessage(), 409);
                return wantsKeepAlive(req);
            }
            respondError(req, e.getMessage() == null ? "io error" : e.getMessage(), 400);
            return wantsKeepAlive(req);
        } catch (Exception e) {
            respondError(req, "internal error", 500);
            return wantsKeepAlive(req);
        }
    }

    private void handleEvents(Req req) throws IOException {
        req.sse = true;
        SseClient client = new SseClient();
        synchronized (clients) { clients.add(client); }
        StringBuilder h = new StringBuilder();
        h.append("HTTP/1.1 200 OK\r\n");
        h.append("Content-Type: text/event-stream; charset=utf-8\r\n");
        h.append("Cache-Control: no-cache, no-transform\r\n");
        h.append("X-Accel-Buffering: no\r\n");
        h.append("X-Content-Type-Options: nosniff\r\n");
        h.append("Connection: close\r\n\r\n");
        req.out.write(h.toString().getBytes(StandardCharsets.ISO_8859_1));
        String snap = "event: snapshot\ndata: " + Json.stringify(app.guiSnapshot()) + "\n\n";
        req.out.write(snap.getBytes(StandardCharsets.UTF_8));
        req.out.flush();
        try {
            while (running) {
                if (client.overflow) {
                    client.q.clear();
                    client.overflow = false;
                    req.out.write("event: resync\ndata: {}\n\n".getBytes(StandardCharsets.UTF_8));
                    req.out.flush();
                    continue;
                }
                String msg;
                try { msg = client.q.poll(12, TimeUnit.SECONDS); }
                catch (InterruptedException e) { break; }
                if (msg == null) {
                    req.out.write(": ping\n\n".getBytes(StandardCharsets.ISO_8859_1));
                } else {
                    if (client.overflow) {
                        client.q.clear();
                        client.overflow = false;
                        req.out.write("event: resync\ndata: {}\n\n".getBytes(StandardCharsets.UTF_8));
                    } else {
                        req.out.write(msg.getBytes(StandardCharsets.UTF_8));
                    }
                }
                req.out.flush();
            }
        } catch (IOException ignored) {
        } finally {
            synchronized (clients) { clients.remove(client); }
        }
    }

    private void handleMedia(Req req, String fid) throws IOException {
        fid = fid.trim();
        while (fid.startsWith("/")) fid = fid.substring(1);
        if (!(req.method.equals("GET") || req.method.equals("HEAD"))) {
            respondError(req, "method not allowed", 405);
            return;
        }
        if (!fid.matches("^[0-9a-fA-F]{8,64}$")) { respondError(req, "not found", 404); return; }
        JsonObject lf = app.getLocalFile(fid);
        if (lf == null) { respondError(req, "not found", 404); return; }
        File f = new File(lf.optString("path"));
        if (!f.isFile()) { respondError(req, "file is no longer available", 404); return; }
        long size = f.length();
        long start = 0, end = size - 1;
        int status = 200;
        String range = req.header("range");
        if (range != null && !range.isEmpty()) {
            if (!range.toLowerCase(Locale.ROOT).startsWith("bytes=")) { respondError(req, "bad range", 416); return; }
            String spec = range.substring(6).trim();
            if (spec.contains(",") || spec.isEmpty()) { respondError(req, "bad range", 416); return; }
            int dash = spec.indexOf('-');
            if (dash < 0) { respondError(req, "bad range", 416); return; }
            try {
                String l = spec.substring(0, dash).trim();
                String r = spec.substring(dash + 1).trim();
                if (l.isEmpty()) {
                    long suffix = Long.parseLong(r);
                    start = Math.max(0, size - suffix);
                    end = size - 1;
                } else {
                    start = Long.parseLong(l);
                    end = r.isEmpty() ? size - 1 : Math.min(Long.parseLong(r), size - 1);
                }
                if (start >= size || end < start) { respondError(req, "range not satisfiable", 416); return; }
                status = 206;
            } catch (Exception e) { respondError(req, "bad range", 416); return; }
        }
        long length = size > 0 ? end - start + 1 : 0;
        String mime = lf.optString("mime", "");
        if (!mime.matches("^[\\w.+-]+/[\\w.+-]+$")) mime = MessengerApp.guessMime(lf.optString("name"));
        StringBuilder h = new StringBuilder();
        h.append("HTTP/1.1 ").append(status).append(status == 206 ? " Partial Content" : " OK").append("\r\n");
        h.append("Content-Type: ").append(mime).append("\r\n");
        h.append("Content-Length: ").append(length).append("\r\n");
        h.append("Accept-Ranges: bytes\r\n");
        h.append("Cache-Control: private, max-age=600\r\n");
        h.append("X-Content-Type-Options: nosniff\r\n");
        h.append("Connection: close\r\n");
        if (status == 206) h.append("Content-Range: bytes ").append(start).append("-").append(end).append("/").append(size).append("\r\n");
        h.append("\r\n");
        req.out.write(h.toString().getBytes(StandardCharsets.ISO_8859_1));
        if (req.method.equals("HEAD") || length <= 0) { req.out.flush(); return; }
        try (FileInputStream fis = new FileInputStream(f)) {
            long skipped = 0;
            while (skipped < start) {
                long sk = fis.skip(start - skipped);
                if (sk <= 0) break;
                skipped += sk;
            }
            byte[] buf = new byte[256 * 1024];
            long left = length;
            while (left > 0) {
                int want = (int) Math.min(buf.length, left);
                int r = fis.read(buf, 0, want);
                if (r <= 0) break;
                req.out.write(buf, 0, r);
                left -= r;
            }
            req.out.flush();
        } catch (IOException ignored) {}
    }

    private boolean handleApi(Req req, String name) throws IOException {
        if (name.equals("state") && req.method.equals("GET")) {
            respondJson(req, app.guiSnapshot(), 200);
            return wantsKeepAlive(req);
        }
        if (name.equals("features") && req.method.equals("GET")) {
            JsonObject r = new JsonObject();
            r.put("features", app.featuresPublic());
            r.put("calls_config", app.callsConfig());
            r.put("version", MessengerApp.APP_VERSION);
            r.put("protocol", MessengerApp.PROTO_VERSION);
            respondJson(req, r, 200);
            return wantsKeepAlive(req);
        }
        if (name.equals("history") && req.method.equals("GET")) {
            try {
                int limit = 150;
                String lim = req.q("limit");
                if (!lim.isEmpty()) { try { limit = Integer.parseInt(lim); } catch (Exception e) { throw new IllegalArgumentException("bad limit"); } }
                JsonObject r = app.apiHistory(req.q("peer"), req.q("before"), limit);
                respondJson(req, r, 200);
            } catch (IllegalArgumentException e) { respondError(req, e.getMessage(), 400); }
            catch (Exception e) { respondError(req, e.getMessage() == null ? "bad request" : e.getMessage(), 400); }
            return wantsKeepAlive(req);
        }
        if (name.equals("stage_file")) {
            if (!req.method.equals("POST")) { respondError(req, "method not allowed", 405); return false; }
            handleStageFile(req);
            return wantsKeepAlive(req);
        }
        if (name.equals("voice_upload")) {
            if (!req.method.equals("POST")) { respondError(req, "method not allowed", 405); return false; }
            handleVoiceUpload(req);
            return wantsKeepAlive(req);
        }
        if (!req.method.equals("POST")) {
            try { readBody(req, MAX_HTTP_BODY); } catch (Exception ignored) {}
            respondError(req, "method not allowed", 405);
            return wantsKeepAlive(req);
        }
        JsonObject body;
        try { body = readJsonBody(req); }
        catch (IllegalArgumentException e) { respondError(req, e.getMessage(), 400); return false; }
        try {
            JsonObject result = dispatchJsonApi(name, body);
            if (result != null) respondJson(req, result, 200);
            else respondError(req, "unknown API endpoint", 404);
        } catch (IllegalArgumentException e) {
            respondError(req, e.getMessage() == null ? "bad request" : e.getMessage(), 400);
        } catch (IOException e) {
            String m = e.getMessage() == null ? "peer offline" : e.getMessage();
            respondError(req, m, m.contains("offline") ? 409 : 400);
        } catch (Exception e) {
            respondError(req, e.getMessage() == null ? "internal error" : e.getMessage(), 500);
        }
        return wantsKeepAlive(req);
    }

    private JsonObject dispatchJsonApi(String name, JsonObject body) throws Exception {
        switch (name) {
            case "send_text": {
                String peer = reqStr(body, "peer");
                Object t = body.opt("text");
                if (!(t instanceof String)) throw new IllegalArgumentException("text must be a string");
                JsonObject msg = app.sendText(peer, (String) t);
                JsonObject r = new JsonObject();
                r.put("ok", true); r.put("message", msg); r.put("peer", msg.optString("peer"));
                return r;
            }
            case "send_files": {
                String peer = reqStr(body, "peer");
                Object pv = body.opt("paths");
                List<String> paths = new ArrayList<>();
                if (pv instanceof String) paths.add((String) pv);
                else if (pv instanceof JsonArray) {
                    JsonArray a = (JsonArray) pv;
                    for (int i = 0; i < a.length(); i++) {
                        Object x = a.opt(i);
                        if (x instanceof String) paths.add((String) x);
                    }
                }
                if (paths.isEmpty()) throw new IllegalArgumentException("paths must be a non-empty list");
                String note = body.optString("note", "");
                List<JsonObject> msgs = app.beginOutgoingPaths(peer, paths, note);
                JsonArray arr = new JsonArray();
                for (JsonObject m : msgs) arr.put(m);
                JsonObject r = new JsonObject();
                r.put("ok", true); r.put("messages", arr); r.put("peer", msgs.isEmpty() ? "" : msgs.get(0).optString("peer"));
                return r;
            }
            case "stage_mkdir": {
                String uid = reqStr(body, "uid");
                String rel = body.optString("rel", "");
                app.stageMkdir(uid, rel);
                JsonObject r = new JsonObject(); r.put("ok", true); r.put("rel", rel == null ? "" : rel);
                return r;
            }
            case "stage_send": {
                String peer = reqStr(body, "peer");
                String uid = reqStr(body, "uid");
                String kind = reqStr(body, "kind");
                String nm = body.optString("name", "");
                String note = body.optString("note", "");
                JsonObject msg = app.beginStagedBatch(peer, uid, kind, nm, note);
                JsonObject r = new JsonObject();
                r.put("ok", true); r.put("message", msg); r.put("peer", msg.optString("peer"));
                r.put("bid", msg.optJSONObject("meta").optString("batch_id"));
                return r;
            }
            case "stage_abort": {
                app.stageAbort(reqStr(body, "uid"));
                JsonObject r = new JsonObject(); r.put("ok", true); return r;
            }
            case "voice_path": {
                String peer = reqStr(body, "peer");
                String path = reqStr(body, "path");
                File f = new File(path);
                if (!f.isFile()) throw new IllegalArgumentException("voice file not found");
                double dur = body.optDouble("duration", 0);
                String mime = body.optString("mime", "");
                String nm = body.optString("name", f.getName());
                JsonObject msg = app.beginVoiceMessage(peer, f, nm, mime, dur);
                JsonObject r = new JsonObject();
                r.put("ok", true); r.put("message", msg); r.put("peer", msg.optString("peer")); return r;
            }
            case "decide": {
                String bid = reqStr(body, "bid");
                Object av = body.opt("accept");
                if (!(av instanceof Boolean)) throw new IllegalArgumentException("accept must be true or false");
                boolean accept = (Boolean) av;
                JsonObject meta = app.decideOffer(bid, accept);
                JsonObject r = new JsonObject();
                r.put("ok", true); r.put("accepted", accept); r.put("transfer", app.sanitizeTransfer(meta)); return r;
            }
            case "cancel": {
                String bid = reqStr(body, "bid");
                JsonObject meta = app.cancelTransfer(bid);
                JsonObject r = new JsonObject();
                r.put("ok", true); r.put("transfer", meta == null ? Json.NULL : app.sanitizeTransfer(meta)); return r;
            }
            case "connect": {
                String target = reqStr(body, "target");
                boolean enabled = body.optBoolean("enabled", true);
                JsonObject addrs = app.apiConnect(target, enabled);
                JsonObject r = new JsonObject(); r.put("ok", true); r.put("targets", addrs.getJSONArray("targets")); return r;
            }
            case "target_remove": {
                String target = reqStr(body, "target");
                JsonObject addrs = app.apiRemoveTarget(target);
                JsonObject r = new JsonObject(); r.put("ok", true); r.put("targets", addrs.getJSONArray("targets")); return r;
            }
            case "disconnect": {
                String peer = reqStr(body, "peer");
                JsonObject p = app.resolvePeer(peer);
                app.disconnectPeer(p.optString("fp"));
                JsonObject addrs = app.addressesPublic();
                JsonObject r = new JsonObject(); r.put("ok", true); r.put("targets", addrs.getJSONArray("targets")); return r;
            }
            case "mark_read": {
                JsonObject p = app.resolvePeer(reqStr(body, "peer"));
                JsonObject res = app.markRead(p.optString("fp"));
                JsonObject r = new JsonObject(); r.put("ok", true); r.put("read", res); return r;
            }
            case "typing": {
                JsonObject p = app.resolvePeer(reqStr(body, "peer"));
                Object onv = body.opt("on");
                boolean on = onv instanceof Boolean && (Boolean) onv;
                app.sendTyping(p.optString("fp"), on);
                JsonObject r = new JsonObject(); r.put("ok", true); return r;
            }
            case "transcribe": {
                throw new IllegalStateException("dictation module is not available on Android");
            }
            case "call": {
                JsonObject p = app.resolvePeer(reqStr(body, "peer"));
                String action = reqStr(body, "action");
                String callId = body.optString("call_id", "");
                boolean video = body.optBoolean("video", false);
                Object sdp = body.opt("sdp");
                Object candidate = body.opt("candidate");
                String reason = body.optString("reason", "");
                JsonObject call = app.callAction(p.optString("fp"), action, callId, video, sdp, candidate, reason);
                JsonObject r = new JsonObject();
                r.put("ok", true); r.put("call", call == null ? Json.NULL : call); r.put("peer", p.optString("fp"));
                return r;
            }
            case "verify": {
                JsonObject p = app.resolvePeer(reqStr(body, "peer"));
                Object vv = body.opt("verified");
                boolean verified = !(vv instanceof Boolean) || (Boolean) vv;
                app.verifyPeer(p.optString("fp"), verified);
                JsonObject r = new JsonObject();
                r.put("ok", true); r.put("verified", verified); r.put("peer", app.peerPublicOne(p.optString("fp"))); return r;
            }
            case "peer_action": {
                JsonObject p = app.resolvePeer(reqStr(body, "peer"));
                String action = reqStr(body, "action");
                app.peerAction(p.optString("fp"), action);
                JsonObject r = new JsonObject();
                r.put("ok", true); r.put("peer", app.peerPublicOne(p.optString("fp"))); return r;
            }
            case "rename": {
                String nm = reqStr(body, "name");
                app.rename(nm);
                JsonObject r = new JsonObject(); r.put("ok", true); r.put("name", app.identity.name); return r;
            }
            default:
                return null;
        }
    }

    private static String reqStr(JsonObject body, String key) {
        Object v = body.opt(key);
        if (!(v instanceof String)) throw new IllegalArgumentException("missing " + key);
        String s = (String) v;
        if (s.trim().isEmpty()) throw new IllegalArgumentException(key + " cannot be empty");
        return s;
    }

    private void handleStageFile(Req req) throws IOException {
        try {
            String uid = req.q("uid");
            String rel = req.q("rel");
            String sizeRaw = req.q("size");
            if (!uid.matches("^[0-9a-f]{8,40}$")) throw new IllegalArgumentException("bad staging id");
            String safeRel = MessengerApp.safeRelPath(rel);
            if (!sizeRaw.matches("^\\d+$")) throw new IllegalArgumentException("size must be a non-negative integer");
            long size = Long.parseLong(sizeRaw);
            if (size > (1L << 62)) throw new IllegalArgumentException("file is too large");
            File dest = app.stagingPath(uid, safeRel);
            if (dest.isDirectory()) throw new IllegalArgumentException("a folder already exists at that path");
            int cl = contentLength(req);
            if (cl < 0) throw new IllegalArgumentException("Content-Length header is required");
            if (cl != size) throw new IllegalArgumentException("Content-Length does not match declared size");
            req.bodyRead = true;
            File tmp = new File(dest.getParentFile(), dest.getName() + ".smpart-" + Crypto.hex(Crypto.randomBytes(4)));
            long left = size;
            try (FileOutputStream fos = new FileOutputStream(tmp)) {
                byte[] buf = new byte[256 * 1024];
                while (left > 0) {
                    int want = (int) Math.min(buf.length, left);
                    int r = req.in.read(buf, 0, want);
                    if (r < 0) throw new IOException("upload ended early");
                    fos.write(buf, 0, r);
                    left -= r;
                }
                fos.getFD().sync();
            } catch (Exception e) {
                tmp.delete();
                throw e;
            }
            String mt = req.q("mtime");
            if (!mt.isEmpty()) {
                try {
                    double m = Double.parseDouble(mt);
                    if (m > 0 && m <= 4102444800.0) tmp.setLastModified((long) (m * 1000));
                } catch (Exception ignored) {}
            }
            if (dest.exists()) dest.delete();
            if (!tmp.renameTo(dest)) {
                try (FileInputStream fin = new FileInputStream(tmp); FileOutputStream fout = new FileOutputStream(dest)) {
                    byte[] buf = new byte[256 * 1024]; int r;
                    while ((r = fin.read(buf)) > 0) fout.write(buf, 0, r);
                }
                tmp.delete();
            }
            JsonObject r = new JsonObject();
            r.put("ok", true); r.put("uid", uid); r.put("rel", safeRel); r.put("size", size);
            respondJson(req, r, 200);
        } catch (IllegalArgumentException e) {
            respondError(req, e.getMessage(), 400);
        } catch (Exception e) {
            respondError(req, e.getMessage() == null ? "upload failed" : e.getMessage(), 500);
        }
    }

    private void handleVoiceUpload(Req req) throws IOException {
        try {
            String peerRef = req.q("peer");
            JsonObject peer = app.resolvePeer(peerRef);
            String name = req.q("name");
            String mime = req.q("mime");
            double duration = 0;
            try { duration = Double.parseDouble(req.q("duration")); } catch (Exception ignored) {}
            duration = Math.max(0.0, Math.min(duration, 86400.0));
            int size = contentLength(req);
            if (size <= 0 || size > MAX_VOICE) throw new IllegalArgumentException("voice message is empty or too large");
            req.bodyRead = true;
            File tmp = new File(app.stagingDir, "voice-" + Crypto.hex(Crypto.randomBytes(8)) + ".upload");
            try {
                try (FileOutputStream fos = new FileOutputStream(tmp)) {
                    byte[] buf = new byte[256 * 1024];
                    long left = size;
                    while (left > 0) {
                        int want = (int) Math.min(buf.length, left);
                        int r = req.in.read(buf, 0, want);
                        if (r < 0) throw new IOException("upload ended early");
                        fos.write(buf, 0, r);
                        left -= r;
                    }
                    fos.getFD().sync();
                }
                if (name == null || name.isEmpty()) {
                    String ext = ".webm";
                    if (mime.contains("mp4")) ext = ".m4a";
                    else if (mime.contains("mpeg")) ext = ".mp3";
                    else if (mime.contains("wav")) ext = ".wav";
                    name = "voice-" + new java.text.SimpleDateFormat("yyyyMMdd-HHmmss", Locale.ROOT).format(new java.util.Date()) + ext;
                }
                JsonObject msg = app.beginVoiceMessage(peerRef, tmp, name, mime, duration);
                JsonObject r = new JsonObject();
                r.put("ok", true); r.put("message", msg); r.put("peer", peer.optString("fp")); r.put("size", size);
                respondJson(req, r, 200);
            } finally {
                tmp.delete();
            }
        } catch (IllegalArgumentException e) {
            respondError(req, e.getMessage(), 400);
        } catch (Exception e) {
            respondError(req, e.getMessage() == null ? "voice upload failed" : e.getMessage(), 500);
        }
    }
}
