package com.safemessenger.app;

import java.io.ByteArrayOutputStream;
import java.io.EOFException;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.SocketTimeoutException;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.TrustManager;
import javax.net.ssl.X509TrustManager;

/** Transport primitives: TCP/TLS sockets, WebSocket byte streams, one-port listener. */
public final class Transport {
    private Transport() {}

    public static final byte[] APP_MAGIC = "SMESGR1\n".getBytes(StandardCharsets.US_ASCII);
    public static final String WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

    public static class Conn {
        public final String kind;
        public final Socket socket;
        public final InputStream in;
        public final OutputStream out;
        public final Object writeLock = new Object();
        private final ByteArrayOutputStream pre = new ByteArrayOutputStream();
        private int prePos = 0;
        public volatile boolean closed = false;

        public Conn(Socket socket, String kind, byte[] initial) {
            this.socket = socket;
            this.kind = kind;
            if (socket == null) {
                this.in = null;
                this.out = null;
            } else {
                try {
                    this.in = socket.getInputStream();
                    this.out = socket.getOutputStream();
                } catch (IOException e) {
                    throw new RuntimeException(e);
                }
            }
            if (initial != null && initial.length > 0) pre.write(initial, 0, initial.length);
        }

        public void setTimeout(int ms) {
            try {
                if (socket != null) socket.setSoTimeout(ms);
            } catch (Exception ignored) {}
        }

        public int readSome(byte[] b, int off, int len) throws IOException {
            int n = 0;
            synchronized (pre) {
                int avail = pre.size() - prePos;
                if (avail > 0) {
                    n = Math.min(avail, len);
                    byte[] all = pre.toByteArray();
                    System.arraycopy(all, prePos, b, off, n);
                    prePos += n;
                    if (prePos == all.length) {
                        pre.reset();
                        prePos = 0;
                    }
                    return n;
                }
            }
            return in.read(b, off, len);
        }

        public byte[] readExact(int n) throws IOException {
            if (n == 0) return new byte[0];
            byte[] out = new byte[n];
            int off = 0;
            while (off < n) {
                int r = readSome(out, off, n - off);
                if (r < 0) throw new EOFException("peer closed connection");
                if (r == 0) continue;
                off += r;
            }
            return out;
        }

        public void write(byte[] data) throws IOException {
            if (closed) throw new IOException("connection closed");
            synchronized (writeLock) {
                out.write(data);
                out.flush();
            }
        }

        public void write(byte[] data, int off, int len) throws IOException {
            write(Arrays.copyOfRange(data, off, off + len));
        }

        public void close() {
            if (closed) return;
            closed = true;
            try {
                if (socket != null) socket.close();
            } catch (Exception ignored) {}
        }

        public String peername() {
            try {
                if (socket != null && socket.getRemoteSocketAddress() != null) return socket.getRemoteSocketAddress().toString();
            } catch (Exception ignored) {}
            return "";
        }
    }

    public static final class WSConn extends Conn {
        private final Conn inner;
        private final boolean isClient;
        private final ByteArrayOutputStream inbuf = new ByteArrayOutputStream();
        private int inPos = 0;

        public WSConn(Conn inner, boolean isClient) {
            super(null, inner.kind.equals("tls") ? "wss" : (inner.kind.equals("wss") ? "wss" : "ws"), null);
            this.inner = inner;
            this.isClient = isClient;
        }

        @Override public void setTimeout(int ms) { inner.setTimeout(ms); }
        @Override public String peername() { return inner.peername(); }
        @Override public void close() {
            if (closed) return;
            closed = true;
            try { rawFrame(0x8, new byte[0], isClient, false); } catch (Exception ignored) {}
            inner.close();
        }

        private void rawFrame(int opcode, byte[] payload, boolean mask, boolean lockHeld) throws IOException {
            int ln = payload.length;
            ByteArrayOutputStream hdr = new ByteArrayOutputStream();
            hdr.write(0x80 | (opcode & 0x0f));
            int mbit = mask ? 0x80 : 0;
            if (ln < 126) hdr.write(mbit | ln);
            else if (ln < 65536) {
                hdr.write(mbit | 126);
                hdr.write((ln >>> 8) & 0xff);
                hdr.write(ln & 0xff);
            } else {
                hdr.write(mbit | 127);
                byte[] be = Crypto.be64(ln);
                hdr.write(be, 0, 8);
            }
            byte[] data = payload;
            if (mask) {
                byte[] key = Crypto.randomBytes(4);
                hdr.write(key, 0, 4);
                data = new byte[ln];
                for (int i = 0; i < ln; i++) data[i] = (byte) (payload[i] ^ key[i & 3]);
            }
            byte[] h = hdr.toByteArray();
            if (lockHeld) {
                inner.write(h);
                if (data.length > 0) inner.write(data);
            } else {
                synchronized (inner.writeLock) {
                    inner.write(h);
                    if (data.length > 0) inner.write(data);
                }
            }
        }

        @Override public void write(byte[] data) throws IOException {
            if (closed) throw new IOException("connection closed");
            synchronized (inner.writeLock) {
                int step = 4 * 1024 * 1024;
                if (data.length == 0) { rawFrame(0x2, data, isClient, true); return; }
                for (int i = 0; i < data.length; i += step) {
                    rawFrame(0x2, Arrays.copyOfRange(data, i, Math.min(data.length, i + step)), isClient, true);
                }
            }
        }

        private boolean readOneFrame() throws IOException {
            byte[] h2 = inner.readExact(2);
            int b0 = h2[0] & 0xff;
            int b1 = h2[1] & 0xff;
            int opcode = b0 & 0x0f;
            boolean masked = (b1 & 0x80) != 0;
            long ln = b1 & 0x7f;
            if (ln == 126) {
                byte[] x = inner.readExact(2);
                ln = ((x[0] & 0xffL) << 8) | (x[1] & 0xffL);
            } else if (ln == 127) {
                byte[] x = inner.readExact(8);
                ln = 0;
                for (byte b : x) ln = (ln << 8) | (b & 0xffL);
            }
            if (ln > 64L * 1024 * 1024) throw new IOException("websocket frame too large");
            byte[] key = masked ? inner.readExact(4) : null;
            byte[] payload = ln > 0 ? inner.readExact((int) ln) : new byte[0];
            if (masked && payload.length > 0) {
                for (int i = 0; i < payload.length; i++) payload[i] ^= key[i & 3];
            }
            if (opcode == 0x8) {
                closed = true;
                inner.close();
                throw new EOFException("websocket closed by peer");
            }
            if (opcode == 0x9) {
                try { synchronized (inner.writeLock) { rawFrame(0xA, payload, isClient, true); } } catch (Exception ignored) {}
                return false;
            }
            if (opcode == 0xA) return false;
            if (opcode == 0x0 || opcode == 0x1 || opcode == 0x2) {
                inbuf.write(payload);
                return true;
            }
            return false;
        }

        @Override public int readSome(byte[] b, int off, int len) throws IOException {
            byte[] all = inbuf.toByteArray();
            if (all.length > inPos) {
                int take = Math.min(len, all.length - inPos);
                System.arraycopy(all, inPos, b, off, take);
                inPos += take;
                if (inPos >= all.length) { inbuf.reset(); inPos = 0; }
                return take;
            }
            while (!closed) {
                if (inbuf.size() > 0) {
                    all = inbuf.toByteArray();
                    int take = Math.min(len, all.length);
                    System.arraycopy(all, 0, b, off, take);
                    if (take == all.length) { inbuf.reset(); inPos = 0; }
                    else { inPos = take; }
                    return take;
                }
                readOneFrame();
            }
            throw new EOFException("connection closed");
        }

        @Override public byte[] readExact(int n) throws IOException {
            byte[] out = new byte[n];
            int off = 0;
            while (off < n) {
                int r = readSome(out, off, n - off);
                if (r < 0) throw new EOFException("peer closed connection");
                if (r > 0) off += r;
            }
            return out;
        }
    }

    public static final class Candidate {
        public final String kind, host, base, target;
        public final int port;
        public Candidate(String kind, String host, int port, String base, String target) {
            this.kind = kind; this.host = host; this.port = port; this.base = base; this.target = target;
        }
    }

    private static String rstripSlash(String s) {
        if (s == null) return "";
        while (s.endsWith("/")) s = s.substring(0, s.length() - 1);
        return s;
    }

    public static List<Candidate> parseTargetCandidates(String targetIn) {
        String t = targetIn == null ? "" : targetIn.trim();
        if (t.isEmpty()) throw new IllegalArgumentException("empty target");
        List<Candidate> out = new ArrayList<>();
        if (t.contains("://")) {
            String scheme; String rest; int idx = t.indexOf("://");
            scheme = t.substring(0, idx).toLowerCase(Locale.ROOT);
            rest = t.substring(idx + 3);
            String host; int port = -1; String base = "";
            if (rest.startsWith("[")) {
                int end = rest.indexOf(']');
                if (end < 0) throw new IllegalArgumentException("bad IPv6 target");
                host = rest.substring(1, end);
                String after = rest.substring(end + 1);
                if (after.startsWith(":")) {
                    int slash = after.indexOf('/');
                    String p = slash >= 0 ? after.substring(1, slash) : after.substring(1);
                    port = Integer.parseInt(p);
                }
                int slash = after.indexOf('/');
                if (slash >= 0) base = rstripSlash(after.substring(slash));
            } else {
                int slash = rest.indexOf('/');
                String auth = slash >= 0 ? rest.substring(0, slash) : rest;
                if (slash >= 0) base = rstripSlash(rest.substring(slash));
                int colon = auth.lastIndexOf(':');
                if (colon >= 0 && auth.indexOf(':') == colon) {
                    host = auth.substring(0, colon);
                    String p = auth.substring(colon + 1);
                    if (!p.isEmpty()) port = Integer.parseInt(p);
                } else host = auth;
            }
            if (host == null || host.isEmpty()) throw new IllegalArgumentException("target has no host");
            if (scheme.equals("tcp") || scheme.equals("tls")) {
                out.add(new Candidate(scheme, host, port > 0 ? port : 4444, "", t));
            } else if (scheme.equals("http") || scheme.equals("ws")) {
                int p = port > 0 ? port : 80;
                out.add(new Candidate("ws", host, p, base, t));
                out.add(new Candidate("poll", host, p, base, t));
            } else if (scheme.equals("https") || scheme.equals("wss")) {
                int p = port > 0 ? port : 443;
                out.add(new Candidate("wss", host, p, base, t));
                out.add(new Candidate("polltls", host, p, base, t));
            } else if (scheme.equals("poll")) {
                out.add(new Candidate("poll", host, port > 0 ? port : 80, base, t));
            } else if (scheme.equals("polls") || scheme.equals("polltls")) {
                out.add(new Candidate("polltls", host, port > 0 ? port : 443, base, t));
            } else {
                throw new IllegalArgumentException("unsupported scheme " + scheme);
            }
            return out;
        }
        String host;
        int port = -1;
        if (t.startsWith("[")) {
            int end = t.indexOf(']');
            if (end < 0) throw new IllegalArgumentException("bad IPv6 target");
            host = t.substring(1, end);
            String rest = t.substring(end + 1);
            if (rest.startsWith(":")) port = Integer.parseInt(rest.substring(1));
        } else if (t.indexOf(':') == t.lastIndexOf(':') && t.contains(":")) {
            String[] hp = t.split(":", 2);
            host = hp[0];
            if (hp[1].matches("\\d+")) port = Integer.parseInt(hp[1]);
            else host = t;
        } else {
            host = t;
        }
        if (port <= 0) {
            for (int p : new int[]{4444, 443, 80}) {
                for (String kind : new String[]{"tcp", "tls", "ws", "wss", "poll", "polltls"}) {
                    out.add(new Candidate(kind, host, p, "", t));
                }
            }
            return out;
        }
        for (String kind : new String[]{"tcp", "tls", "ws", "wss", "poll", "polltls"}) {
            out.add(new Candidate(kind, host, port, "", t));
        }
        return out;
    }

    private static SSLContext insecureClientContext;

    public static synchronized SSLContext insecureClientTls() {
        if (insecureClientContext != null) return insecureClientContext;
        try {
            SSLContext ctx = SSLContext.getInstance("TLS");
            ctx.init(null, new TrustManager[]{new X509TrustManager() {
                public void checkClientTrusted(X509Certificate[] chain, String authType) {}
                public void checkServerTrusted(X509Certificate[] chain, String authType) {}
                public X509Certificate[] getAcceptedIssuers() { return new X509Certificate[0]; }
            }}, new SecureRandom());
            insecureClientContext = ctx;
            return ctx;
        } catch (Exception e) {
            throw new RuntimeException(e);
        }
    }

    public static Socket tcpConnect(String host, int port, int timeoutMs) throws IOException {
        IOException last = null;
        for (java.net.InetAddress addr : java.net.InetAddress.getAllByName(host)) {
            Socket s = new Socket();
            try {
                s.connect(new InetSocketAddress(addr, port), timeoutMs);
                s.setTcpNoDelay(true);
                try {
                    s.setSendBufferSize(4 * 1024 * 1024);
                    s.setReceiveBufferSize(4 * 1024 * 1024);
                } catch (Exception ignored) {}
                return s;
            } catch (IOException e) {
                last = e;
                try { s.close(); } catch (Exception ignored) {}
            }
        }
        throw last != null ? last : new IOException("could not connect");
    }

    public static Socket tlsConnect(String host, int port, int timeoutMs) throws IOException {
        Socket raw = tcpConnect(host, port, timeoutMs);
        try {
            SSLSocket ssl = (SSLSocket) insecureClientTls().getSocketFactory().createSocket(raw, host, port, true);
            ssl.setSoTimeout(timeoutMs);
            ssl.startHandshake();
            return ssl;
        } catch (IOException e) {
            try { raw.close(); } catch (Exception ignored) {}
            throw e;
        }
    }

    public static Conn connectCandidate(Candidate c, int timeoutMs) throws IOException {
        if (c.kind.equals("tcp")) {
            Socket s = tcpConnect(c.host, c.port, timeoutMs);
            s.setSoTimeout(timeoutMs);
            return new Conn(s, "tcp", null);
        }
        if (c.kind.equals("tls")) {
            Socket s = tlsConnect(c.host, c.port, timeoutMs);
            s.setSoTimeout(timeoutMs);
            return new Conn(s, "tls", null);
        }
        if (c.kind.equals("ws") || c.kind.equals("wss")) {
            return wsConnect(c.host, c.port, c.kind.equals("wss"), c.base, timeoutMs);
        }
        if (c.kind.equals("poll") || c.kind.equals("polltls")) {
            // HTTP long-poll client (compatible with Python PollClientConn)
            return PollClientConn.open(c, timeoutMs);
        }
        throw new IOException("unknown transport " + c.kind);
    }

    public static Conn wsConnect(String host, int port, boolean tls, String base, int timeoutMs) throws IOException {
        Socket s = tls ? tlsConnect(host, port, timeoutMs) : tcpConnect(host, port, timeoutMs);
        s.setSoTimeout(timeoutMs);
        Conn conn = new Conn(s, tls ? "tls" : "tcp", null);
        try {
            String key = Base64.getEncoder().encodeToString(Crypto.randomBytes(16));
            String b = base == null ? "" : rstripSlash(base);
            int defaultPort = tls ? 443 : 80;
            String hostHdr = port == defaultPort ? host : host + ":" + port;
            StringBuilder req = new StringBuilder();
            req.append("GET ").append(b).append("/sm/ws HTTP/1.1\r\n");
            req.append("Host: ").append(hostHdr).append("\r\n");
            req.append("Upgrade: websocket\r\n");
            req.append("Connection: Upgrade\r\n");
            req.append("Sec-WebSocket-Key: ").append(key).append("\r\n");
            req.append("Sec-WebSocket-Version: 13\r\n");
            req.append("User-Agent: safe-mesenger/1\r\n");
            req.append("Cache-Control: no-cache\r\n\r\n");
            conn.write(req.toString().getBytes(StandardCharsets.ISO_8859_1));
            ByteArrayOutputStream head = new ByteArrayOutputStream();
            while (true) {
                byte[] one = conn.readExact(1);
                head.write(one[0]);
                byte[] hb = head.toByteArray();
                int n = hb.length;
                if (n >= 4 && hb[n - 4] == '\r' && hb[n - 3] == '\n' && hb[n - 2] == '\r' && hb[n - 1] == '\n') break;
                if (n > 32768) throw new IOException("ws handshake response too large");
            }
            String headText = new String(head.toByteArray(), StandardCharsets.ISO_8859_1);
            String statusLine = headText.split("\r\n", 2)[0];
            if (!statusLine.contains(" 101 ")) throw new IOException("ws upgrade refused: " + statusLine);
            String expect = Base64.getEncoder().encodeToString(
                    java.security.MessageDigest.getInstance("SHA-1").digest((key + WS_GUID).getBytes(StandardCharsets.US_ASCII)));
            if (!headText.contains(expect)) throw new IOException("bad websocket accept");
            conn.setTimeout(0);
            WSConn ws = new WSConn(conn, true);
            ws.setTimeout(0);
            return ws;
        } catch (Exception e) {
            conn.close();
            if (e instanceof IOException) throw (IOException) e;
            throw new IOException(e);
        }
    }

    // helper added via small subclass hack avoided: ignore closeOnFinalize via no-op
    // (kept as method on Conn below to simplify)

    /** Minimal HTTP request helper for poll transport and tests. */
    public static final class HttpResp {
        public int status;
        public Map<String, String> headers = new LinkedHashMap<>();
        public byte[] body;
    }

    public static HttpResp httpRequest(String method, String host, int port, boolean tls, String path,
                                       byte[] body, Map<String, String> headers, int timeoutMs) throws IOException {
        Socket s = tls ? tlsConnect(host, port, timeoutMs) : tcpConnect(host, port, timeoutMs);
        s.setSoTimeout(timeoutMs);
        try {
            OutputStream out = s.getOutputStream();
            InputStream in = s.getInputStream();
            StringBuilder sb = new StringBuilder();
            sb.append(method).append(" ").append(path).append(" HTTP/1.1\r\n");
            sb.append("Host: ").append(host).append(port == (tls ? 443 : 80) ? "" : ":" + port).append("\r\n");
            sb.append("Connection: close\r\n");
            if (headers != null) for (Map.Entry<String, String> e : headers.entrySet()) sb.append(e.getKey()).append(": ").append(e.getValue()).append("\r\n");
            if (body != null) sb.append("Content-Length: ").append(body.length).append("\r\n");
            sb.append("\r\n");
            out.write(sb.toString().getBytes(StandardCharsets.ISO_8859_1));
            if (body != null) out.write(body);
            out.flush();
            ByteArrayOutputStream head = new ByteArrayOutputStream();
            while (true) {
                int ch = in.read();
                if (ch < 0) throw new EOFException();
                head.write(ch);
                byte[] hb = head.toByteArray();
                int n = hb.length;
                if (n >= 4 && hb[n - 4] == '\r' && hb[n - 3] == '\n' && hb[n - 2] == '\r' && hb[n - 1] == '\n') break;
                if (n > 65536) throw new IOException("headers too large");
            }
            String[] lines = new String(head.toByteArray(), StandardCharsets.ISO_8859_1).split("\r\n");
            HttpResp resp = new HttpResp();
            try { resp.status = Integer.parseInt(lines[0].split(" ")[1]); } catch (Exception e) { resp.status = 0; }
            for (int i = 1; i < lines.length; i++) {
                int c = lines[i].indexOf(':');
                if (c > 0) resp.headers.put(lines[i].substring(0, c).trim().toLowerCase(Locale.ROOT), lines[i].substring(c + 1).trim());
            }
            int cl = -1;
            try { cl = Integer.parseInt(resp.headers.getOrDefault("content-length", "-1")); } catch (Exception ignored) {}
            if (cl >= 0) {
                byte[] b = new byte[cl];
                int off = 0;
                while (off < cl) {
                    int r = in.read(b, off, cl - off);
                    if (r < 0) break;
                    off += r;
                }
                resp.body = off == cl ? b : Arrays.copyOf(b, off);
            } else {
                ByteArrayOutputStream b = new ByteArrayOutputStream();
                byte[] buf = new byte[8192];
                int r;
                while ((r = in.read(buf)) >= 0) b.write(buf, 0, r);
                resp.body = b.toByteArray();
            }
            return resp;
        } finally {
            try { s.close(); } catch (Exception ignored) {}
        }
    }

    public static final class PollClientConn extends Conn {
        private final Candidate cand;
        private final String pid;
        private final Thread sender, receiver;
        private final Object lock = new Object();
        private final ByteArrayOutputStream inbox = new ByteArrayOutputStream();
        private final ByteArrayOutputStream outbox = new ByteArrayOutputStream();
        private int inPos = 0;
        private volatile String failReason = "";
        private final boolean schemeTls;
        private final java.util.concurrent.CountDownLatch created = new java.util.concurrent.CountDownLatch(1);

        private PollClientConn(Candidate c) {
            super(null, c.kind.equals("polltls") ? "polltls" : "poll", null);
            this.cand = c;
            this.pid = Crypto.hex(Crypto.randomBytes(16));
            this.schemeTls = c.kind.equals("polltls");
            this.sender = new Thread(this::senderLoop, "poll-send");
            this.receiver = new Thread(this::receiverLoop, "poll-recv");
            this.sender.setDaemon(true);
            this.receiver.setDaemon(true);
        }

        public static Conn open(Candidate c, int timeoutMs) throws IOException {
            PollClientConn p = new PollClientConn(c);
            p.sender.start();
            p.receiver.start();
            return p;
        }

        private String basePath() { return (cand.base == null ? "" : rstripSlash(cand.base)); }

        private void senderLoop() {
            try {
                boolean first = true;
                while (!closed) {
                    byte[] chunk;
                    synchronized (lock) {
                        while (outbox.size() == 0 && !closed) lock.wait(200);
                        if (closed) break;
                        byte[] all = outbox.toByteArray();
                        int take = Math.min(all.length, 2 * 1024 * 1024);
                        chunk = Arrays.copyOf(all, take);
                        outbox.reset();
                        outbox.write(all, take, all.length - take);
                    }
                    Map<String, String> h = new LinkedHashMap<>();
                    h.put("Content-Type", "application/octet-stream");
                    h.put("X-SafeMessenger", "1");
                    h.put("User-Agent", "safe-mesenger/1");
                    HttpResp r = httpRequest("POST", cand.host, cand.port, schemeTls,
                            basePath() + "/sm/p/put?pid=" + pid, chunk, h, 38000);
                    if (r.status != 200 && r.status != 204) {
                        failReason = "poll send rejected: HTTP " + r.status;
                        throw new IOException(failReason);
                    }
                    created.countDown();
                    first = false;
                }
            } catch (Exception e) {
                if (!closed) failReason = "poll send failed: " + e;
                closeLocal();
            }
        }

        private void receiverLoop() {
            try {
                if (!created.await(10, java.util.concurrent.TimeUnit.SECONDS)) {
                    throw new IOException("poll session creation timed out");
                }
                while (!closed) {
                    Map<String, String> h = new LinkedHashMap<>();
                    h.put("X-SafeMessenger", "1");
                    h.put("User-Agent", "safe-mesenger/1");
                    HttpResp r = httpRequest("GET", cand.host, cand.port, schemeTls,
                            basePath() + "/sm/p/get?pid=" + pid, null, h, 35000);
                    if (r.status == 200) {
                        if (r.body != null && r.body.length > 0) {
                            synchronized (lock) {
                                if (!closed) { inbox.write(r.body); lock.notifyAll(); }
                            }
                        }
                    } else if (r.status == 204) {
                        continue;
                    } else if (r.status == 404 || r.status == 410) {
                        failReason = "poll session ended";
                        throw new IOException(failReason);
                    } else {
                        failReason = "poll receive rejected: HTTP " + r.status;
                        throw new IOException(failReason);
                    }
                }
            } catch (Exception e) {
                if (!closed) failReason = "poll receive failed: " + e;
                closeLocal();
            }
        }

        private void closeLocal() {
            closed = true;
            synchronized (lock) { lock.notifyAll(); }
        }

        @Override public void write(byte[] data) throws IOException {
            synchronized (lock) {
                if (closed) throw new IOException(failReason.isEmpty() ? "poll connection closed" : failReason);
                outbox.write(data);
                lock.notifyAll();
            }
        }

        @Override public byte[] readExact(int n) throws IOException {
            byte[] out = new byte[n];
            int off = 0;
            synchronized (lock) {
                while (off < n) {
                    byte[] all = inbox.toByteArray();
                    int avail = all.length - inPos;
                    if (avail > 0) {
                        int take = Math.min(avail, n - off);
                        System.arraycopy(all, inPos, out, off, take);
                        inPos += take;
                        off += take;
                        if (inPos >= all.length) { inbox.reset(); inPos = 0; }
                        continue;
                    }
                    if (closed) throw new IOException(failReason.isEmpty() ? "poll connection closed" : failReason);
                    try { lock.wait(500); } catch (InterruptedException e) { throw new IOException("interrupted"); }
                }
            }
            return out;
        }

        @Override public int readSome(byte[] b, int off, int len) throws IOException {
            synchronized (lock) {
                while (true) {
                    byte[] all = inbox.toByteArray();
                    int avail = all.length - inPos;
                    if (avail > 0) {
                        int take = Math.min(avail, len);
                        System.arraycopy(all, inPos, b, off, take);
                        inPos += take;
                        if (inPos >= all.length) { inbox.reset(); inPos = 0; }
                        return take;
                    }
                    if (closed) throw new IOException(failReason.isEmpty() ? "poll connection closed" : failReason);
                    try { lock.wait(500); } catch (InterruptedException e) { throw new IOException("interrupted"); }
                }
            }
        }

        @Override public void close() {
            if (closed) return;
            closeLocal();
            try {
                new Thread(() -> {
                    try {
                        Map<String, String> h = new LinkedHashMap<>();
                        h.put("X-SafeMessenger", "1");
                        httpRequest("POST", cand.host, cand.port, schemeTls,
                                basePath() + "/sm/p/close?pid=" + pid, new byte[0], h, 5000);
                    } catch (Exception ignored) {}
                }).start();
            } catch (Exception ignored) {}
        }
    }

    // ---- One-port listener (TCP + HTTP/WS upgrade) ------------------------
    public interface IncomingHandler {
        void onAppConnection(Conn conn, boolean incoming);
    }

    public static final class Listener {
        private final IncomingHandler handler;
        private ServerSocket server;
        private volatile boolean running = false;
        private Thread acceptThread;
        public int port;
        public final int requestedPort;
        public final boolean strictPort;

        public Listener(IncomingHandler handler, int requestedPort, boolean strictPort) {
            this.handler = handler;
            this.requestedPort = requestedPort;
            this.strictPort = strictPort;
        }

        public void start() throws IOException {
            IOException last = null;
            int tries = strictPort ? 1 : 25;
            for (int p = requestedPort; p < requestedPort + tries; p++) {
                try {
                    ServerSocket ss = new ServerSocket();
                    ss.setReuseAddress(true);
                    ss.bind(new InetSocketAddress("0.0.0.0", p), 128);
                    server = ss;
                    port = ss.getLocalPort();
                    break;
                } catch (IOException e) {
                    last = e;
                }
            }
            if (server == null) throw last != null ? last : new IOException("could not bind port");
            running = true;
            acceptThread = new Thread(this::acceptLoop, "sm-accept");
            acceptThread.setDaemon(true);
            acceptThread.start();
        }

        public void stop() {
            running = false;
            try { if (server != null) server.close(); } catch (Exception ignored) {}
        }

        private void acceptLoop() {
            while (running) {
                try {
                    Socket s = server.accept();
                    Thread t = new Thread(() -> handleSocket(s), "sm-conn");
                    t.setDaemon(true);
                    t.start();
                } catch (IOException e) {
                    if (running) { try { Thread.sleep(50); } catch (Exception ignored) {} }
                }
            }
        }

        private void handleSocket(Socket s) {
            Conn conn = null;
            try {
                s.setSoTimeout(10000);
                s.setTcpNoDelay(true);
                InputStream in = s.getInputStream();
                int first = in.read();
                if (first < 0) { s.close(); return; }
                if (first == 0x16) {
                    // TLS server support is not enabled in this build.
                    s.close();
                    return;
                }
                byte[] head = new byte[8];
                head[0] = (byte) first;
                int off = 1;
                while (off < 8) {
                    int r = in.read(head, off, 8 - off);
                    if (r < 0) { s.close(); return; }
                    off += r;
                }
                conn = new Conn(s, "tcp", head);
                if (Arrays.equals(head, APP_MAGIC)) {
                    conn.setTimeout(0);
                    handler.onAppConnection(conn, true);
                    return;
                }
                String hs = new String(head, StandardCharsets.ISO_8859_1);
                if (hs.startsWith("GET ") || hs.startsWith("POST ") || hs.startsWith("HEAD ")
                        || hs.startsWith("PUT ") || hs.startsWith("DELETE ") || hs.startsWith("OPTIONS ")
                        || hs.startsWith("CONNECT ")) {
                    handleHttp(conn, head);
                    return;
                }
                conn.close();
            } catch (Exception e) {
                try { if (conn != null) conn.close(); else s.close(); } catch (Exception ignored) {}
            }
        }

        private void handleHttp(Conn conn, byte[] initial) throws IOException {
            conn.setTimeout(15000);
            ByteArrayOutputStream req = new ByteArrayOutputStream();
            req.write(initial);
            while (true) {
                byte[] all = req.toByteArray();
                int n = all.length;
                if (n >= 4 && all[n - 4] == '\r' && all[n - 3] == '\n' && all[n - 2] == '\r' && all[n - 1] == '\n') break;
                if (n > 65536) throw new IOException("headers too large");
                req.write(conn.readExact(1)[0]);
            }
            String[] lines = new String(req.toByteArray(), StandardCharsets.ISO_8859_1).split("\r\n");
            String[] rl = lines[0].split(" ");
            String method = rl[0].toUpperCase(Locale.ROOT);
            String target = rl.length > 1 ? rl[1] : "/";
            String path = target;
            int qi = path.indexOf('?');
            String query = "";
            if (qi >= 0) { query = path.substring(qi + 1); path = path.substring(0, qi); }
            Map<String, String> headers = new LinkedHashMap<>();
            for (int i = 1; i < lines.length; i++) {
                int c = lines[i].indexOf(':');
                if (c > 0) headers.put(lines[i].substring(0, c).trim().toLowerCase(Locale.ROOT), lines[i].substring(c + 1).trim());
            }
            if (path.equals("/sm/ws") && method.equals("GET") && headers.containsKey("sec-websocket-key")) {
                String key = headers.get("sec-websocket-key");
                String accept;
                try {
                    accept = Base64.getEncoder().encodeToString(java.security.MessageDigest.getInstance("SHA-1")
                            .digest((key + WS_GUID).getBytes(StandardCharsets.US_ASCII)));
                } catch (Exception e) { throw new IOException(e); }
                String resp = "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
                        + "Sec-WebSocket-Accept: " + accept + "\r\n\r\n";
                conn.write(resp.getBytes(StandardCharsets.ISO_8859_1));
                conn.setTimeout(0);
                WSConn ws = new WSConn(conn, false);
                ws.setTimeout(0);
                handler.onAppConnection(ws, true);
                return;
            }
            if (path.equals("/sm/health")) {
                byte[] body = "{\"app\":\"safe-mesenger\",\"ok\":true}".getBytes(StandardCharsets.UTF_8);
                String resp = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: " + body.length
                        + "\r\nConnection: close\r\n\r\n";
                conn.write((resp.getBytes(StandardCharsets.ISO_8859_1)));
                conn.write(body);
                conn.close();
                return;
            }
            if (method.equals("POST") && path.equals("/sm/p/close")) {
                String resp = "HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n";
                conn.write(resp.getBytes(StandardCharsets.ISO_8859_1));
                conn.close();
                return;
            }
            // Poll endpoints are not used when WebSocket connects; reply 404.
            byte[] body = "{\"error\":\"not found\"}".getBytes(StandardCharsets.UTF_8);
            String resp = "HTTP/1.1 404 Not Found\r\nContent-Type: application/json\r\nContent-Length: "
                    + body.length + "\r\nConnection: close\r\n\r\n";
            conn.write(resp.getBytes(StandardCharsets.ISO_8859_1));
            conn.write(body);
            conn.close();
        }
    }
}
