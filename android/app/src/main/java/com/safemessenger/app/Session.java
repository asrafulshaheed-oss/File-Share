package com.safemessenger.app;

import com.safemessenger.app.Json.JsonObject;
import com.safemessenger.app.Json.JsonArray;


import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.ArrayDeque;

/** Encrypted, sequenced, authenticated frame session (port of safe-mesenger.py Session). */
public final class Session {
    public interface Host {
        void onCtrl(Session session, JsonObject obj);
        void onData(Session session, long tid, long offset, byte[] chunk);
        void onSessionClosed(Session session, String reason);
    }

    public static final int F_CTRL = 1, F_DATA = 2, F_PING = 3;
    private static final long PING_INTERVAL_MS = 3000;
    private static final long DEAD_AFTER_MS = 14000;
    private static final int DATA_QUEUE_MAX = 12 * 1024 * 1024;
    private static final int CTRL_QUEUE_MAX = 8000;
    private static final int MAX_PLAIN_FRAME = 24 * 1024 * 1024;

    public final Host host;
    public final Transport.Conn conn;
    public final String peerFp;
    public final boolean initiator;
    public final String address;
    public final String transport;
    public final String aeadKind;
    private final Crypto.Aead tx, rx;
    private long txSeq = 1, rxSeq = 1;
    private final Object lock = new Object();
    private final ArrayDeque<byte[]> qCtrl = new ArrayDeque<>();
    private final ArrayDeque<byte[]> qData = new ArrayDeque<>();
    private long dataBytes = 0;
    public volatile boolean closed = false;
    private volatile String closeReason = "";
    public final long connectedAt = System.currentTimeMillis();
    private volatile long lastRecv = System.currentTimeMillis();
    private volatile long lastSend = System.currentTimeMillis();
    public volatile long bytesTx = 0, bytesRx = 0;
    private final Thread writer, reader, watchdog;

    public Session(Host host, Transport.Conn conn, String peerFp, Handshake.Context ctx,
                   boolean initiator, String address) {
        this.host = host;
        this.conn = conn;
        this.peerFp = peerFp;
        this.initiator = initiator;
        this.address = address == null ? "" : address;
        this.transport = conn.kind;
        this.aeadKind = ctx.kind;
        this.tx = new Crypto.Aead(ctx.kind, ctx.txKey);
        this.rx = new Crypto.Aead(ctx.kind, ctx.rxKey);
        conn.setTimeout(0);
        writer = new Thread(this::writerLoop, "sess-writer");
        reader = new Thread(this::readerLoop, "sess-reader");
        watchdog = new Thread(this::watchdogLoop, "sess-watch");
        writer.setDaemon(true);
        reader.setDaemon(true);
        watchdog.setDaemon(true);
        writer.start();
        reader.start();
        watchdog.start();
    }

    public JsonObject info() {
        JsonObject o = new JsonObject();
        try {
            o.put("peer", peerFp);
            o.put("transport", transport);
            o.put("initiator", initiator);
            o.put("address", address);
            o.put("aead", aeadKind);
            o.put("connected_at", connectedAt / 1000.0);
            o.put("bytes_tx", bytesTx);
            o.put("bytes_rx", bytesRx);
            o.put("closed", closed);
        } catch (Exception ignored) {}
        return o;
    }

    public void sendCtrl(JsonObject obj) throws IOException {
        byte[] plain = Crypto.concat(new byte[]{F_CTRL}, Crypto.canonBytes(obj));
        synchronized (lock) {
            if (closed) throw new IOException(closeReason.isEmpty() ? "session closed" : closeReason);
            if (qCtrl.size() >= CTRL_QUEUE_MAX) throw new IOException("control queue full");
            qCtrl.addLast(plain);
            lock.notifyAll();
        }
    }

    public void sendData(long tid, long offset, byte[] chunk) throws IOException {
        byte[] plain = new byte[1 + 4 + 8 + chunk.length];
        plain[0] = F_DATA;
        plain[1] = (byte) (tid >>> 24);
        plain[2] = (byte) (tid >>> 16);
        plain[3] = (byte) (tid >>> 8);
        plain[4] = (byte) tid;
        System.arraycopy(Crypto.be64(offset), 0, plain, 5, 8);
        System.arraycopy(chunk, 0, plain, 13, chunk.length);
        synchronized (lock) {
            while (dataBytes >= DATA_QUEUE_MAX && !closed) {
                try { lock.wait(250); } catch (InterruptedException e) { throw new IOException("interrupted"); }
            }
            if (closed) throw new IOException(closeReason.isEmpty() ? "session closed" : closeReason);
            qData.addLast(plain);
            dataBytes += plain.length;
            lock.notifyAll();
        }
    }

    private byte[] nextPlaintext() {
        synchronized (lock) {
            while (!closed && qCtrl.isEmpty() && qData.isEmpty()) {
                long waitFor = PING_INTERVAL_MS - (System.currentTimeMillis() - lastSend);
                if (waitFor <= 0) return new byte[]{F_PING};
                try { lock.wait(Math.min(waitFor, 500)); } catch (InterruptedException e) { return null; }
            }
            if (closed) return null;
            if (!qCtrl.isEmpty()) return qCtrl.pollFirst();
            byte[] p = qData.pollFirst();
            dataBytes -= p.length;
            lock.notifyAll();
            return p;
        }
    }

    private void writerLoop() {
        try {
            while (!closed) {
                byte[] plain = nextPlaintext();
                if (plain == null) return;
                if (closed) return;
                long seq = txSeq++;
                byte[] frame = Handshake.makeFrame(tx, seq, plain);
                conn.write(frame);
                lastSend = System.currentTimeMillis();
                bytesTx += frame.length;
            }
        } catch (Exception e) {
            close("send failed: " + messageOf(e));
        }
    }

    private void readerLoop() {
        int overhead = rx.overhead();
        try {
            while (!closed) {
                byte[] hdr = conn.readExact(12);
                long seq = 0;
                for (int i = 0; i < 8; i++) seq = (seq << 8) | (hdr[i] & 0xffL);
                int ctlen = ((hdr[8] & 0xff) << 24) | ((hdr[9] & 0xff) << 16) | ((hdr[10] & 0xff) << 8) | (hdr[11] & 0xff);
                if (seq != rxSeq) throw new IOException("frame sequence mismatch");
                if (ctlen < overhead || ctlen > MAX_PLAIN_FRAME + overhead) throw new IOException("frame too large/small");
                byte[] body = conn.readExact(ctlen);
                byte[] nonce = Crypto.concat(new byte[4], Crypto.be64(seq));
                byte[] plain;
                try {
                    plain = rx.decrypt(nonce, body, hdr);
                } catch (Exception e) {
                    throw new IOException("frame authentication failed");
                }
                rxSeq++;
                lastRecv = System.currentTimeMillis();
                bytesRx += 12 + ctlen;
                if (plain.length == 0) throw new IOException("empty frame");
                int ftype = plain[0] & 0xff;
                if (ftype == F_CTRL) {
                    JsonObject obj;
                    try {
                        obj = Json.parseObject(new String(plain, 1, plain.length - 1, StandardCharsets.UTF_8));
                    } catch (Exception e) {
                        throw new IOException("bad control JSON");
                    }
                    try { host.onCtrl(this, obj); } catch (Exception e) { e.printStackTrace(); }
                } else if (ftype == F_DATA) {
                    if (plain.length < 13) throw new IOException("short data frame");
                    long tid = ((plain[1] & 0xffL) << 24) | ((plain[2] & 0xffL) << 16) | ((plain[3] & 0xffL) << 8) | (plain[4] & 0xffL);
                    long offset = 0;
                    for (int i = 5; i < 13; i++) offset = (offset << 8) | (plain[i] & 0xffL);
                    byte[] chunk = new byte[plain.length - 13];
                    System.arraycopy(plain, 13, chunk, 0, chunk.length);
                    try { host.onData(this, tid, offset, chunk); } catch (Exception e) { e.printStackTrace(); }
                } else if (ftype == F_PING) {
                    continue;
                } else {
                    throw new IOException("unknown frame type");
                }
            }
        } catch (Exception e) {
            close("receive failed: " + messageOf(e));
        }
    }

    private void watchdogLoop() {
        while (!closed) {
            try { Thread.sleep(500); } catch (InterruptedException e) { return; }
            if (closed) return;
            if (System.currentTimeMillis() - lastRecv > DEAD_AFTER_MS) {
                close("peer stopped responding");
                return;
            }
        }
    }

    private static String messageOf(Throwable e) {
        String m = e.getMessage();
        return (m == null || m.isEmpty()) ? e.getClass().getSimpleName() : m;
    }

    public void close(String reason) {
        synchronized (lock) {
            if (closed) return;
            closed = true;
            closeReason = reason == null ? "closed" : reason;
            qCtrl.clear();
            qData.clear();
            dataBytes = 0;
            lock.notifyAll();
        }
        try { conn.close(); } catch (Exception ignored) {}
        try { host.onSessionClosed(this, closeReason); } catch (Exception ignored) {}
    }
}
