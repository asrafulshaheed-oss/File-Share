package com.safemessenger.app;

import com.safemessenger.app.Json.JsonArray;
import com.safemessenger.app.Json.JsonObject;

import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.nio.file.Files;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.Comparator;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;

/** Core SafeMessenger protocol/state; pure Java, shared by the Android app and desktop tests. */
public final class MessengerApp implements Session.Host {
    public static final String APP_VERSION = "1.0.0";
    public static final int PROTO_VERSION = 1;
    public static final int MAX_TEXT = 100000;
    public static final int MAX_NAME = 120;
    public static final int MAX_ENTRIES = 250000;
    public static final int MAX_DIRS = 200000;
    public static final int MAX_BATCH = 1000;
    public static final long MAX_VOICE_BYTES = 100L * 1024 * 1024;
    public static final double DEFAULT_GRACE = 300.0;

    public interface EventPublisher {
        void publish(String event, JsonObject data);
    }

    public final File home, downloadDir, voiceDir, partialsDir, stagingDir;
    public final Identity identity;
    public final Store store;
    public final int requestedPort;
    public volatile EventPublisher publisher;
    public volatile String guiBaseUrl = "";
    public volatile boolean running = false;
    public int listenPort = 0;
    private Transport.Listener listener;
    public final Map<String, Session> sessions = new ConcurrentHashMap<>();
    private final Map<String, Dialer> dialers = new HashMap<>();
    private final Map<String, OutgoingBatch> outgoingRuntimes = new HashMap<>();
    private final Map<String, IncomingBatch> incomingRuntimes = new HashMap<>();
    private final Map<Long, IncomingBatch> incomingByTid = new ConcurrentHashMap<>();
    private final Map<String, Long> lastTransferSave = new HashMap<>();
    private final Set<String> selfTargets = new HashSet<>();
    private long lastSnapshotWrite = 0;

    public static class SelfTarget extends Exception {}
    public static class DuplicateSession extends Exception {
        public final String fp;
        public DuplicateSession(String fp) { super("duplicate session"); this.fp = fp; }
    }
    public static class AuthRejected extends Exception {
        public final boolean permanent;
        public AuthRejected(String reason, boolean permanent) { super(reason); this.permanent = permanent; }
    }

    public MessengerApp(File home, int port, String name) throws Exception {
        this.home = home.getAbsoluteFile();
        if (!this.home.exists()) this.home.mkdirs();
        this.downloadDir = new File(this.home, "downloads");
        this.voiceDir = new File(downloadDir, "Voice Messages");
        this.partialsDir = new File(this.home, "partials");
        this.stagingDir = new File(this.home, "staging");
        for (File d : new File[]{downloadDir, voiceDir, partialsDir, stagingDir}) {
            if (!d.exists()) d.mkdirs();
        }
        this.requestedPort = port;
        this.identity = new Identity(this.home, name);
        this.store = new Store(this.home);
    }

    // ---- lifecycle --------------------------------------------------------
    public synchronized void start() throws IOException {
        if (running) return;
        running = true;
        listener = new Transport.Listener(this::handleAppConn, requestedPort, false);
        listener.start();
        listenPort = listener.port;
        List<String> targets = new ArrayList<>();
        for (JsonObject a : store.listAddresses()) {
            if (a.optBoolean("enabled", true) && !selfTargets.contains(a.optString("target"))) {
                targets.add(a.optString("target"));
            }
        }
        for (String t : targets) ensureDialer(t);
    }

    public synchronized void stop() {
        if (!running) return;
        running = false;
        for (Dialer d : new ArrayList<>(dialers.values())) d.stopDialer();
        dialers.clear();
        for (Session s : new ArrayList<>(sessions.values())) {
            try { s.close("shutting down"); } catch (Exception ignored) {}
        }
        sessions.clear();
        synchronized (outgoingRuntimes) {
            for (OutgoingBatch rt : outgoingRuntimes.values()) rt.stop();
            outgoingRuntimes.clear();
        }
        synchronized (incomingRuntimes) {
            for (IncomingBatch b : incomingRuntimes.values()) b.closeFiles();
            incomingRuntimes.clear();
        }
        incomingByTid.clear();
        if (listener != null) listener.stop();
        store.save();
    }

    public void publish(String event, JsonObject data) {
        EventPublisher p = publisher;
        if (p != null) {
            try { p.publish(event, data); } catch (Exception ignored) {}
        }
    }

    // ---- listening / dialing ----------------------------------------------
    public void handleAppConn(Transport.Conn conn, boolean incoming) {
        try {
            Handshake.Result res = Handshake.perform(conn, identity, incoming, listenPort, incoming ? 15000 : 10000);
            if (res.peer.fp.equals(identity.fp)) {
                conn.close();
                return;
            }
            attachSession(conn, res, !incoming, "");
        } catch (Exception e) {
            try { conn.close(); } catch (Exception ignored) {}
        }
    }

    public Session sessionFor(String fp) {
        Session s = sessions.get(fp);
        return (s != null && !s.closed) ? s : null;
    }

    public boolean sendCtrlToPeer(String fp, JsonObject obj) {
        Session s = sessionFor(fp);
        if (s == null) return false;
        try { s.sendCtrl(obj); return true; } catch (Exception e) { return false; }
    }

    public synchronized void ensureDialer(String target) {
        if (selfTargets.contains(target)) return;
        Dialer d = dialers.get(target);
        if (d != null && d.isAlive() && !d.stop) return;
        d = new Dialer(target);
        dialers.put(target, d);
        d.setDaemon(true);
        d.start();
    }

    private class Dialer extends Thread {
        final String target;
        volatile boolean stop = false;
        volatile String lastError = "";
        volatile String lastFp = null;
        double backoff = 1.0;

        Dialer(String target) { super("dialer-" + target); this.target = target; }
        void stopDialer() {
            stop = true;
            interrupt();
            Session s = sessions.get(lastFp == null ? "" : lastFp);
            if (s != null) s.close("dialer stopped");
        }
        public void run() {
            while (running && !stop) {
                JsonObject addr = store.getAddress(target);
                if (addr == null || !addr.optBoolean("enabled", true)) return;
                String fp = addr.optString("fp", "");
                Session cur = fp.isEmpty() ? null : sessionFor(fp);
                if (cur != null) {
                    try { Thread.sleep(300); } catch (InterruptedException e) { return; }
                    continue;
                }
                try {
                    Session s = dialTarget(target);
                    lastError = "";
                    lastFp = s.peerFp;
                    backoff = 1.0;
                    while (!stop && running && !s.closed) {
                        try { Thread.sleep(200); } catch (InterruptedException e) { break; }
                    }
                    if (stop) break;
                    try { Thread.sleep(300); } catch (InterruptedException e) { break; }
                } catch (SelfTarget e) {
                    onSelfTarget(target);
                    return;
                } catch (AuthRejected e) {
                    lastError = e.getMessage() == null ? "rejected" : e.getMessage();
                    store.addressFail(target);
                    try { Thread.sleep((long) (e.permanent ? 12000 : Math.max(6000, backoff * 1000))); } catch (InterruptedException ie) { return; }
                    backoff = Math.min(12.0, Math.max(backoff, 3.0));
                } catch (DuplicateSession e) {
                    lastFp = e.fp;
                    try { Thread.sleep(1000); } catch (InterruptedException ie) { return; }
                } catch (Exception e) {
                    lastError = e.getMessage() == null ? e.getClass().getSimpleName() : e.getMessage();
                    store.addressFail(target);
                    try { Thread.sleep((long) (backoff * 1000)); } catch (InterruptedException ie) { return; }
                    backoff = Math.min(12.0, backoff * 1.6);
                }
            }
        }
    }

    private Session dialTarget(String target) throws Exception {
        List<Transport.Candidate> cands = Transport.parseTargetCandidates(target);
        Exception last = null;
        for (Transport.Candidate cand : cands) {
            if (!running) throw new AuthRejected("stopped", false);
            Transport.Conn conn = null;
            try {
                conn = Transport.connectCandidate(cand, 8000);
                Handshake.Result res = Handshake.perform(conn, identity, false, listenPort, 10000);
                if (res.peer.fp.equals(identity.fp)) {
                    conn.close();
                    throw new SelfTarget();
                }
                return attachSession(conn, res, true, target);
            } catch (SelfTarget | DuplicateSession | AuthRejected e) {
                if (conn != null) conn.close();
                throw e;
            } catch (Exception e) {
                last = e;
                if (conn != null) conn.close();
            }
        }
        throw last != null ? last : new IOException("all transports failed");
    }

    private void onSelfTarget(String target) {
        selfTargets.add(target);
        store.setAddressEnabled(target, false);
        JsonObject toast = new JsonObject();
        toast.put("text", target + " is this device's own address; target disabled.");
        toast.put("level", "warn");
        publish("toast", toast);
        publishTargets();
    }

    private Session attachSession(Transport.Conn conn, Handshake.Result res, boolean initiator, String address) throws Exception {
        String fp = res.peer.fp;
        String bundleB64 = Crypto.b64e(res.peer.bundle);
        synchronized (this) {
            if (fp.equals(identity.fp)) throw new AuthRejected("connected to self", true);
            JsonObject peer = store.getPeer(fp);
            if (peer != null) {
                if (!bundleB64.equals(peer.optString("bundle", ""))) {
                    JsonObject toast = new JsonObject();
                    toast.put("text", "Security alert: identity key mismatch for " + fp.substring(0, Math.min(8, fp.length())) + "; connection refused.");
                    toast.put("level", "error");
                    publish("toast", toast);
                    conn.close();
                    throw new AuthRejected("identity key mismatch", true);
                }
                if (peer.optBoolean("blocked", false)) throw new AuthRejected("peer is blocked", true);
            } else {
                peer = new JsonObject();
                peer.put("fp", fp);
                peer.put("bundle", bundleB64);
                peer.put("id_pub", Crypto.b64e(res.peer.idPub));
                peer.put("x_pub", Crypto.b64e(res.peer.xPub));
                peer.put("kem_pub", Crypto.b64e(res.peer.kemPub));
                peer.put("name", res.peer.name);
                peer.put("verified", false);
                peer.put("blocked", false);
                peer.put("alert", "");
                peer.put("first_seen", System.currentTimeMillis() / 1000.0);
                peer.put("last_seen", System.currentTimeMillis() / 1000.0);
                peer.put("instance_id", res.peer.instanceId);
                for (JsonObject other : store.listPeers()) {
                    if (!other.optString("fp").equals(fp) && other.optBoolean("verified", false)
                            && other.optString("name", "").equalsIgnoreCase(res.peer.name)) {
                        peer.put("alert", "same name as verified peer " + other.optString("fp").substring(0, Math.min(8, other.optString("fp").length())));
                        JsonObject toast = new JsonObject();
                        toast.put("text", "Warning: a new identity uses the name of a verified peer. Verify the safety number!");
                        toast.put("level", "warn");
                        publish("toast", toast);
                        break;
                    }
                }
            }
            if (peer.optBoolean("blocked", false)) {
                conn.close();
                throw new AuthRejected("peer is blocked", true);
            }
            if (address != null && !address.isEmpty()) {
                JsonObject row = store.getAddress(address);
                if (row != null && !row.optString("fp", "").isEmpty() && !row.optString("fp").equals(fp)) {
                    JsonObject toast = new JsonObject();
                    toast.put("text", "Security alert: " + address + " presented a different identity than before. Refused.");
                    toast.put("level", "error");
                    publish("toast", toast);
                    conn.close();
                    throw new AuthRejected("target bound to a different identity", true);
                }
            }
            Session existing = sessionFor(fp);
            if (existing != null) {
                boolean localSmaller = identity.instanceId.compareTo(peer.optString("instance_id", "")) < 0;
                boolean preferNew = (initiator == localSmaller);
                if (!preferNew) {
                    conn.close();
                    throw new DuplicateSession(fp);
                }
                try { existing.close("replaced by preferred session"); } catch (Exception ignored) {}
            }
            peer.put("name", res.peer.name);
            peer.put("last_seen", System.currentTimeMillis() / 1000.0);
            peer.put("instance_id", res.peer.instanceId);
            store.putPeer(peer);
            if (address != null && !address.isEmpty()) {
                JsonObject row = store.getAddress(address);
                if (row == null) {
                    row = new JsonObject();
                    row.put("target", address);
                    row.put("fp", fp);
                    row.put("enabled", true);
                    row.put("auto", false);
                    row.put("last_ok", System.currentTimeMillis() / 1000.0);
                    row.put("fail_count", 0);
                    store.putAddress(row);
                } else {
                    store.addressOk(address, fp);
                }
            }
            Session sess = new Session(this, conn, fp, res.ctx, initiator, address);
            sessions.put(fp, sess);
            publishPeers();
            publishTargets();
            JsonObject pres = new JsonObject();
            pres.put("peer", fp);
            pres.put("online", true);
            publish("presence", pres);
            flushForPeer(sess);
            return sess;
        }
    }

    private void flushForPeer(Session session) {
        String fp = session.peerFp;
        for (JsonObject m : store.allMessages()) {
            if (!fp.equals(m.optString("peer")) || !"out".equals(m.optString("dir"))) continue;
            if (!"text".equals(m.optString("kind"))) continue;
            if (!"queued".equals(m.optString("status"))) continue;
            try {
                JsonObject c = new JsonObject();
                c.put("t", "msg"); c.put("id", m.optString("id")); c.put("ts", m.optDouble("ts", 0)); c.put("text", m.optString("text"));
                session.sendCtrl(c);
                m.put("status", "sent");
                store.updateMessage(m);
                publishMessageUpdate(m);
            } catch (Exception e) { return; }
        }
        List<JsonObject> active = store.listTransfers(fp, true);
        List<JsonObject> syncItems = new ArrayList<>();
        for (JsonObject meta : active) {
            if (!"out".equals(meta.optString("dir"))) continue;
            String st = meta.optString("status");
            if (st.equals("waiting_peer") || st.equals("offer")) {
                try { sendOffer(meta, session); } catch (Exception e) { continue; }
                meta.put("status", "offer");
                store.saveTransfer(meta);
                setTransferMessage(meta, "offer", null);
                publishTransfer(meta, true);
            } else if (st.equals("accepted") || st.equals("transferring") || st.equals("running") || st.equals("interrupted")) {
                meta.put("status", "transferring");
                store.saveTransfer(meta);
                setTransferMessage(meta, "transferring", null);
                publishTransfer(meta, true);
                JsonObject item = new JsonObject();
                item.put("bid", meta.optString("bid"));
                JsonArray tids = new JsonArray();
                JsonArray arr = meta.optJSONArray("entries");
                if (arr != null) for (int i = 0; i < arr.length(); i++) {
                    JsonObject e = arr.optJSONObject(i);
                    if (e != null && "file".equals(e.optString("type"))) {
                        JsonObject t = new JsonObject();
                        t.put("tid", e.optLong("tid", 0));
                        t.put("size", e.optLong("size", 0));
                        tids.put(t);
                    }
                }
                item.put("tids", tids);
                syncItems.add(item);
            }
        }
        if (!syncItems.isEmpty()) {
            try {
                JsonObject s = new JsonObject();
                s.put("t", "sync");
                JsonArray arr = new JsonArray();
                for (JsonObject it : syncItems) arr.put(it);
                s.put("items", arr);
                session.sendCtrl(s);
            } catch (Exception ignored) {}
        }
    }

    // ---- Session.Host -----------------------------------------------------
    @Override public void onSessionClosed(Session session, String reason) {
        boolean removed = false;
        synchronized (this) {
            if (sessions.get(session.peerFp) == session) {
                sessions.remove(session.peerFp);
                removed = true;
            }
        }
        if (!removed) return;
        synchronized (outgoingRuntimes) {
            for (OutgoingBatch rt : new ArrayList<>(outgoingRuntimes.values())) {
                if (session.peerFp.equals(rt.meta.optString("fp"))) {
                    rt.stop();
                }
            }
        }
        synchronized (incomingRuntimes) {
            for (IncomingBatch b : new ArrayList<>(incomingRuntimes.values())) {
                if (session.peerFp.equals(b.meta.optString("fp"))) {
                    synchronized (b.lock) {
                        if (!b.finished && !b.failed) {
                            b.closeFiles();
                            store.saveTransfer(b.meta);
                        }
                    }
                }
            }
        }
        JsonObject pres = new JsonObject();
        pres.put("peer", session.peerFp);
        pres.put("online", false);
        publish("presence", pres);
        JsonObject typing = new JsonObject();
        typing.put("peer", session.peerFp);
        typing.put("on", false);
        publish("typing", typing);
        publishPeers();
    }

    @Override public void onData(Session session, long tid, long offset, byte[] chunk) {
        IncomingBatch b = incomingByTid.get(tid);
        if (b == null) return;
        if (!session.peerFp.equals(b.meta.optString("fp"))) return;
        b.receiveData(tid, offset, chunk);
    }

    @Override public void onCtrl(Session session, JsonObject obj) {
        String t = obj.optString("t");
        try {
            switch (t) {
                case "msg": handleCtrlMsg(session, obj); break;
                case "ack": handleCtrlAck(session, obj); break;
                case "typing": {
                    JsonObject ty = new JsonObject();
                    ty.put("peer", session.peerFp); ty.put("on", obj.optBoolean("on", false));
                    publish("typing", ty);
                    break;
                }
                case "offer": handleCtrlOffer(session, obj); break;
                case "accept": handleCtrlAccept(session, obj); break;
                case "decline": handleCtrlDecline(session, obj); break;
                case "sync": handleCtrlSync(session, obj); break;
                case "sync_ack": handleCtrlSyncAck(session, obj); break;
                case "prog": handleCtrlProg(session, obj); break;
                case "file_begin": handleCtrlFileBegin(session, obj); break;
                case "file_done": handleCtrlFileDone(session, obj); break;
                case "file_restart": handleCtrlFileRestart(session, obj); break;
                case "need": handleCtrlNeed(session, obj); break;
                case "batch_done": handleCtrlBatchDone(session, obj); break;
                case "cancel": handleCtrlCancel(session, obj); break;
                case "call": handleCallCtrl(session, obj); break;
                default: break;
            }
        } catch (Exception e) {
            // ignore single control error, keep session alive
        }
    }

    // ---- messaging --------------------------------------------------------
    public JsonObject resolvePeer(String ref) throws Exception {
        if (ref == null || ref.trim().isEmpty()) throw new IllegalArgumentException("no peer specified");
        String s = ref.trim();
        JsonObject p = store.getPeer(s);
        if (p == null) p = store.findPeerByName(s);
        if (p == null) throw new IllegalArgumentException("unknown peer " + ref);
        return p;
    }

    public JsonObject sendText(String peerRef, String text) throws Exception {
        JsonObject peer = resolvePeer(peerRef);
        if (text == null) text = "";
        text = text.replace("\r\n", "\n");
        if (text.trim().isEmpty()) throw new IllegalArgumentException("message text is empty");
        if (text.length() > MAX_TEXT) throw new IllegalArgumentException("message too long");
        JsonObject msg = new JsonObject();
        msg.put("id", randomHex(10));
        msg.put("peer", peer.optString("fp"));
        msg.put("dir", "out");
        msg.put("kind", "text");
        msg.put("text", text);
        msg.put("ts", System.currentTimeMillis() / 1000.0);
        msg.put("status", "queued");
        msg.put("meta", new JsonObject());
        store.addMessage(msg);
        publishMessage(msg);
        Session sess = sessionFor(peer.optString("fp"));
        if (sess != null) {
            try {
                JsonObject c = new JsonObject();
                c.put("t", "msg"); c.put("id", msg.optString("id")); c.put("ts", msg.optDouble("ts", 0)); c.put("text", text);
                sess.sendCtrl(c);
                msg.put("status", "sent");
                store.updateMessage(msg);
                publishMessageUpdate(msg);
            } catch (Exception ignored) {}
        }
        return msg;
    }

    public void sendTyping(String peerRef, boolean on) {
        try {
            JsonObject peer = resolvePeer(peerRef);
            Session s = sessionFor(peer.optString("fp"));
            if (s != null) {
                JsonObject c = new JsonObject(); c.put("t", "typing"); c.put("on", on);
                s.sendCtrl(c);
            }
        } catch (Exception ignored) {}
    }

    public JsonObject markRead(String peerRef) throws Exception {
        JsonObject peer = resolvePeer(peerRef);
        String fp = peer.optString("fp");
        List<String> ids = store.markReadIncoming(fp);
        JsonObject res = new JsonObject();
        res.put("peer", fp);
        JsonArray arr = new JsonArray();
        for (String id : ids) arr.put(id);
        res.put("ids", arr);
        if (!ids.isEmpty()) {
            JsonObject ev = new JsonObject();
            ev.put("peer", fp);
            ev.put("ids", arr);
            publish("read", ev);
            Session s = sessionFor(fp);
            if (s != null) {
                JsonObject c = new JsonObject(); c.put("t", "ack"); c.put("ids", arr); c.put("status", "read");
                try { s.sendCtrl(c); } catch (Exception ignored) {}
            }
        }
        return res;
    }

    private void handleCtrlMsg(Session session, JsonObject obj) {
        String mid = obj.optString("id", "");
        if (!mid.matches("^[A-Za-z0-9_-]{4,64}$")) return;
        String fp = session.peerFp;
        JsonObject existing = store.getMessage(mid);
        if (existing != null) {
            if (fp.equals(existing.optString("peer")) && "in".equals(existing.optString("dir"))) {
                JsonObject ack = new JsonObject(); ack.put("t", "ack"); JsonArray ids = new JsonArray(); ids.put(mid); ack.put("ids", ids); ack.put("status", "delivered");
                try { session.sendCtrl(ack); } catch (Exception ignored) {}
            }
            return;
        }
        Object tv = obj.opt("text");
        if (!(tv instanceof String) || ((String) tv).length() > MAX_TEXT) return;
        String text = (String) tv;
        JsonObject msg = new JsonObject();
        msg.put("id", mid);
        msg.put("peer", fp);
        msg.put("dir", "in");
        msg.put("kind", "text");
        msg.put("text", text);
        msg.put("ts", obj.optDouble("ts", System.currentTimeMillis() / 1000.0));
        msg.put("status", "delivered");
        msg.put("meta", new JsonObject());
        msg.put("read", false);
        store.addMessage(msg);
        JsonObject ack = new JsonObject(); ack.put("t", "ack"); JsonArray ids = new JsonArray(); ids.put(mid); ack.put("ids", ids); ack.put("status", "delivered");
        try { session.sendCtrl(ack); } catch (Exception ignored) {}
        publishMessage(msg);
        publishPeers();
        JsonObject peer = store.getPeer(fp);
        String pname = peer != null ? peer.optString("name", fp.substring(0, Math.min(8, fp.length()))) : fp.substring(0, Math.min(8, fp.length()));
        JsonObject notify = new JsonObject();
        notify.put("peer", fp); notify.put("kind", "message"); notify.put("text", pname + ": " + text.substring(0, Math.min(120, text.length())));
        publish("notify", notify);
    }

    private void handleCtrlAck(Session session, JsonObject obj) {
        JsonArray ids = obj.optJSONArray("ids");
        String status = obj.optString("status");
        if (ids == null || !(status.equals("delivered") || status.equals("read"))) return;
        Map<String, Integer> rank = new HashMap<>();
        rank.put("queued", 0); rank.put("sending", 0); rank.put("sent", 1); rank.put("delivered", 2); rank.put("read", 3);
        String fp = session.peerFp;
        int max = Math.min(ids.length(), 5000);
        for (int i = 0; i < max; i++) {
            Object idv = ids.opt(i);
            if (!(idv instanceof String)) continue;
            String mid = (String) idv;
            JsonObject msg = store.getMessage(mid);
            if (msg == null || !fp.equals(msg.optString("peer")) || !"out".equals(msg.optString("dir"))) continue;
            String cur = msg.optString("status");
            if (!rank.containsKey(cur) || rank.get(cur) >= rank.get(status)) continue;
            msg.put("status", status);
            store.updateMessage(msg);
            publishMessageUpdate(msg);
        }
    }

    private void publishMessage(JsonObject msg) {
        JsonObject ev = new JsonObject();
        ev.put("peer", msg.optString("peer"));
        ev.put("message", msg);
        publish("message", ev);
    }

    private void publishMessageUpdate(JsonObject msg) {
        if (msg == null) return;
        JsonObject ev = new JsonObject();
        ev.put("peer", msg.optString("peer"));
        ev.put("message", msg);
        publish("message_update", ev);
    }

    // ---- offers / transfers ----------------------------------------------
    private JsonObject validateOffer(JsonObject obj) throws Exception {
        String bid = obj.optString("bid", "");
        if (!bid.matches("^[0-9a-f]{8,64}$")) throw new IllegalArgumentException("bad batch id");
        String kind = obj.optString("kind");
        if (!(kind.equals("file") || kind.equals("folder") || kind.equals("voice"))) throw new IllegalArgumentException("bad batch kind");
        String name = obj.optString("name", "");
        if (name.length() > 300) name = name.substring(0, 300);
        if (name.isEmpty()) throw new IllegalArgumentException("missing batch name");
        String note = obj.optString("note", "");
        if (note.length() > 1000) note = note.substring(0, 1000);
        JsonArray rawEntries = obj.optJSONArray("entries");
        if (rawEntries == null || (rawEntries.length() == 0 && !kind.equals("folder"))) throw new IllegalArgumentException("offer has no entries");
        if (rawEntries.length() > MAX_ENTRIES) throw new IllegalArgumentException("too many entries");
        JsonArray entries = new JsonArray();
        Set<Long> seenTid = new HashSet<>();
        Set<String> seenRel = new HashSet<>();
        int files = 0, dirs = 0;
        long total = 0;
        for (int i = 0; i < rawEntries.length(); i++) {
            JsonObject it = rawEntries.optJSONObject(i);
            if (it == null) throw new IllegalArgumentException("bad entry");
            long tid = it.optLong("tid", -1);
            if (tid <= 0 || tid > 0xffffffffL || !seenTid.add(tid)) throw new IllegalArgumentException("bad/duplicate entry id");
            String typ = it.optString("type");
            if (!(typ.equals("file") || typ.equals("dir"))) throw new IllegalArgumentException("bad entry type");
            String rel = safeRelPath(it.opt("rel"));
            if (!kind.equals("file")) {
                if (!seenRel.add(rel)) throw new IllegalArgumentException("duplicate path");
            }
            long size;
            if (typ.equals("file")) {
                size = it.optLong("size", -1);
                if (size < 0 || size > (1L << 62)) throw new IllegalArgumentException("bad file size");
                files++;
                total += size;
            } else {
                size = 0;
                dirs++;
                if (dirs > MAX_DIRS) throw new IllegalArgumentException("too many folders");
            }
            double mtime = it.optDouble("mtime", 0);
            if (mtime <= 0 || mtime > 4102444800.0) mtime = System.currentTimeMillis() / 1000.0;
            JsonObject e = new JsonObject();
            e.put("tid", tid); e.put("rel", rel); e.put("type", typ); e.put("size", size);
            e.put("mtime", mtime); e.put("status", "pending"); e.put("done", 0L);
            entries.put(e);
        }
        if (files == 0 && !kind.equals("folder")) throw new IllegalArgumentException("offer contains no files");
        if (kind.equals("voice")) {
            if (entries.length() != 1 || !"file".equals(entries.optJSONObject(0).optString("type"))) throw new IllegalArgumentException("voice messages carry exactly one file");
            long vs = entries.optJSONObject(0).optLong("size", 0);
            if (vs > MAX_VOICE_BYTES) throw new IllegalArgumentException("voice message too large");
            if (vs == 0) throw new IllegalArgumentException("empty voice message");
        }
        double duration = Math.max(0.0, Math.min(obj.optDouble("duration", 0), 86400.0));
        String mime = obj.optString("mime", "");
        if (mime.length() > 120) mime = mime.substring(0, 120);
        JsonObject out = new JsonObject();
        out.put("bid", bid); out.put("kind", kind); out.put("name", name); out.put("note", note);
        out.put("entries", entries); out.put("total_size", total); out.put("files", files);
        out.put("dirs", dirs); out.put("duration", duration); out.put("mime", mime);
        return out;
    }

    private JsonObject offerPayload(JsonObject meta) {
        JsonObject o = new JsonObject();
        o.put("t", "offer");
        o.put("bid", meta.optString("bid"));
        o.put("kind", meta.optString("kind"));
        o.put("name", meta.optString("name"));
        o.put("note", meta.optString("note", ""));
        JsonArray entries = new JsonArray();
        JsonArray arr = meta.optJSONArray("entries");
        if (arr != null) for (int i = 0; i < arr.length(); i++) {
            JsonObject e = arr.optJSONObject(i);
            if (e == null) continue;
            JsonObject x = new JsonObject();
            x.put("tid", e.optLong("tid", 0));
            x.put("rel", e.optString("rel"));
            x.put("type", e.optString("type"));
            x.put("size", e.optLong("size", 0));
            x.put("mtime", e.optDouble("mtime", 0));
            entries.put(x);
        }
        o.put("entries", entries);
        o.put("duration", meta.optDouble("duration", 0));
        o.put("mime", meta.optString("mime", ""));
        return o;
    }

    private void sendOffer(JsonObject meta, Session session) throws Exception {
        session.sendCtrl(offerPayload(meta));
    }

    private void handleCtrlOffer(Session session, JsonObject obj) {
        JsonObject clean;
        try {
            clean = validateOffer(obj);
        } catch (Exception e) {
            String bid = obj.optString("bid", "");
            if (bid.matches("^[0-9a-f]{8,64}$")) {
                JsonObject d = new JsonObject(); d.put("t", "decline"); d.put("bid", bid); d.put("reason", "invalid offer: " + e.getMessage());
                try { session.sendCtrl(d); } catch (Exception ignored) {}
            }
            return;
        }
        String fp = session.peerFp;
        String bid = clean.optString("bid");
        JsonObject existing = store.getTransfer(bid);
        if (existing != null) {
            if (!fp.equals(existing.optString("fp")) || !"in".equals(existing.optString("dir"))) return;
            String st = existing.optString("status");
            if (st.equals("accepted") || st.equals("transferring") || st.equals("running") || st.equals("interrupted")) {
                try { acceptIncomingOffer(existing, session); } catch (Exception ignored) {}
            } else if (st.equals("done")) {
                JsonObject d = new JsonObject(); d.put("t", "batch_done"); d.put("bid", bid);
                try { session.sendCtrl(d); } catch (Exception ignored) {}
            } else if (st.equals("declined")) {
                JsonObject d = new JsonObject(); d.put("t", "decline"); d.put("bid", bid);
                try { session.sendCtrl(d); } catch (Exception ignored) {}
            } else if (!st.equals("offer")) {
                JsonObject d = new JsonObject(); d.put("t", "cancel"); d.put("bid", bid); d.put("reason", "cancelled");
                try { session.sendCtrl(d); } catch (Exception ignored) {}
            }
            return;
        }
        double now = System.currentTimeMillis() / 1000.0;
        String msgId = randomHex(10);
        String kind = clean.optString("kind");
        JsonObject meta = new JsonObject();
        meta.put("bid", bid); meta.put("fp", fp); meta.put("dir", "in"); meta.put("kind", kind);
        meta.put("name", clean.optString("name")); meta.put("note", clean.optString("note"));
        meta.put("entries", clean.getJSONArray("entries"));
        meta.put("total_size", clean.optLong("total_size", 0));
        meta.put("done_bytes", 0L);
        meta.put("created", now); meta.put("message_id", msgId); meta.put("status", "offer");
        meta.put("duration", clean.optDouble("duration", 0)); meta.put("mime", clean.optString("mime"));
        JsonObject msgMeta = new JsonObject();
        msgMeta.put("batch_id", bid); msgMeta.put("name", clean.optString("name"));
        msgMeta.put("size", clean.optLong("total_size", 0)); msgMeta.put("files", clean.optInt("files", 0));
        msgMeta.put("dirs", clean.optInt("dirs", 0)); msgMeta.put("note", clean.optString("note"));
        if (kind.equals("voice")) {
            msgMeta.put("duration", clean.optDouble("duration", 0));
            msgMeta.put("mime", clean.optString("mime"));
        }
        JsonObject msg = new JsonObject();
        msg.put("id", msgId); msg.put("peer", fp); msg.put("dir", "in"); msg.put("kind", kind);
        msg.put("text", ""); msg.put("ts", now); msg.put("status", "offer"); msg.put("meta", msgMeta);
        msg.put("read", false);
        store.addMessage(msg);
        store.saveTransfer(meta);
        publishMessage(msg);
        publishPeers();
        JsonObject peer = store.getPeer(fp);
        String pname = peer != null ? peer.optString("name", fp.substring(0, Math.min(8, fp.length()))) : fp.substring(0, Math.min(8, fp.length()));
        if (kind.equals("voice")) {
            try { acceptIncomingOffer(meta, session); } catch (Exception ignored) {}
            return;
        }
        publishTransfer(meta, true);
        JsonObject notify = new JsonObject();
        notify.put("peer", fp); notify.put("kind", "offer");
        notify.put("text", pname + " wants to send " + (kind.equals("folder") ? "a folder" : "files") + " " + clean.optString("name") + " (" + human(clean.optLong("total_size", 0)) + ")");
        publish("notify", notify);
    }

    private void acceptIncomingOffer(JsonObject meta, Session session) throws Exception {
        if (session == null || session.closed) {
            session = sessionFor(meta.optString("fp"));
            if (session == null) throw new IOException("peer is offline");
        }
        String bid = meta.optString("bid");
        meta.put("status", "transferring");
        IncomingBatch b = new IncomingBatch(this, meta);
        synchronized (incomingRuntimes) { incomingRuntimes.put(bid, b); }
        for (Long tid : b.byTid.keySet()) incomingByTid.put(tid, b);
        store.saveTransfer(meta);
        setTransferMessage(meta, "transferring", null);
        publishTransfer(meta, true);
        JsonObject c = new JsonObject(); c.put("t", "accept"); c.put("bid", bid);
        session.sendCtrl(c);
        if (b.byTid.isEmpty()) finishIncomingBatch(b);
    }

    public JsonObject decideOffer(String bid, boolean accept) throws Exception {
        if (bid == null) throw new IllegalArgumentException("bad batch id");
        JsonObject meta = store.getTransfer(bid);
        if (meta == null) {
            List<JsonObject> matches = new ArrayList<>();
            for (JsonObject t : store.listTransfers(null, true)) {
                if (t.optString("bid").startsWith(bid)) matches.add(t);
            }
            if (matches.size() == 1) meta = matches.get(0);
            else if (matches.isEmpty()) throw new IllegalArgumentException("no pending offer matches");
            else throw new IllegalArgumentException("ambiguous batch id");
        }
        if (!"in".equals(meta.optString("dir")) || !"offer".equals(meta.optString("status")))
            throw new IllegalArgumentException("offer is no longer pending");
        Session sess = sessionFor(meta.optString("fp"));
        if (accept) {
            if (sess == null || sess.closed) throw new IOException("peer is offline; accept the offer when they reconnect");
            acceptIncomingOffer(meta, sess);
            return meta;
        }
        meta.put("status", "declined");
        setTransferMessage(meta, "declined", null);
        publishTransfer(meta, true);
        store.deleteTransfer(meta.optString("bid"));
        if (sess != null) {
            JsonObject d = new JsonObject(); d.put("t", "decline"); d.put("bid", meta.optString("bid"));
            try { sess.sendCtrl(d); } catch (Exception ignored) {}
        }
        return meta;
    }

    private void handleCtrlAccept(Session session, JsonObject obj) {
        String bid = obj.optString("bid");
        if (bid == null || bid.isEmpty()) return;
        JsonObject meta = store.getTransfer(bid);
        if (meta == null || !session.peerFp.equals(meta.optString("fp")) || !"out".equals(meta.optString("dir"))) return;
        String st = meta.optString("status");
        if (st.equals("declined") || st.equals("cancelled") || st.equals("done") || st.equals("failed")) return;
        synchronized (this) {
            OutgoingBatch rt = outgoingRuntimes.get(bid);
            if (rt != null && !rt.stopFlag && !rt.finished && "transferring".equals(st)) return;
        }
        meta.put("status", "transferring");
        store.saveTransfer(meta);
        setTransferMessage(meta, "transferring", null);
        publishTransfer(meta, true);
        boolean hasFiles = false;
        JsonArray arr = meta.optJSONArray("entries");
        if (arr != null) for (int i = 0; i < arr.length(); i++) {
            JsonObject e = arr.optJSONObject(i);
            if (e != null && "file".equals(e.optString("type"))) { hasFiles = true; break; }
        }
        if (hasFiles) startOutgoingRuntime(meta, session, null);
    }

    private void handleCtrlDecline(Session session, JsonObject obj) {
        String bid = obj.optString("bid");
        JsonObject meta = store.getTransfer(bid);
        if (meta == null || !session.peerFp.equals(meta.optString("fp")) || !"out".equals(meta.optString("dir"))) return;
        String st = meta.optString("status");
        if (st.equals("done") || st.equals("declined") || st.equals("cancelled") || st.equals("failed")) return;
        OutgoingBatch rt;
        synchronized (this) { rt = outgoingRuntimes.remove(bid); }
        if (rt != null) rt.stop();
        String reason = obj.optString("reason", "");
        if (reason.length() > 200) reason = reason.substring(0, 200);
        meta.put("status", "declined");
        if (!reason.isEmpty()) meta.put("error", reason);
        setTransferMessage(meta, "declined", reason.isEmpty() ? null : reason);
        publishTransfer(meta, true);
        store.deleteTransfer(bid);
    }

    private void startOutgoingRuntime(JsonObject meta, Session session, Map<Long, Long> offsets) {
        String bid = meta.optString("bid");
        synchronized (this) {
            OutgoingBatch existing = outgoingRuntimes.get(bid);
            if (existing != null && !existing.stopFlag && !existing.finished) return;
            normalizeOutgoing(meta);
            OutgoingBatch rt = new OutgoingBatch(this, meta, session, offsets);
            outgoingRuntimes.put(bid, rt);
            rt.start();
        }
    }

    private void normalizeOutgoing(JsonObject meta) {
        JsonArray arr = meta.optJSONArray("entries");
        if (arr == null) return;
        for (int i = 0; i < arr.length(); i++) {
            JsonObject e = arr.optJSONObject(i);
            if (e == null || !"file".equals(e.optString("type"))) continue;
            if ("done".equals(e.optString("status"))) continue;
            if ("sending".equals(e.optString("status")) || "pending".equals(e.optString("status")) || "verifying".equals(e.optString("status"))) {
                e.put("status", "pending");
                if (e.optLong("sent", 0) > 0) e.put("sent", 0L);
            }
        }
    }

    private void handleCtrlProg(Session session, JsonObject obj) {
        String bid = obj.optString("bid");
        long tid = obj.optLong("tid", -1);
        long done = obj.optLong("done", 0);
        if (bid == null || bid.isEmpty()) return;
        JsonObject meta = store.getTransfer(bid);
        if (meta == null || !session.peerFp.equals(meta.optString("fp")) || !"out".equals(meta.optString("dir"))) return;
        JsonArray arr = meta.optJSONArray("entries");
        if (arr == null) return;
        for (int i = 0; i < arr.length(); i++) {
            JsonObject e = arr.optJSONObject(i);
            if (e != null && "file".equals(e.optString("type")) && e.optLong("tid", 0) == tid) {
                if (!"done".equals(e.optString("status"))) {
                    e.put("done", Math.min(e.optLong("size", 0), Math.max(e.optLong("done", 0), done)));
                }
                break;
            }
        }
        meta.put("done_bytes", OutgoingBatch.computeDone(meta));
        publishTransfer(meta, false);
        saveTransferThrottled(meta, false, 1000);
    }

    private void handleCtrlFileBegin(Session session, JsonObject obj) {
        String bid = obj.optString("bid");
        IncomingBatch b;
        synchronized (incomingRuntimes) { b = incomingRuntimes.get(bid); }
        if (b == null || !session.peerFp.equals(b.meta.optString("fp"))) {
            JsonObject meta = store.getTransfer(bid);
            if (meta == null || !session.peerFp.equals(meta.optString("fp")) || !"in".equals(meta.optString("dir"))) return;
            String st = meta.optString("status");
            if (!(st.equals("accepted") || st.equals("transferring") || st.equals("running") || st.equals("interrupted"))) return;
            try {
                meta.put("status", "transferring");
                b = new IncomingBatch(this, meta);
                synchronized (incomingRuntimes) { incomingRuntimes.put(bid, b); }
                for (Long tid : b.byTid.keySet()) incomingByTid.put(tid, b);
                store.saveTransfer(meta);
                setTransferMessage(meta, "transferring", null);
                publishTransfer(meta, true);
            } catch (Exception e) { return; }
        }
        b.receiveFileBegin(obj);
    }

    private void handleCtrlFileDone(Session session, JsonObject obj) {
        String bid = obj.optString("bid");
        long tid = obj.optLong("tid", -1);
        boolean ok = obj.optBoolean("ok", false);
        OutgoingBatch rt;
        synchronized (this) { rt = outgoingRuntimes.get(bid); }
        if (rt == null) return;
        synchronized (rt.lock) {
            JsonObject e = rt.entries.get(tid);
            if (e == null) return;
            if (ok) {
                e.put("status", "done"); e.put("done", e.optLong("size", 0)); e.put("sent", e.optLong("size", 0));
            } else {
                e.put("status", "failed");
            }
            rt.meta.put("done_bytes", OutgoingBatch.computeDone(rt.meta));
        }
        store.saveTransfer(rt.meta);
        publishTransfer(rt.meta, true);
    }

    private void handleCtrlFileRestart(Session session, JsonObject obj) {
        String bid = obj.optString("bid");
        long tid = obj.optLong("tid", -1);
        OutgoingBatch rt;
        synchronized (this) { rt = outgoingRuntimes.get(bid); }
        if (rt == null || !session.peerFp.equals(rt.meta.optString("fp"))) return;
        synchronized (rt.lock) {
            JsonObject e = rt.entries.get(tid);
            if (e != null) e.remove("sha256");
        }
        rt.requeue(tid, 0);
    }

    private void handleCtrlNeed(Session session, JsonObject obj) {
        String bid = obj.optString("bid");
        long tid = obj.optLong("tid", -1);
        long off = Math.max(0, obj.optLong("offset", 0));
        OutgoingBatch rt;
        synchronized (this) { rt = outgoingRuntimes.get(bid); }
        if (rt == null || !session.peerFp.equals(rt.meta.optString("fp"))) return;
        rt.requeue(tid, off);
    }

    private void handleCtrlBatchDone(Session session, JsonObject obj) {
        String bid = obj.optString("bid");
        JsonObject meta = store.getTransfer(bid);
        if (meta == null || !session.peerFp.equals(meta.optString("fp")) || !"out".equals(meta.optString("dir"))) return;
        finishOutgoingBatch(bid);
    }

    private void finishOutgoingBatch(String bid) {
        OutgoingBatch rt;
        synchronized (this) { rt = outgoingRuntimes.remove(bid); }
        JsonObject meta = rt != null ? rt.meta : store.getTransfer(bid);
        if (rt != null) {
            rt.finished = true;
            rt.stop();
        }
        if (meta == null) return;
        if ("done".equals(meta.optString("status"))) return;
        meta.put("status", "done");
        meta.put("error", "");
        JsonArray arr = meta.optJSONArray("entries");
        if (arr != null) for (int i = 0; i < arr.length(); i++) {
            JsonObject e = arr.optJSONObject(i);
            if (e != null && "file".equals(e.optString("type"))) {
                e.put("status", "done"); e.put("done", e.optLong("size", 0)); e.put("sent", e.optLong("size", 0));
            }
        }
        meta.put("done_bytes", meta.optLong("total_size", 0));
        setTransferMessage(meta, "done", null);
        publishTransfer(meta, true);
        store.deleteTransfer(bid);
        cleanupStage(meta);
        JsonObject toast = new JsonObject();
        toast.put("text", meta.optString("name") + " delivered");
        toast.put("level", "ok");
        publish("toast", toast);
    }

    public void failOutgoingBatch(String bid, String reason) {
        OutgoingBatch rt;
        synchronized (this) { rt = outgoingRuntimes.remove(bid); }
        JsonObject meta = rt != null ? rt.meta : store.getTransfer(bid);
        if (rt != null) { rt.finished = true; rt.stop(); }
        if (meta == null) return;
        String st = meta.optString("status");
        if (st.equals("done") || st.equals("cancelled") || st.equals("declined") || st.equals("failed")) return;
        meta.put("status", "failed");
        meta.put("error", reason == null ? "" : reason);
        setTransferMessage(meta, "failed", reason);
        publishTransfer(meta, true);
        store.deleteTransfer(bid);
        cleanupStage(meta);
        Session s = sessionFor(meta.optString("fp"));
        if (s != null) {
            JsonObject c = new JsonObject(); c.put("t", "cancel"); c.put("bid", bid); c.put("reason", reason);
            try { s.sendCtrl(c); } catch (Exception ignored) {}
        }
        JsonObject toast = new JsonObject();
        toast.put("text", "Transfer " + meta.optString("name") + " failed: " + reason);
        toast.put("level", "error");
        publish("toast", toast);
    }

    public void failIncomingBatch(IncomingBatch b, String reason) {
        synchronized (b.lock) {
            if (b.finished || b.failed) return;
            b.failed = true;
        }
        synchronized (incomingRuntimes) {
            if (incomingRuntimes.get(b.bid) == b) incomingRuntimes.remove(b.bid);
        }
        for (Long tid : new ArrayList<>(b.byTid.keySet())) incomingByTid.remove(tid);
        b.closeFiles();
        JsonObject meta = b.meta;
        meta.put("status", "failed");
        meta.put("error", reason == null ? "" : reason);
        setTransferMessage(meta, "failed", reason);
        publishTransfer(meta, true);
        store.deleteTransfer(b.bid);
        deleteRecursive(b.dir);
        JsonObject c = new JsonObject(); c.put("t", "cancel"); c.put("bid", b.bid); c.put("reason", "receive failed: " + reason);
        sendCtrlToPeer(meta.optString("fp"), c);
        JsonObject toast = new JsonObject();
        toast.put("text", "Incoming " + meta.optString("name") + " failed: " + reason);
        toast.put("level", "error");
        publish("toast", toast);
    }

    public void incomingFileDone(IncomingBatch b, JsonObject entry) {
        String msgId = b.meta.optString("message_id", "");
        if (msgId.isEmpty()) return;
        JsonObject msg = store.getMessage(msgId);
        if (msg == null) return;
        JsonObject meta = msg.optJSONObject("meta");
        if (meta == null) { meta = new JsonObject(); msg.put("meta", meta); }
        String kind = b.meta.optString("kind");
        if (kind.equals("file") || kind.equals("voice")) {
            meta.put("file_id", entry.optString("file_id"));
            meta.put("saved_to", entry.optString("saved_to"));
            String finalName = entry.optString("final_name", entry.optString("rel", "file"));
            meta.put("name", finalName);
            meta.put("size", entry.optLong("size", 0));
            meta.put("sha256", entry.optString("sha256", ""));
            meta.put("mime", guessMime(finalName));
            if (kind.equals("voice")) meta.put("duration", b.meta.optDouble("duration", 0));
        } else {
            int done = 0;
            JsonArray arr = b.meta.optJSONArray("entries");
            if (arr != null) for (int i = 0; i < arr.length(); i++) {
                JsonObject e = arr.optJSONObject(i);
                if (e != null && "file".equals(e.optString("type")) && "done".equals(e.optString("status"))) done++;
            }
            meta.put("files_done", done);
        }
        meta.put("batch_id", b.bid);
        store.updateMessage(msg);
        publishMessageUpdate(msg);
    }

    public void finishIncomingBatch(IncomingBatch b) {
        synchronized (b.lock) {
            if (b.finished || b.failed) return;
            b.finished = true;
        }
        synchronized (incomingRuntimes) {
            if (incomingRuntimes.get(b.bid) == b) incomingRuntimes.remove(b.bid);
        }
        for (Long tid : new ArrayList<>(b.byTid.keySet())) incomingByTid.remove(tid);
        JsonObject meta = b.meta;
        meta.put("status", "done");
        String kind = meta.optString("kind");
        String savedTo = "";
        if (kind.equals("folder")) {
            savedTo = meta.optString("final_root_rel", "");
            JsonArray dirs = meta.optJSONArray("entries");
            if (dirs != null) {
                List<JsonObject> dirList = new ArrayList<>();
                for (int i = 0; i < dirs.length(); i++) {
                    JsonObject e = dirs.optJSONObject(i);
                    if (e != null && "dir".equals(e.optString("type"))) dirList.add(e);
                }
                dirList.sort((a, b2) -> Integer.compare(b2.optString("rel").split("/").length, a.optString("rel").split("/").length));
                for (JsonObject e : dirList) {
                    try {
                        File d = safeJoin(b.rootDir, e.optString("rel"));
                        long mt = (long) (e.optDouble("mtime", 0) * 1000);
                        if (mt > 0) d.setLastModified(mt);
                    } catch (Exception ignored) {}
                }
            }
        }
        JsonObject msg = meta.optString("message_id", "").isEmpty() ? null : store.getMessage(meta.optString("message_id"));
        if (msg != null) {
            JsonObject mm = msg.optJSONObject("meta");
            if (mm == null) { mm = new JsonObject(); msg.put("meta", mm); }
            if (kind.equals("folder")) {
                int done = 0;
                JsonArray arr = meta.optJSONArray("entries");
                if (arr != null) for (int i = 0; i < arr.length(); i++) {
                    JsonObject e = arr.optJSONObject(i);
                    if (e != null && "file".equals(e.optString("type")) && "done".equals(e.optString("status"))) done++;
                }
                mm.put("batch_id", b.bid); mm.put("saved_to", savedTo); mm.put("files_done", done);
                mm.put("size", meta.optLong("total_size", 0));
            }
            msg.put("status", "done");
            store.updateMessage(msg);
            publishMessageUpdate(msg);
        }
        publishTransfer(meta, true);
        store.deleteTransfer(b.bid);
        deleteRecursive(b.dir);
        JsonObject c = new JsonObject(); c.put("t", "batch_done"); c.put("bid", b.bid);
        sendCtrlToPeer(meta.optString("fp"), c);
        JsonObject toast = new JsonObject();
        if (kind.equals("folder")) toast.put("text", "Folder " + meta.optString("name") + " saved to " + savedTo);
        else toast.put("text", meta.optString("name") + " saved");
        toast.put("level", "ok");
        publish("toast", toast);
    }

    private void handleCtrlSync(Session session, JsonObject obj) {
        JsonArray items = obj.optJSONArray("items");
        if (items == null) return;
        String fp = session.peerFp;
        JsonObject batches = new JsonObject();
        int max = Math.min(items.length(), MAX_BATCH);
        for (int i = 0; i < max; i++) {
            JsonObject it = items.optJSONObject(i);
            if (it == null) continue;
            String bid = it.optString("bid", "");
            JsonArray tids = it.optJSONArray("tids");
            if (bid.isEmpty() || tids == null) continue;
            JsonObject meta = store.getTransfer(bid);
            if (meta == null || !fp.equals(meta.optString("fp")) || !"in".equals(meta.optString("dir"))) continue;
            String st = meta.optString("status");
            if (st.equals("offer") || st.equals("declined") || st.equals("cancelled") || st.equals("failed") || st.equals("done")) continue;
            IncomingBatch b;
            synchronized (incomingRuntimes) { b = incomingRuntimes.get(bid); }
            if (b == null) {
                try {
                    if (st.equals("accepted") || st.equals("interrupted") || st.equals("running")) meta.put("status", "transferring");
                    b = new IncomingBatch(this, meta);
                    synchronized (incomingRuntimes) { incomingRuntimes.put(bid, b); }
                    for (Long tid : b.byTid.keySet()) incomingByTid.put(tid, b);
                    store.saveTransfer(meta);
                    setTransferMessage(meta, "transferring", null);
                    publishTransfer(meta, true);
                } catch (Exception e) { continue; }
            }
            JsonObject files = new JsonObject();
            for (int j = 0; j < Math.min(tids.length(), MAX_ENTRIES); j++) {
                JsonObject t = tids.optJSONObject(j);
                if (t == null) continue;
                long tid = t.optLong("tid", -1);
                JsonObject e = b.byTid.get(tid);
                if (e == null) continue;
                JsonObject info = new JsonObject();
                if ("done".equals(e.optString("status"))) {
                    info.put("offset", e.optLong("size", 0)); info.put("done", true);
                } else {
                    IncomingBatch.Part p = b.files.get(tid);
                    File pf = b.partialPath(tid);
                    long pos = p != null ? p.pos : (pf.isFile() ? pf.length() : 0);
                    info.put("offset", pos); info.put("done", false);
                }
                files.put(String.valueOf(tid), info);
            }
            batches.put(bid, files);
        }
        if (batches.size() > 0) {
            JsonObject ack = new JsonObject(); ack.put("t", "sync_ack"); ack.put("batches", batches);
            try { session.sendCtrl(ack); } catch (Exception ignored) {}
        }
    }

    private void handleCtrlSyncAck(Session session, JsonObject obj) {
        JsonObject batches = obj.optJSONObject("batches");
        if (batches == null) return;
        String fp = session.peerFp;
        for (String bid : new ArrayList<>(batches.keySet())) {
            JsonObject files = batches.optJSONObject(bid);
            if (files == null) continue;
            JsonObject meta = store.getTransfer(bid);
            if (meta == null || !fp.equals(meta.optString("fp")) || !"out".equals(meta.optString("dir"))) continue;
            String st = meta.optString("status");
            if (st.equals("declined") || st.equals("cancelled") || st.equals("done") || st.equals("failed")) continue;
            Map<Long, Long> offsets = new HashMap<>();
            JsonArray arr = meta.optJSONArray("entries");
            if (arr != null) for (int i = 0; i < arr.length(); i++) {
                JsonObject e = arr.optJSONObject(i);
                if (e == null || !"file".equals(e.optString("type"))) continue;
                long tid = e.optLong("tid", 0);
                JsonObject info = files.optJSONObject(String.valueOf(tid));
                if (info == null) continue;
                if (info.optBoolean("done", false)) {
                    e.put("status", "done"); e.put("done", e.optLong("size", 0)); e.put("sent", e.optLong("size", 0));
                } else {
                    long off = Math.max(0, Math.min(info.optLong("offset", 0), e.optLong("size", 0)));
                    e.put("done", off); e.put("sent", off);
                    offsets.put(tid, off);
                }
            }
            normalizeOutgoing(meta);
            meta.put("status", "transferring");
            store.saveTransfer(meta);
            setTransferMessage(meta, "transferring", null);
            publishTransfer(meta, true);
            boolean left = false;
            if (arr != null) for (int i = 0; i < arr.length(); i++) {
                JsonObject e = arr.optJSONObject(i);
                if (e != null && "file".equals(e.optString("type")) && !"done".equals(e.optString("status"))) { left = true; break; }
            }
            if (!left) finishOutgoingBatch(bid);
            else startOutgoingRuntime(meta, session, offsets);
        }
    }

    private void handleCtrlCancel(Session session, JsonObject obj) {
        String bid = obj.optString("bid");
        String reason = obj.optString("reason", "");
        if (reason.length() > 200) reason = reason.substring(0, 200);
        JsonObject meta = store.getTransfer(bid);
        if (meta == null || !session.peerFp.equals(meta.optString("fp"))) return;
        String st = meta.optString("status");
        if (st.equals("done") || st.equals("declined") || st.equals("cancelled") || st.equals("failed")) return;
        if ("out".equals(meta.optString("dir"))) {
            cancelOutgoing(bid, false, reason.isEmpty() ? "cancelled" : reason, reason.isEmpty() ? "cancelled" : "failed");
        } else {
            abortIncoming(bid, reason.isEmpty() ? "cancelled" : "failed", reason);
        }
    }

    public JsonObject cancelTransfer(String bid) throws Exception {
        if (bid == null) throw new IllegalArgumentException("bad batch id");
        JsonObject meta = store.getTransfer(bid);
        if (meta == null) throw new IllegalArgumentException("unknown transfer");
        String st = meta.optString("status");
        if (st.equals("done") || st.equals("declined") || st.equals("cancelled") || st.equals("failed")) return meta;
        if ("in".equals(meta.optString("dir")) && st.equals("offer")) {
            Session s = sessionFor(meta.optString("fp"));
            meta.put("status", "declined");
            setTransferMessage(meta, "declined", null);
            publishTransfer(meta, true);
            store.deleteTransfer(bid);
            if (s != null) {
                JsonObject d = new JsonObject(); d.put("t", "decline"); d.put("bid", bid);
                try { s.sendCtrl(d); } catch (Exception ignored) {}
            }
            return meta;
        }
        if ("out".equals(meta.optString("dir"))) {
            cancelOutgoing(bid, true, "cancelled by user", "cancelled");
        } else {
            abortIncoming(bid, "cancelled", "cancelled by user");
            JsonObject c = new JsonObject(); c.put("t", "cancel"); c.put("bid", bid); c.put("reason", "cancelled by user");
            sendCtrlToPeer(meta.optString("fp"), c);
        }
        return meta;
    }

    private void cancelOutgoing(String bid, boolean notifyPeer, String reason, String status) {
        OutgoingBatch rt;
        synchronized (this) { rt = outgoingRuntimes.remove(bid); }
        if (rt != null) { rt.finished = true; rt.stop(); }
        JsonObject meta = rt != null ? rt.meta : store.getTransfer(bid);
        if (meta == null || !"out".equals(meta.optString("dir"))) return;
        if ("done".equals(meta.optString("status"))) return;
        meta.put("status", status);
        meta.put("error", status.equals("failed") ? reason : "");
        setTransferMessage(meta, status, status.equals("failed") ? reason : null);
        publishTransfer(meta, true);
        store.deleteTransfer(bid);
        cleanupStage(meta);
        if (notifyPeer) {
            JsonObject c = new JsonObject(); c.put("t", "cancel"); c.put("bid", bid); c.put("reason", reason);
            sendCtrlToPeer(meta.optString("fp"), c);
        }
    }

    private void abortIncoming(String bid, String status, String reason) {
        IncomingBatch b;
        synchronized (incomingRuntimes) { b = incomingRuntimes.remove(bid); }
        if (b != null) {
            synchronized (b.lock) { b.finished = true; }
            for (Long tid : new ArrayList<>(b.byTid.keySet())) incomingByTid.remove(tid);
            b.closeFiles();
        }
        JsonObject meta = store.getTransfer(bid);
        if (meta == null) return;
        if (!"in".equals(meta.optString("dir")) || "done".equals(meta.optString("status"))) return;
        meta.put("status", status);
        meta.put("error", reason == null ? "" : reason);
        setTransferMessage(meta, status, reason);
        publishTransfer(meta, true);
        store.deleteTransfer(bid);
        deleteRecursive(new File(partialsDir, bid));
    }

    // ---- outgoing creation ------------------------------------------------
    private JsonObject createOutgoingBatch(JsonObject peer, String kind, String name, JsonArray entries,
                                           String note, JsonObject extra) throws Exception {
        String fp = peer.optString("fp");
        int files = 0, dirs = 0;
        long total = 0;
        for (int i = 0; i < entries.length(); i++) {
            JsonObject e = entries.optJSONObject(i);
            if (e == null) continue;
            if ("file".equals(e.optString("type"))) { files++; total += e.optLong("size", 0); }
            else dirs++;
        }
        if (entries.length() > MAX_ENTRIES) throw new IllegalArgumentException("too many files/folders to send in one batch");
        double now = System.currentTimeMillis() / 1000.0;
        String bid = randomHex(8);
        String msgId = randomHex(10);
        Session sess = sessionFor(fp);
        boolean online = sess != null && !sess.closed;
        String status = online ? "offer" : "waiting_peer";
        JsonObject meta = new JsonObject();
        meta.put("bid", bid); meta.put("fp", fp); meta.put("dir", "out"); meta.put("kind", kind);
        meta.put("name", name); meta.put("note", note == null ? "" : note);
        meta.put("entries", entries); meta.put("total_size", total); meta.put("done_bytes", 0L);
        meta.put("created", now); meta.put("message_id", msgId); meta.put("status", status);
        JsonObject msgMeta = new JsonObject();
        msgMeta.put("batch_id", bid); msgMeta.put("name", name); msgMeta.put("size", total);
        msgMeta.put("files", files); msgMeta.put("dirs", dirs); msgMeta.put("note", note == null ? "" : note);
        if (extra != null) {
            for (String k : new ArrayList<>(extra.keySet())) {
                Object v = extra.opt(k);
                meta.put(k, v);
                if (v != null) msgMeta.put(k, v);
            }
        }
        JsonObject msg = new JsonObject();
        msg.put("id", msgId); msg.put("peer", fp); msg.put("dir", "out"); msg.put("kind", kind);
        msg.put("text", ""); msg.put("ts", now); msg.put("status", status); msg.put("meta", msgMeta);
        store.addMessage(msg);
        store.saveTransfer(meta);
        publishMessage(msg);
        publishTransfer(meta, true);
        if (online) {
            try { sendOffer(meta, sess); } catch (Exception ignored) {}
        }
        return msg;
    }

    public List<JsonObject> beginOutgoingPaths(String peerRef, List<String> paths, String note) throws Exception {
        JsonObject peer = resolvePeer(peerRef);
        if (paths == null || paths.isEmpty()) throw new IllegalArgumentException("no files or folders specified");
        List<File> dirs = new ArrayList<>();
        List<File> files = new ArrayList<>();
        for (String ps : paths) {
            File f = new File(ps).getAbsoluteFile();
            if (!f.exists()) throw new IllegalArgumentException("path does not exist: " + ps);
            if (Files.isSymbolicLink(f.toPath())) throw new IllegalArgumentException("symlinks are not sent: " + ps);
            if (f.isDirectory()) dirs.add(f);
            else if (f.isFile()) files.add(f);
            else throw new IllegalArgumentException("only regular files and folders can be sent");
        }
        List<JsonObject> msgs = new ArrayList<>();
        for (File d : dirs) {
            Set<Long> used = new HashSet<>();
            List<JsonObject> entries = new ArrayList<>();
            int[] counts = new int[2];
            long[] total = new long[1];
            walkTree(d, "", true, used, entries, counts, total);
            String nm = safeComponent(d.getName().isEmpty() ? "Folder" : d.getName());
            if (nm.length() > 200) nm = nm.substring(0, 200);
            JsonArray arr = new JsonArray();
            for (JsonObject e : entries) arr.put(e);
            msgs.add(createOutgoingBatch(peer, "folder", nm, arr, note, null));
        }
        if (!files.isEmpty()) {
            Set<Long> used = new HashSet<>();
            JsonArray arr = new JsonArray();
            for (File f : files) arr.put(fileEntry(f, f.getName(), used));
            String nm = files.size() == 1 ? safeComponent(files.get(0).getName()) : files.size() + " files";
            if (nm.length() > 200) nm = nm.substring(0, 200);
            msgs.add(createOutgoingBatch(peer, "file", nm, arr, note, null));
        }
        return msgs;
    }

    private JsonObject fileEntry(File f, String rel, Set<Long> used) throws Exception {
        JsonObject e = new JsonObject();
        e.put("tid", newTid(used));
        e.put("rel", safeRelPath(rel));
        e.put("type", "file");
        e.put("size", f.length());
        e.put("mtime", f.lastModified() / 1000.0);
        e.put("src", f.getAbsolutePath());
        e.put("sha256", "");
        e.put("status", "pending");
        e.put("done", 0L);
        return e;
    }

    private void walkTree(File dir, String relPrefix, boolean includeDirs, Set<Long> used,
                          List<JsonObject> out, int[] counts, long[] total) throws Exception {
        File[] items = dir.listFiles();
        if (items == null) throw new IOException("cannot read folder");
        Arrays.sort(items, Comparator.comparing(File::getName));
        for (File f : items) {
            if (Files.isSymbolicLink(f.toPath())) continue;
            String relRaw = relPrefix.isEmpty() ? f.getName() : relPrefix + "/" + f.getName();
            if (f.isDirectory()) {
                counts[1]++;
                if (counts[1] > MAX_DIRS || counts[0] + counts[1] > MAX_ENTRIES) throw new IllegalArgumentException("folder has too many entries");
                String rel = safeRelPath(relRaw);
                if (includeDirs) {
                    JsonObject e = new JsonObject();
                    e.put("tid", newTid(used)); e.put("rel", rel); e.put("type", "dir");
                    e.put("size", 0); e.put("mtime", f.lastModified() / 1000.0);
                    e.put("status", "pending"); e.put("done", 0L);
                    out.add(e);
                }
                walkTree(f, relRaw, includeDirs, used, out, counts, total);
            } else if (f.isFile()) {
                counts[0]++;
                if (counts[0] > MAX_ENTRIES || counts[0] + counts[1] > MAX_ENTRIES) throw new IllegalArgumentException("folder has too many entries");
                total[0] += f.length();
                out.add(fileEntry(f, relRaw, used));
            }
        }
    }

    private static long newTid(Set<Long> used) {
        while (true) {
            byte[] b = Crypto.randomBytes(4);
            long tid = ((b[0] & 0xffL) << 24) | ((b[1] & 0xffL) << 16) | ((b[2] & 0xffL) << 8) | (b[3] & 0xffL);
            if (tid > 0 && used.add(tid)) return tid;
        }
    }

    public JsonObject beginStagedBatch(String peerRef, String uid, String kind, String name, String note) throws Exception {
        JsonObject peer = resolvePeer(peerRef);
        if (!uid.matches("^[0-9a-f]{8,40}$")) throw new IllegalArgumentException("bad staging id");
        File stageDir = new File(stagingDir, uid);
        if (!stageDir.isDirectory()) throw new IllegalArgumentException("nothing was staged for this upload");
        if (!(kind.equals("file") || kind.equals("folder"))) throw new IllegalArgumentException("bad batch kind");
        String nm = safeComponent(name == null || name.trim().isEmpty() ? (kind.equals("folder") ? "Shared files" : "file") : name.trim());
        if (nm.length() > 200) nm = nm.substring(0, 200);
        Set<Long> used = new HashSet<>();
        List<JsonObject> entries = new ArrayList<>();
        int[] counts = new int[2];
        long[] total = new long[1];
        walkTree(stageDir, "", kind.equals("folder"), used, entries, counts, total);
        JsonArray arr = new JsonArray();
        for (JsonObject e : entries) arr.put(e);
        if (arr.length() == 0 && !kind.equals("folder")) throw new IllegalArgumentException("nothing was uploaded");
        JsonObject msg = createOutgoingBatch(peer, kind, nm, arr, note, null);
        JsonObject meta = store.getTransfer(msg.optJSONObject("meta").optString("batch_id"));
        if (meta != null) { meta.put("stage_dir", stageDir.getAbsolutePath()); meta.put("staging_uid", uid); store.saveTransfer(meta); }
        return msg;
    }

    public JsonObject beginVoiceMessage(String peerRef, File source, String displayName, String mime, double duration) throws Exception {
        JsonObject peer = resolvePeer(peerRef);
        if (!source.isFile()) throw new IllegalArgumentException("voice file missing");
        long size = source.length();
        if (size <= 0 || size > MAX_VOICE_BYTES) throw new IllegalArgumentException("voice message size out of range");
        String srcName = displayName == null || displayName.isEmpty() ? source.getName() : displayName;
        if (mime == null || mime.trim().isEmpty()) mime = guessMime(srcName);
        mime = mime.split(";")[0].trim();
        if (mime.isEmpty()) mime = "audio/webm";
        String base = srcName.contains(".") ? srcName.substring(0, srcName.lastIndexOf('.')) : srcName;
        if (base.isEmpty()) base = "voice";
        String ext = srcName.contains(".") ? srcName.substring(srcName.lastIndexOf('.')) : ".webm";
        String fname = safeComponent(base) + ext;
        File finalPath = uniquePath(voiceDir, fname);
        copyFile(source, finalPath);
        long fsize = finalPath.length();
        JsonObject local = store.registerLocalFile(finalPath, finalPath.getName(), fsize, mime);
        Set<Long> used = new HashSet<>();
        JsonArray entries = new JsonArray();
        JsonObject fe = new JsonObject();
        fe.put("tid", newTid(used));
        fe.put("rel", safeRelPath(finalPath.getName()));
        fe.put("type", "file");
        fe.put("size", fsize);
        fe.put("mtime", finalPath.lastModified() / 1000.0);
        fe.put("src", finalPath.getAbsolutePath());
        fe.put("sha256", "");
        fe.put("status", "pending");
        fe.put("done", 0L);
        entries.put(fe);
        JsonObject extra = new JsonObject();
        extra.put("duration", Math.max(0.0, Math.min(duration, 86400.0)));
        extra.put("mime", mime);
        extra.put("file_id", local.optString("id"));
        return createOutgoingBatch(peer, "voice", finalPath.getName(), entries, "", extra);
    }

    // ---- calls (WebRTC signaling relay over E2C channel) ------------------
    private JsonObject callState = null;
    private final Object callLock = new Object();

    public JsonObject callPublic() {
        synchronized (callLock) {
            if (callState == null) return null;
            JsonObject out = new JsonObject();
            JsonObject peer = store.getPeer(callState.optString("peer"));
            out.put("call_id", callState.optString("call_id"));
            out.put("peer", callState.optString("peer"));
            out.put("peer_name", peer != null ? peer.optString("name", callState.optString("peer").substring(0, 8)) : callState.optString("peer").substring(0, 8));
            out.put("video", callState.optBoolean("video", false));
            out.put("direction", callState.optString("direction", "out"));
            out.put("state", callState.optString("state", "ringing"));
            out.put("created", callState.optDouble("created", 0));
            out.put("reason", callState.optString("reason", ""));
            return out;
        }
    }

    private void publishCall(String action, String reason) {
        JsonObject ev = new JsonObject();
        ev.put("call", callPublic());
        ev.put("action", action == null ? "" : action);
        ev.put("reason", reason == null ? "" : reason);
        ev.put("signal", Json.NULL);
        publish("call", ev);
    }

    public JsonObject startCall(String peerRef, boolean video) throws Exception {
        JsonObject peer = resolvePeer(peerRef);
        String fp = peer.optString("fp");
        Session s = sessionFor(fp);
        if (s == null) throw new IOException("peer is offline");
        String callId;
        synchronized (callLock) {
            if (callState != null) throw new IllegalArgumentException("another call is already in progress");
            callId = randomHex(8);
            callState = new JsonObject();
            callState.put("call_id", callId); callState.put("peer", fp); callState.put("video", video);
            callState.put("direction", "out"); callState.put("state", "ringing");
            callState.put("created", System.currentTimeMillis() / 1000.0); callState.put("reason", "");
        }
        JsonObject c = new JsonObject(); c.put("t", "call"); c.put("action", "invite"); c.put("call_id", callId); c.put("video", video);
        try { s.sendCtrl(c); } catch (Exception e) {
            synchronized (callLock) { callState = null; }
            publishCall("ended", "could not send invite: " + e.getMessage());
            throw e;
        }
        publishCall("invite", "");
        final String cid = callId;
        Thread wd = new Thread(() -> ringWatchdog(cid), "sm-ring");
        wd.setDaemon(true);
        wd.start();
        return callPublic();
    }

    private void ringWatchdog(String callId) {
        double timeout = 60.0;
        long deadline = System.currentTimeMillis() + (long) (timeout * 1000);
        while (running && System.currentTimeMillis() < deadline) {
            synchronized (callLock) {
                JsonObject st = callState;
                if (st == null || !callId.equals(st.optString("call_id")) || !"ringing".equals(st.optString("state"))) return;
            }
            try { Thread.sleep(500); } catch (InterruptedException e) { return; }
        }
        JsonObject snapshot;
        synchronized (callLock) {
            JsonObject st = callState;
            if (st == null || !callId.equals(st.optString("call_id")) || !"ringing".equals(st.optString("state"))) return;
            snapshot = new JsonObject(st);
            callState = null;
        }
        String dir = snapshot.optString("direction");
        JsonObject c = new JsonObject(); c.put("t", "call");
        c.put("call_id", callId);
        if ("out".equals(dir)) { c.put("action", "hangup"); c.put("reason", "no answer"); }
        else { c.put("action", "decline"); c.put("reason", "timeout"); }
        sendCtrlToPeer(snapshot.optString("peer"), c);
        publishCall("ended", "out".equals(dir) ? "no answer" : "missed call");
    }

    private void handleCallCtrl(Session session, JsonObject obj) {
        String action = obj.optString("action");
        String callId = obj.optString("call_id");
        if (!(action.equals("invite") || action.equals("accept") || action.equals("decline") || action.equals("hangup")
                || action.equals("busy") || action.equals("sdp") || action.equals("ice"))) return;
        if (!callId.matches("^[0-9a-f]{8,32}$")) return;
        String fp = session.peerFp;
        if (action.equals("invite")) {
            boolean busy = false;
            boolean proceed = false;
            synchronized (callLock) {
                if (callState != null) busy = true;
                else {
                    callState = new JsonObject();
                    callState.put("call_id", callId); callState.put("peer", fp); callState.put("video", obj.optBoolean("video", false));
                    callState.put("direction", "in"); callState.put("state", "ringing");
                    callState.put("created", System.currentTimeMillis() / 1000.0); callState.put("reason", "");
                    proceed = true;
                }
            }
            if (proceed) {
                publishCall("invite", "");
                Thread wd = new Thread(() -> ringWatchdog(callId), "sm-ring");
                wd.setDaemon(true);
                wd.start();
            } else if (busy) {
                JsonObject c = new JsonObject(); c.put("t", "call"); c.put("call_id", callId); c.put("action", "busy");
                try { session.sendCtrl(c); } catch (Exception ignored) {}
            }
            return;
        }
        JsonObject snapshot = null;
        synchronized (callLock) {
            JsonObject st = callState;
            if (st == null || !callId.equals(st.optString("call_id")) || !fp.equals(st.optString("peer"))) {
                if (action.equals("accept") || action.equals("sdp") || action.equals("ice")) {
                    JsonObject c = new JsonObject(); c.put("t", "call"); c.put("call_id", callId); c.put("action", "hangup"); c.put("reason", "call is no longer active");
                    try { session.sendCtrl(c); } catch (Exception ignored) {}
                }
                return;
            }
            if (action.equals("accept")) {
                if (!"out".equals(st.optString("direction"))) return;
                st.put("state", "active");
                publishCall("accepted", "");
                return;
            }
            if (action.equals("decline") || action.equals("busy") || action.equals("hangup")) {
                String reason = obj.optString("reason", action);
                if (reason.length() > 120) reason = reason.substring(0, 120);
                st.put("reason", reason);
                callState = null;
                snapshot = st;
            }
        }
        if (snapshot != null) {
            publishCall("ended", snapshot.optString("reason", action));
            return;
        }
        if (action.equals("sdp")) {
            Object sdp = obj.opt("sdp");
            if (sdp == null) return;
            JsonObject sig = new JsonObject();
            sig.put("call_id", callId); sig.put("peer", fp); sig.put("action", "sdp"); sig.put("sdp", sdp);
            publish("call_signal", sig);
        } else if (action.equals("ice")) {
            Object cand = obj.opt("candidate");
            if (cand == null) return;
            JsonObject sig = new JsonObject();
            sig.put("call_id", callId); sig.put("peer", fp); sig.put("action", "ice"); sig.put("candidate", cand);
            publish("call_signal", sig);
        }
    }

    public JsonObject callAction(String peerRef, String action, String callId, boolean video,
                                 Object sdp, Object candidate, String reason) throws Exception {
        JsonObject peer = resolvePeer(peerRef);
        String fp = peer.optString("fp");
        if (action.equals("invite")) return startCall(fp, video);
        JsonObject snapshot;
        synchronized (callLock) {
            JsonObject st = callState;
            if (st == null || !fp.equals(st.optString("peer"))) throw new IllegalArgumentException("no active call with this peer");
            if (callId != null && !callId.isEmpty() && !callId.equals(st.optString("call_id"))) throw new IllegalArgumentException("call id does not match");
            if (action.equals("accept")) {
                if (!"in".equals(st.optString("direction")) || !"ringing".equals(st.optString("state"))) throw new IllegalArgumentException("no incoming call to accept");
                st.put("state", "active");
                snapshot = new JsonObject(st);
            } else if (action.equals("decline")) {
                if (!"in".equals(st.optString("direction")) || !"ringing".equals(st.optString("state"))) throw new IllegalArgumentException("no incoming call to decline");
                snapshot = new JsonObject(st);
                callState = null;
            } else if (action.equals("hangup")) {
                snapshot = new JsonObject(st);
                callState = null;
            } else if (action.equals("sdp") || action.equals("ice")) {
                if (!(("sdp".equals(action) || "ice".equals(action)) && ("active".equals(st.optString("state")) || "ringing".equals(st.optString("state")))))
                    throw new IllegalArgumentException("call is not active");
                snapshot = new JsonObject(st);
            } else throw new IllegalArgumentException("unknown call action");
        }
        String cid = snapshot.optString("call_id");
        JsonObject c = new JsonObject(); c.put("t", "call"); c.put("call_id", cid);
        if (action.equals("accept")) {
            c.put("action", "accept");
            sendCtrlToPeer(fp, c);
            publishCall("accepted", "");
            return callPublic();
        }
        if (action.equals("decline")) {
            c.put("action", "decline"); c.put("reason", reason == null ? "declined" : reason);
            sendCtrlToPeer(fp, c);
            publishCall("ended", "declined");
            return null;
        }
        if (action.equals("hangup")) {
            c.put("action", "hangup"); c.put("reason", reason == null ? "hangup" : reason);
            sendCtrlToPeer(fp, c);
            publishCall("ended", "hangup");
            return null;
        }
        if (action.equals("sdp")) {
            if (sdp == null) throw new IllegalArgumentException("missing sdp");
            c.put("action", "sdp"); c.put("sdp", sdp);
        } else {
            if (candidate == null) throw new IllegalArgumentException("missing candidate");
            c.put("action", "ice"); c.put("candidate", candidate);
        }
        if (!sendCtrlToPeer(fp, c)) throw new IOException("peer is offline");
        return callPublic();
    }

    // ---- transfers serialization -----------------------------------------
    public void publishTransfer(JsonObject meta, boolean force) {
        JsonObject t = sanitizeTransfer(meta);
        JsonObject ev = new JsonObject();
        ev.put("transfer", t);
        publish("transfer", ev);
    }

    public JsonObject sanitizeTransfer(JsonObject meta) {
        JsonArray entries = meta.optJSONArray("entries");
        long total = meta.optLong("total_size", 0);
        long done = 0;
        int files = 0, filesDone = 0, dirs = 0;
        if (entries != null) for (int i = 0; i < entries.length(); i++) {
            JsonObject e = entries.optJSONObject(i);
            if (e == null) continue;
            if ("file".equals(e.optString("type"))) {
                files++;
                long sz = e.optLong("size", 0);
                if ("done".equals(e.optString("status"))) { done += sz; filesDone++; }
                else done += Math.min(e.optLong("done", 0), sz);
            } else dirs++;
        }
        if (done > total) done = total;
        String status = meta.optString("status", "");
        JsonObject out = new JsonObject();
        out.put("bid", meta.optString("bid"));
        out.put("fp", meta.optString("fp"));
        out.put("dir", meta.optString("dir"));
        out.put("kind", meta.optString("kind"));
        out.put("name", meta.optString("name"));
        out.put("note", meta.optString("note", ""));
        out.put("status", status);
        out.put("total_size", total);
        out.put("done_bytes", done);
        out.put("files_total", files);
        out.put("files_done", filesDone);
        out.put("dirs_total", dirs);
        out.put("created", meta.optDouble("created", 0));
        out.put("error", meta.optString("error", ""));
        out.put("rate", 0.0);
        out.put("eta", Json.NULL);
        out.put("saved_to", "folder".equals(meta.optString("kind")) && "done".equals(status) ? meta.optString("final_root_rel", "") : "");
        out.put("duration", meta.optDouble("duration", 0));
        out.put("mime", meta.optString("mime", ""));
        out.put("message_id", meta.optString("message_id", ""));
        out.put("pending_offer", "offer".equals(status) && "in".equals(meta.optString("dir")));
        return out;
    }

    public void saveTransferThrottled(JsonObject meta, boolean force, long intervalMs) {
        String bid = meta.optString("bid");
        if (bid.isEmpty()) return;
        long now = System.currentTimeMillis();
        synchronized (lastTransferSave) {
            Long last = lastTransferSave.get(bid);
            if (!force && last != null && now - last < intervalMs) return;
            lastTransferSave.put(bid, now);
        }
        store.saveTransfer(meta);
    }

    private void setTransferMessage(JsonObject meta, String status, String error) {
        String msgId = meta.optString("message_id", "");
        if (msgId.isEmpty()) return;
        JsonObject msg = store.getMessage(msgId);
        if (msg == null) return;
        msg.put("status", status);
        JsonObject mm = msg.optJSONObject("meta");
        if (mm == null) { mm = new JsonObject(); msg.put("meta", mm); }
        if (error != null) mm.put("error", error);
        store.updateMessage(msg);
        publishMessageUpdate(msg);
    }

    private void cleanupStage(JsonObject meta) {
        String uid = meta.optString("staging_uid", "");
        String stageDir = meta.optString("stage_dir", "");
        if (!stageDir.isEmpty()) {
            File d = new File(stageDir);
            try {
                if (d.getCanonicalPath().startsWith(stagingDir.getCanonicalPath() + File.separator)) deleteRecursive(d);
            } catch (Exception ignored) {}
        }
    }

    // ---- public snapshots / API -------------------------------------------
    public List<String> lanIps() {
        List<String> out = new ArrayList<>();
        try {
            java.util.Enumeration<java.net.NetworkInterface> ifs = java.net.NetworkInterface.getNetworkInterfaces();
            while (ifs != null && ifs.hasMoreElements()) {
                java.net.NetworkInterface ni = ifs.nextElement();
                if (!ni.isUp() || ni.isLoopback()) continue;
                for (java.util.Enumeration<java.net.InetAddress> e = ni.getInetAddresses(); e.hasMoreElements(); ) {
                    java.net.InetAddress a = e.nextElement();
                    if (a.isLoopbackAddress() || a.isLinkLocalAddress()) continue;
                    String ip = a.getHostAddress();
                    if (ip == null) continue;
                    int pct = ip.indexOf('%');
                    if (pct >= 0) ip = ip.substring(0, pct);
                    if (!out.contains(ip)) out.add(ip);
                }
            }
        } catch (Exception ignored) {}
        return out;
    }

    public synchronized JsonObject peersPublic() {
        JsonArray out = new JsonArray();
        for (JsonObject p : store.listPeers()) {
            String fp = p.optString("fp");
            Session sess = sessionFor(fp);
            boolean online = sess != null;
            JsonObject o = new JsonObject();
            o.put("fp", fp);
            o.put("name", p.optString("name"));
            o.put("online", online);
            o.put("verified", p.optBoolean("verified", false));
            o.put("blocked", p.optBoolean("blocked", false));
            o.put("alert", p.optString("alert", ""));
            String safety;
            try {
                byte[] bundle = Crypto.b64d(p.optString("bundle"));
                safety = Identity.computeSafetyNumber(identity.bundle, bundle)[0];
            } catch (Exception e) { safety = ""; }
            o.put("safety", safety);
            o.put("first_seen", p.optDouble("first_seen", 0));
            o.put("last_seen", p.optDouble("last_seen", 0));
            o.put("instance_id", p.optString("instance_id", ""));
            o.put("session", online ? sess.info() : Json.NULL);
            o.put("unread", store.unreadCount(fp));
            JsonArray addrs = new JsonArray();
            for (JsonObject r : store.listAddresses()) {
                if (fp.equals(r.optString("fp", ""))) addrs.put(r.optString("target"));
            }
            o.put("addresses", addrs);
            out.put(o);
        }
        return wrapList("peers", out);
    }

    public synchronized JsonObject addressesPublic() {
        JsonArray out = new JsonArray();
        for (JsonObject row : store.listAddresses()) {
            String fp = row.optString("fp", "");
            String target = row.optString("target");
            Dialer d;
            synchronized (this) { d = dialers.get(target); }
            JsonObject o = new JsonObject();
            o.put("target", target);
            o.put("fp", fp.isEmpty() ? Json.NULL : fp);
            o.put("enabled", row.optBoolean("enabled", true));
            o.put("auto", row.optBoolean("auto", false));
            o.put("last_ok", row.optDouble("last_ok", 0));
            o.put("fail_count", row.optInt("fail_count", 0));
            o.put("online", !fp.isEmpty() && sessionFor(fp) != null);
            o.put("dialing", d != null && d.isAlive());
            o.put("last_error", d != null ? d.lastError : "");
            out.put(o);
        }
        return wrapList("targets", out);
    }

    private static JsonObject wrapList(String key, JsonArray arr) {
        JsonObject o = new JsonObject();
        o.put(key, arr);
        return o;
    }

    public void publishPeers() {
        publish("peers", peersPublic());
    }

    public void publishTargets() {
        publish("targets", addressesPublic());
    }

    public JsonObject featuresPublic() {
        JsonObject modules = new JsonObject();
        modules.put("dictation", moduleInfo("dictation", false, "missing", "Android app: local dictation is not bundled"));
        modules.put("mic", moduleInfo("mic", true, "ready", ""));
        modules.put("camera", moduleInfo("camera", true, "ready", ""));
        modules.put("calls", moduleInfo("calls", true, "ready", ""));
        JsonObject f = new JsonObject();
        f.put("modules", modules);
        f.put("dictation", modules.getJSONObject("dictation"));
        f.put("mic", modules.getJSONObject("mic"));
        f.put("camera", modules.getJSONObject("camera"));
        f.put("calls", modules.getJSONObject("calls"));
        f.put("voice_messages", true);
        f.put("voice_max_bytes", MAX_VOICE_BYTES);
        f.put("browser_media", true);
        f.put("calls_available", true);
        return f;
    }

    private static JsonObject moduleInfo(String key, boolean available, String status, String reason) {
        JsonObject m = new JsonObject();
        m.put("key", key);
        m.put("loaded", true);
        m.put("available", available);
        m.put("status", status);
        m.put("reason", reason);
        m.put("path", "android");
        m.put("version", APP_VERSION);
        m.put("backend", key.equals("calls") ? "webrtc-webview" : "browser");
        return m;
    }

    public JsonObject callsConfig() {
        JsonObject c = new JsonObject();
        c.put("ice_servers", new JsonArray());
        c.put("audio", true);
        c.put("video", true);
        c.put("ring_timeout", 60.0);
        return c;
    }

    public JsonObject activeTransfersPublic() {
        JsonArray out = new JsonArray();
        for (JsonObject meta : store.listTransfers(null, true)) {
            JsonObject t = sanitizeTransfer(meta);
            JsonObject peer = store.getPeer(meta.optString("fp"));
            t.put("peer_name", peer != null ? peer.optString("name", "") : "");
            out.put(t);
        }
        return wrapList("transfers", out);
    }

    public JsonObject guiSnapshot() {
        int port = listenPort > 0 ? listenPort : requestedPort;
        List<String> ips = lanIps();
        JsonArray targets = new JsonArray();
        for (String ip : ips) targets.put((ip.contains(":") ? "[" + ip + "]" : ip) + ":" + port);
        JsonObject self = new JsonObject();
        self.put("name", identity.name);
        self.put("fp", identity.fp);
        self.put("instance_id", identity.instanceId);
        self.put("port", port);
        JsonArray ipsArr = new JsonArray();
        for (String ip : ips) ipsArr.put(ip);
        self.put("ips", ipsArr);
        self.put("targets", targets);
        self.put("download_dir", downloadDir.getAbsolutePath());
        JsonArray guiUrls = new JsonArray();
        guiUrls.put(guiBaseUrl == null || guiBaseUrl.isEmpty() ? "http://127.0.0.1:" + port + "/" : guiBaseUrl);
        self.put("gui_urls", guiUrls);
        JsonObject snap = new JsonObject();
        snap.put("self", self);
        snap.put("peers", peersPublic().getJSONArray("peers"));
        snap.put("targets", addressesPublic().getJSONArray("targets"));
        snap.put("features", featuresPublic());
        JsonObject call = callPublic();
        snap.put("call", call == null ? Json.NULL : call);
        snap.put("calls_config", callsConfig());
        snap.put("transfers", activeTransfersPublic().getJSONArray("transfers"));
        snap.put("version", APP_VERSION);
        snap.put("protocol", PROTO_VERSION);
        snap.put("server_time", System.currentTimeMillis() / 1000.0);
        return snap;
    }

    public JsonObject apiHistory(String peerRef, String beforeRaw, int limit) throws Exception {
        JsonObject peer = resolvePeer(peerRef);
        String fp = peer.optString("fp");
        if (limit < 1) limit = 1;
        if (limit > 500) limit = 500;
        Double before = null;
        if (beforeRaw != null && !beforeRaw.isEmpty()) {
            try { before = Double.parseDouble(beforeRaw); } catch (Exception e) { throw new IllegalArgumentException("bad before"); }
        }
        List<JsonObject> msgs = store.listMessages(fp, before, limit + 1);
        boolean hasMore = msgs.size() > limit;
        if (hasMore) msgs = new ArrayList<>(msgs.subList(1, msgs.size()));
        JsonArray out = new JsonArray();
        for (JsonObject m : msgs) {
            JsonObject copy = new JsonObject(m);
            JsonObject meta = m.optJSONObject("meta");
            if (meta != null) {
                String bid = meta.optString("batch_id", "");
                if (!bid.isEmpty()) {
                    JsonObject tm = store.getTransfer(bid);
                    if (tm != null) copy.put("transfer", sanitizeTransfer(tm));
                }
            }
            out.put(copy);
        }
        JsonObject res = new JsonObject();
        res.put("peer", fp);
        res.put("peer_info", peerPublicOne(fp));
        res.put("messages", out);
        res.put("has_more", hasMore);
        return res;
    }

    public JsonObject peerPublicOne(String fp) {
        JsonArray arr = peersPublic().getJSONArray("peers");
        for (int i = 0; i < arr.length(); i++) {
            JsonObject p = arr.optJSONObject(i);
            if (p != null && fp.equals(p.optString("fp"))) return p;
        }
        return null;
    }

    public JsonObject apiConnect(String target, boolean enabled) throws Exception {
        target = target == null ? "" : target.trim();
        if (target.isEmpty()) throw new IllegalArgumentException("missing target");
        Transport.parseTargetCandidates(target); // validate
        JsonObject row = store.getAddress(target);
        if (row != null) {
            row.put("enabled", enabled);
            store.putAddress(row);
            if (enabled) ensureDialer(target); else stopDialerFor(target);
        } else {
            row = new JsonObject();
            row.put("target", target);
            row.put("fp", Json.NULL);
            row.put("enabled", enabled);
            row.put("auto", false);
            row.put("last_ok", 0.0);
            row.put("fail_count", 0);
            store.putAddress(row);
            if (enabled) ensureDialer(target);
        }
        publishTargets();
        return addressesPublic();
    }

    private void stopDialerFor(String target) {
        Dialer d;
        synchronized (this) { d = dialers.remove(target); }
        if (d != null) d.stopDialer();
    }

    public JsonObject apiRemoveTarget(String target) throws Exception {
        stopDialerFor(target);
        store.removeAddress(target);
        publishTargets();
        return addressesPublic();
    }

    public void disconnectPeer(String peerRef) throws Exception {
        JsonObject peer = resolvePeer(peerRef);
        String fp = peer.optString("fp");
        Session s = sessionFor(fp);
        if (s != null) s.close("disconnected by user");
        for (JsonObject row : store.listAddresses()) {
            String target = row.optString("target");
            Dialer d;
            synchronized (this) { d = dialers.get(target); }
            if (fp.equals(row.optString("fp", "")) || (d != null && fp.equals(d.lastFp))) {
                stopDialerFor(target);
                store.setAddressEnabled(target, false);
            }
        }
        publishTargets();
    }

    public void rename(String newName) throws Exception {
        identity.setName(newName);
        JsonObject ev = new JsonObject(); ev.put("name", identity.name); ev.put("fp", identity.fp);
        publish("self", ev);
        publishPeers();
    }

    public void verifyPeer(String peerRef, boolean verified) throws Exception {
        JsonObject peer = resolvePeer(peerRef);
        peer.put("verified", verified);
        store.putPeer(peer);
        publishPeers();
    }

    public void peerAction(String peerRef, String action) throws Exception {
        JsonObject peer = resolvePeer(peerRef);
        String fp = peer.optString("fp");
        if (action.equals("block") || action.equals("blocked")) {
            peer.put("blocked", true);
            store.putPeer(peer);
            for (JsonObject row : store.listAddresses()) {
                if (fp.equals(row.optString("fp", ""))) {
                    stopDialerFor(row.optString("target"));
                    store.setAddressEnabled(row.optString("target"), false);
                }
            }
            Session s = sessionFor(fp);
            if (s != null) s.close("peer blocked");
            publishTargets();
        } else if (action.equals("unblock") || action.equals("unblocked")) {
            peer.put("blocked", false);
            store.putPeer(peer);
        } else if (action.equals("verify") || action.equals("verified")) {
            peer.put("verified", true);
            store.putPeer(peer);
        } else if (action.equals("unverify") || action.equals("unverified")) {
            peer.put("verified", false);
            store.putPeer(peer);
        } else throw new IllegalArgumentException("unknown peer action");
        publishPeers();
    }

    // ---- staging ----------------------------------------------------------
    public File stagingPath(String uid, String rel) throws Exception {
        if (!uid.matches("^[0-9a-f]{8,40}$")) throw new IllegalArgumentException("bad staging id");
        File root = new File(stagingDir, uid);
        if (!root.exists()) root.mkdirs();
        String clean = safeRelPath(rel);
        File dest = safeJoin(root, clean);
        File parent = dest.getParentFile();
        if (parent != null) parent.mkdirs();
        return dest;
    }

    public void stageMkdir(String uid, String rel) throws Exception {
        if (!uid.matches("^[0-9a-f]{8,40}$")) throw new IllegalArgumentException("bad staging id");
        File root = new File(stagingDir, uid);
        if (rel == null || rel.trim().isEmpty() || rel.trim().equals(".")) {
            if (!root.exists()) root.mkdirs();
            return;
        }
        File d = safeJoin(root, safeRelPath(rel));
        if (d.isFile()) throw new IllegalArgumentException("path is a file");
        if (!d.exists()) d.mkdirs();
    }

    public void stageAbort(String uid) throws Exception {
        if (!uid.matches("^[0-9a-f]{8,40}$")) throw new IllegalArgumentException("bad staging id");
        deleteRecursive(new File(stagingDir, uid));
    }

    // ---- media / files ----------------------------------------------------
    public JsonObject getLocalFile(String fid) {
        return store.getLocalFile(fid);
    }

    public byte[] readAll(File f) throws IOException {
        byte[] b = new byte[(int) f.length()];
        try (FileInputStream in = new FileInputStream(f)) {
            int off = 0;
            while (off < b.length) {
                int r = in.read(b, off, b.length - off);
                if (r < 0) break;
                off += r;
            }
        }
        return b;
    }

    // ---- static helpers ---------------------------------------------------
    public String sha256File(File f) throws IOException {
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            try (FileInputStream in = new FileInputStream(f)) {
                byte[] buf = new byte[512 * 1024];
                int r;
                while ((r = in.read(buf)) > 0) md.update(buf, 0, r);
            }
            return Crypto.hex(md.digest());
        } catch (IOException e) { throw e; }
        catch (Exception e) { throw new IOException(e); }
    }

    public static String randomHex(int n) {
        return Crypto.hex(Crypto.randomBytes(n));
    }

    public static String human(long n) {
        String[] units = {"B", "KB", "MB", "GB", "TB"};
        double v = n;
        int i = 0;
        while (v >= 1024 && i < units.length - 1) { v /= 1024.0; i++; }
        if (i == 0) return n + " " + units[0];
        return String.format(Locale.ROOT, "%.2f %s", v, units[i]);
    }

    public static String guessMime(String name) {
        String n = name == null ? "" : name.toLowerCase(Locale.ROOT);
        if (n.endsWith(".webm")) return "audio/webm";
        if (n.endsWith(".mp3")) return "audio/mpeg";
        if (n.endsWith(".wav")) return "audio/wav";
        if (n.endsWith(".m4a") || n.endsWith(".mp4")) return "audio/mp4";
        if (n.endsWith(".ogg") || n.endsWith(".opus")) return "audio/ogg";
        if (n.endsWith(".png")) return "image/png";
        if (n.endsWith(".jpg") || n.endsWith(".jpeg")) return "image/jpeg";
        if (n.endsWith(".pdf")) return "application/pdf";
        if (n.endsWith(".zip")) return "application/zip";
        if (n.endsWith(".txt")) return "text/plain";
        return "application/octet-stream";
    }

    private static final java.util.regex.Pattern BAD_CHARS = java.util.regex.Pattern.compile("[\\x00-\\x1f\\x7f/\\\\:*?\"<>|]");
    private static final Set<String> WIN_RESERVED = new HashSet<>(java.util.Arrays.asList(
            "CON", "PRN", "AUX", "NUL", "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8", "COM9",
            "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9"));

    public static String safeComponent(String part) {
        if (part == null) part = "";
        String s = BAD_CHARS.matcher(part).replaceAll("_").trim();
        while (s.endsWith(".") || s.endsWith(" ")) s = s.substring(0, s.length() - 1);
        if (s.isEmpty() || s.equals(".") || s.equals("..")) s = "_";
        String head = s.contains(".") ? s.substring(0, s.indexOf('.')) : s;
        if (WIN_RESERVED.contains(head.toUpperCase(Locale.ROOT))) s = "_" + s;
        if (s.length() > 180) {
            int dot = s.lastIndexOf('.');
            if (dot > 0 && s.length() - dot <= 16) {
                s = s.substring(0, 180 - (s.length() - dot) - 4) + "." + s.substring(dot + 1);
            } else s = s.substring(0, 180);
        }
        return s;
    }

    public static String safeRelPath(Object relObj) {
        if (!(relObj instanceof String)) throw new IllegalArgumentException("bad path");
        String rel = (String) relObj;
        if (rel.indexOf('\0') >= 0) throw new IllegalArgumentException("bad path");
        rel = rel.replace('\\', '/');
        if (rel.startsWith("/") || rel.matches("^[A-Za-z]:.*")) throw new IllegalArgumentException("absolute path not allowed");
        List<String> out = new ArrayList<>();
        for (String part : rel.split("/")) {
            if (part.isEmpty() || part.equals(".")) continue;
            if (part.equals("..")) throw new IllegalArgumentException("path traversal not allowed");
            out.add(safeComponent(part));
        }
        if (out.isEmpty()) throw new IllegalArgumentException("empty path");
        String joined = String.join("/", out);
        if (joined.length() > 1024) throw new IllegalArgumentException("path too long");
        return joined;
    }

    public static File safeJoin(File root, String rel) throws Exception {
        String clean = safeRelPath(rel);
        File dest = new File(root, clean);
        String rootCanon = root.getCanonicalPath();
        String destCanon = dest.getCanonicalPath();
        if (!destCanon.equals(rootCanon) && !destCanon.startsWith(rootCanon + File.separator)) {
            throw new IllegalArgumentException("path escapes root");
        }
        return dest;
    }

    public File uniquePath(File folder, String name) {
        String clean = safeComponent(name);
        File cand = new File(folder, clean);
        if (!cand.exists()) return cand;
        int dot = clean.lastIndexOf('.');
        String root = dot >= 0 ? clean.substring(0, dot) : clean;
        String ext = dot >= 0 ? clean.substring(dot) : "";
        if (root.length() > 150) root = root.substring(0, 150);
        int i = 1;
        while (true) {
            cand = new File(folder, root + " (" + i + ")" + ext);
            if (!cand.exists()) return cand;
            i++;
        }
    }

    public static void deleteRecursive(File f) {
        if (f == null || !f.exists()) return;
        if (f.isDirectory()) {
            File[] kids = f.listFiles();
            if (kids != null) for (File k : kids) deleteRecursive(k);
        }
        try { f.delete(); } catch (Exception ignored) {}
    }

    private static void copyFile(File src, File dst) throws IOException {
        try (FileInputStream in = new FileInputStream(src); FileOutputStream out = new FileOutputStream(dst)) {
            byte[] buf = new byte[512 * 1024];
            int r;
            while ((r = in.read(buf)) > 0) out.write(buf, 0, r);
        }
    }
}
