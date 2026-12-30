package com.safemessenger.app;

import com.safemessenger.app.Json.JsonObject;
import com.safemessenger.app.Json.JsonArray;


import java.io.IOException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/** Wire-compatible SafeMessenger v1 handshake (X25519 + ML-KEM-768 + Ed25519). */
public final class Handshake {
    private Handshake() {}

    public static final int PROTO_VERSION = 1;
    public static final String PROTO_APP = "safe-mesenger";
    public static final int MAX_NAME = 120;

    public static final class HandshakeError extends IOException {
        public HandshakeError(String msg) { super(msg); }
    }

    public static final class HelloState {
        public JsonObject hello;
        public byte[] helloBytes;
        public byte[] ephXPriv;
        public Crypto.KemKeyPair ephKem;
    }

    public static final class PeerHello {
        public byte[] raw;
        public JsonObject obj;
        public byte[] idPub, xPub, kemPub, ex, ek, nonce;
        public List<String> caps;
        public String inst, name, role;
    }

    public static final class Context {
        public String kind;
        public byte[] txKey, rxKey, th;
    }

    public static final class PeerInfo {
        public String fp, name, instanceId;
        public byte[] idPub, xPub, kemPub, bundle;
        public int port;
        public long ts;
    }

    public static final class Result {
        public Context ctx;
        public PeerInfo peer;
        public PeerHello hello;
    }

    public static final class Frame {
        public long seq;
        public byte[] ct;
    }

    public static void hsSend(Transport.Conn conn, byte kind, byte[] payload) throws IOException {
        byte[] out = new byte[5 + payload.length];
        out[0] = kind;
        out[1] = (byte) (payload.length >>> 24);
        out[2] = (byte) (payload.length >>> 16);
        out[3] = (byte) (payload.length >>> 8);
        out[4] = (byte) payload.length;
        System.arraycopy(payload, 0, out, 5, payload.length);
        conn.write(out);
    }

    public static Object[] hsRecv(Transport.Conn conn, byte expectKind, int maxLen) throws IOException {
        byte[] hdr = conn.readExact(5);
        byte kind = hdr[0];
        long ln = ((hdr[1] & 0xffL) << 24) | ((hdr[2] & 0xffL) << 16) | ((hdr[3] & 0xffL) << 8) | (hdr[4] & 0xffL);
        if (ln > maxLen) throw new HandshakeError("handshake frame too large");
        byte[] payload = ln > 0 ? conn.readExact((int) ln) : new byte[0];
        if (expectKind != 0 && kind != expectKind) throw new HandshakeError("unexpected handshake frame");
        return new Object[]{kind, payload};
    }

    public static HelloState makeHello(Identity id, String role) throws Exception {
        HelloState st = new HelloState();
        byte[] ephXPriv = Crypto.randomBytes(32);
        byte[] ephXPub = Crypto.x25519Public(ephXPriv);
        Crypto.KemKeyPair ekp = Crypto.kemKeygen();
        byte[] nonce = Crypto.randomBytes(16);
        JsonObject hello = new JsonObject();
        hello.put("t", "hello");
        hello.put("v", PROTO_VERSION);
        hello.put("app", PROTO_APP);
        hello.put("role", role);
        hello.put("id", Crypto.b64e(id.idPub));
        hello.put("x", Crypto.b64e(id.xPub));
        hello.put("kem", Crypto.b64e(id.kemEk));
        hello.put("ex", Crypto.b64e(ephXPub));
        hello.put("ek", Crypto.b64e(ekp.ek));
        hello.put("n", Crypto.b64e(nonce));
        hello.put("name", id.name.length() > MAX_NAME ? id.name.substring(0, MAX_NAME) : id.name);
        hello.put("inst", id.instanceId);
        JsonArray caps = new JsonArray();
        caps.put("aesgcm");
        caps.put("sm-shake");
        hello.put("caps", caps);
        st.hello = hello;
        st.helloBytes = Crypto.canonBytes(hello);
        st.ephXPriv = ephXPriv;
        st.ephKem = ekp;
        return st;
    }

    public static PeerHello parseHello(byte[] raw, String expectRole) throws Exception {
        JsonObject obj;
        try {
            obj = Json.parseObject(new String(raw, java.nio.charset.StandardCharsets.UTF_8));
        } catch (Exception e) {
            throw new HandshakeError("bad hello JSON");
        }
        if (!"hello".equals(obj.optString("t"))) throw new HandshakeError("bad hello");
        if (!PROTO_APP.equals(obj.optString("app")) || obj.optInt("v", -1) != PROTO_VERSION) throw new HandshakeError("incompatible peer protocol");
        if (!expectRole.equals(obj.optString("role"))) throw new HandshakeError("unexpected peer role");
        PeerHello h = new PeerHello();
        h.raw = raw;
        h.obj = obj;
        try {
            h.idPub = Crypto.b64d(obj.getString("id"));
            h.xPub = Crypto.b64d(obj.getString("x"));
            h.kemPub = Crypto.b64d(obj.getString("kem"));
            h.ex = Crypto.b64d(obj.getString("ex"));
            h.ek = Crypto.b64d(obj.getString("ek"));
            h.nonce = Crypto.b64d(obj.getString("n"));
        } catch (Exception e) {
            throw new HandshakeError("bad hello keys");
        }
        if (h.idPub.length != 32 || h.xPub.length != 32 || h.kemPub.length != 1184
                || h.ex.length != 32 || h.ek.length != 1184 || h.nonce.length != 16) {
            throw new HandshakeError("bad hello key sizes");
        }
        JsonArray caps = obj.optJSONArray("caps");
        if (caps == null) throw new HandshakeError("bad capabilities");
        h.caps = new ArrayList<>();
        for (int i = 0; i < caps.length(); i++) {
            Object c = caps.opt(i);
            if (!(c instanceof String)) throw new HandshakeError("bad capabilities");
            h.caps.add((String) c);
        }
        h.inst = obj.optString("inst", "");
        if (h.inst.length() < 4 || h.inst.length() > 128) throw new HandshakeError("bad instance id");
        h.name = obj.optString("name", "");
        if (h.name.length() > MAX_NAME) h.name = h.name.substring(0, MAX_NAME);
        h.role = expectRole;
        return h;
    }

    public static Context deriveHandshake(byte[] initBytes, byte[] respBytes, byte[] xShared,
                                          byte[] kemShared, byte[] ct, String role, String kind) throws Exception {
        if (xShared.length != 32) throw new HandshakeError("invalid X25519 shared secret");
        boolean allZero = true;
        for (byte b : xShared) if (b != 0) { allZero = false; break; }
        if (allZero) throw new HandshakeError("invalid X25519 shared secret");
        if (kemShared.length != 32) throw new HandshakeError("invalid ML-KEM shared secret");
        byte[] th = Crypto.sha512(Crypto.concat(
                Crypto.utf8("SM-HANDSHAKE-v1"),
                Crypto.be32(initBytes.length), Crypto.be32(respBytes.length),
                initBytes, respBytes, Crypto.be32(ct.length), ct));
        byte[] salt = Crypto.sha512(Crypto.concat(Crypto.utf8("SM-SALT-v1"), th));
        byte[] ikm = Crypto.concat(xShared, kemShared, th);
        byte[] prk = Crypto.hkdfExtract(salt, ikm);
        byte[] kI2R = Crypto.hkdfExpand(prk, Crypto.concat(Crypto.utf8("SM-K-I2R-v1"), th), 32);
        byte[] kR2I = Crypto.hkdfExpand(prk, Crypto.concat(Crypto.utf8("SM-K-R2I-v1"), th), 32);
        Context ctx = new Context();
        ctx.kind = kind;
        ctx.th = th;
        if (role.equals("init")) {
            ctx.txKey = kI2R;
            ctx.rxKey = kR2I;
        } else {
            ctx.txKey = kR2I;
            ctx.rxKey = kI2R;
        }
        return ctx;
    }

    public static byte[] authSignInput(byte[] th, Map<String, Object> base) {
        return Crypto.concat(Crypto.utf8("SM-AUTH-v1"), th, Crypto.canonBytes(base));
    }

    public static JsonObject buildAuth(Identity id, byte[] th, int listenPort) throws Exception {
        Map<String, Object> base = new LinkedHashMap<>();
        base.put("t", "auth");
        base.put("name", id.name);
        base.put("id", Crypto.b64e(id.idPub));
        base.put("x", Crypto.b64e(id.xPub));
        base.put("kem", Crypto.b64e(id.kemEk));
        base.put("inst", id.instanceId);
        base.put("port", listenPort);
        base.put("ts", System.currentTimeMillis());
        byte[] sig = Crypto.ed25519Sign(id.edSeed, authSignInput(th, base));
        base.put("sig", Crypto.b64e(sig));
        return Json.parseObject(Crypto.canon(base));
    }

    public static PeerInfo verifyAuth(JsonObject auth, PeerHello hello, byte[] th) throws Exception {
        if (auth == null || !"auth".equals(auth.optString("t"))) throw new HandshakeError("bad auth frame");
        byte[] idPub, xPub, kemPub, sig;
        try {
            idPub = Crypto.b64d(auth.getString("id"));
            xPub = Crypto.b64d(auth.getString("x"));
            kemPub = Crypto.b64d(auth.getString("kem"));
            sig = Crypto.b64d(auth.getString("sig"));
        } catch (Exception e) {
            throw new HandshakeError("bad auth fields");
        }
        if (!Arrays.equals(idPub, hello.idPub) || !Arrays.equals(xPub, hello.xPub) || !Arrays.equals(kemPub, hello.kemPub))
            throw new HandshakeError("auth identity does not match handshake");
        if (!auth.optString("inst", "").equals(hello.inst)) throw new HandshakeError("auth instance mismatch");
        if (sig.length != 64) throw new HandshakeError("bad signature size");
        Map<String, Object> base = new LinkedHashMap<>();
        base.put("t", auth.opt("t"));
        base.put("name", auth.opt("name"));
        base.put("id", auth.opt("id"));
        base.put("x", auth.opt("x"));
        base.put("kem", auth.opt("kem"));
        base.put("inst", auth.opt("inst"));
        base.put("port", auth.opt("port"));
        base.put("ts", auth.opt("ts"));
        if (!Crypto.ed25519Verify(idPub, authSignInput(th, base), sig))
            throw new HandshakeError("identity signature verification failed");
        PeerInfo info = new PeerInfo();
        info.idPub = idPub;
        info.xPub = xPub;
        info.kemPub = kemPub;
        info.bundle = Crypto.concat(idPub, xPub, kemPub);
        info.fp = Crypto.hex(Crypto.sha256(Crypto.concat(Crypto.utf8("SM-ID-v1"), info.bundle))).substring(0, 32);
        info.instanceId = auth.optString("inst", hello.inst);
        info.name = auth.optString("name", hello.name);
        if (!hello.name.isEmpty()) info.name = hello.name;
        if (info.name.length() > MAX_NAME) info.name = info.name.substring(0, MAX_NAME);
        try { info.port = Integer.parseInt(String.valueOf(auth.opt("port"))); } catch (Exception e) { info.port = 0; }
        try { info.ts = Long.parseLong(String.valueOf(auth.opt("ts"))); } catch (Exception e) { info.ts = 0; }
        return info;
    }

    public static byte[] makeFrame(Crypto.Aead aead, long seq, byte[] plaintext) {
        int ctlen = plaintext.length + aead.overhead();
        byte[] hdr = Crypto.concat(Crypto.be64(seq), Crypto.be32(ctlen));
        byte[] nonce = Crypto.concat(new byte[4], Crypto.be64(seq));
        byte[] ct = aead.encrypt(nonce, plaintext, hdr);
        return Crypto.concat(hdr, ct);
    }

    public static Result perform(Transport.Conn conn, Identity identity, boolean incoming, int listenPort, int timeoutMs) throws Exception {
        String role = incoming ? "resp" : "init";
        String expect = incoming ? "init" : "resp";
        conn.setTimeout(timeoutMs);
        HelloState st = makeHello(identity, role);
        byte[] peerBytes;
        PeerHello peer;
        byte[] xShared, kemShared, ct;
        String kind;
        if (!incoming) {
            conn.write(Transport.APP_MAGIC);
            hsSend(conn, (byte) 'H', st.helloBytes);
            Object[] r = hsRecv(conn, (byte) 'H', 262144);
            peerBytes = (byte[]) r[1];
            peer = parseHello(peerBytes, expect);
            if (peer.idPub.length != 32) throw new HandshakeError("bad hello keys");
            kind = Crypto.chooseAead(peer.caps);
            xShared = Crypto.x25519Shared(st.ephXPriv, peer.ex);
            Crypto.EncapsResult enc = Crypto.kemEncaps(peer.ek);
            kemShared = enc.shared;
            ct = enc.ct;
            hsSend(conn, (byte) 'K', ct);
        } else {
            byte[] magic = conn.readExact(Transport.APP_MAGIC.length);
            if (!Arrays.equals(magic, Transport.APP_MAGIC)) throw new HandshakeError("bad protocol magic");
            Object[] r = hsRecv(conn, (byte) 'H', 262144);
            peerBytes = (byte[]) r[1];
            peer = parseHello(peerBytes, expect);
            kind = Crypto.chooseAead(peer.caps);
            hsSend(conn, (byte) 'H', st.helloBytes);
            Object[] kr = hsRecv(conn, (byte) 'K', 4096);
            ct = (byte[]) kr[1];
            if (ct.length != 1088) throw new HandshakeError("bad ML-KEM ciphertext size");
            xShared = Crypto.x25519Shared(st.ephXPriv, peer.ex);
            kemShared = Crypto.kemDecaps(st.ephKem.sk, ct);
        }
        st.ephXPriv = null; // clear ephemeral after use? still referenced by stFinal? we don't need it
        byte[] initBytes = incoming ? peerBytes : st.helloBytes;
        byte[] respBytes = incoming ? st.helloBytes : peerBytes;
        Context ctx = deriveHandshake(initBytes, respBytes, xShared, kemShared, ct, role, kind);
        conn.setTimeout(15000);
        Crypto.Aead tx = new Crypto.Aead(kind, ctx.txKey);
        Crypto.Aead rx = new Crypto.Aead(kind, ctx.rxKey);
        JsonObject auth = buildAuth(identity, ctx.th, listenPort);
        byte[] plain = Crypto.concat(new byte[]{1}, Crypto.canonBytes(auth));
        conn.write(makeFrame(tx, 0, plain));
        byte[] hdr = conn.readExact(12);
        long seq = 0;
        for (int i = 0; i < 8; i++) seq = (seq << 8) | (hdr[i] & 0xffL);
        int ctlen = ((hdr[8] & 0xff) << 24) | ((hdr[9] & 0xff) << 16) | ((hdr[10] & 0xff) << 8) | (hdr[11] & 0xff);
        if (seq != 0 || ctlen < rx.overhead() || ctlen > 262144 + 1024) throw new HandshakeError("bad auth frame header");
        byte[] body = conn.readExact(ctlen);
        byte[] nonce = new byte[12];
        byte[] authPlain = rx.decrypt(nonce, body, hdr);
        if (authPlain.length == 0 || authPlain[0] != 1) throw new HandshakeError("bad auth frame type");
        JsonObject peerAuth;
        try {
            peerAuth = Json.parseObject(new String(authPlain, 1, authPlain.length - 1, java.nio.charset.StandardCharsets.UTF_8));
        } catch (Exception e) {
            throw new HandshakeError("bad auth JSON");
        }
        PeerInfo info = verifyAuth(peerAuth, peer, ctx.th);
        Result result = new Result();
        result.ctx = ctx;
        result.peer = info;
        result.hello = peer;
        return result;
    }
}
