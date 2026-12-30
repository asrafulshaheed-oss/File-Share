package com.safemessenger.app;

import com.safemessenger.app.Json.JsonObject;
import com.safemessenger.app.Json.JsonArray;

import org.bouncycastle.crypto.AsymmetricCipherKeyPair;
import org.bouncycastle.crypto.SecretWithEncapsulation;
import org.bouncycastle.crypto.agreement.X25519Agreement;
import org.bouncycastle.crypto.digests.SHAKEDigest;
import org.bouncycastle.crypto.params.Ed25519PrivateKeyParameters;
import org.bouncycastle.crypto.params.Ed25519PublicKeyParameters;
import org.bouncycastle.crypto.params.X25519PrivateKeyParameters;
import org.bouncycastle.crypto.params.X25519PublicKeyParameters;
import org.bouncycastle.crypto.signers.Ed25519Signer;
import org.bouncycastle.pqc.crypto.mlkem.MLKEMExtractor;
import org.bouncycastle.pqc.crypto.mlkem.MLKEMGenerator;
import org.bouncycastle.pqc.crypto.mlkem.MLKEMKeyGenerationParameters;
import org.bouncycastle.pqc.crypto.mlkem.MLKEMKeyPairGenerator;
import org.bouncycastle.pqc.crypto.mlkem.MLKEMParameters;
import org.bouncycastle.pqc.crypto.mlkem.MLKEMPrivateKeyParameters;
import org.bouncycastle.pqc.crypto.mlkem.MLKEMPublicKeyParameters;

import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.Collections;
import java.util.Iterator;
import java.util.List;
import java.util.Map;

import javax.crypto.Cipher;
import javax.crypto.Mac;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;

/** Pure-Java port of SafeMessenger's crypto primitives (wire-compatible with safe-mesenger.py). */
public final class Crypto {
    private Crypto() {}

    public static final SecureRandom RNG = new SecureRandom();
    public static final MLKEMParameters KEM_PARAMS = MLKEMParameters.ml_kem_768;

    public static byte[] randomBytes(int n) {
        byte[] b = new byte[n];
        RNG.nextBytes(b);
        return b;
    }

    public static byte[] hexBytes(String s) {
        if (s.length() % 2 != 0) throw new IllegalArgumentException("bad hex");
        byte[] out = new byte[s.length() / 2];
        for (int i = 0; i < out.length; i++) {
            out[i] = (byte) Integer.parseInt(s.substring(i * 2, i * 2 + 2), 16);
        }
        return out;
    }

    public static String hex(byte[] b) {
        char[] hc = "0123456789abcdef".toCharArray();
        char[] out = new char[b.length * 2];
        for (int i = 0; i < b.length; i++) {
            int v = b[i] & 0xff;
            out[i * 2] = hc[v >>> 4];
            out[i * 2 + 1] = hc[v & 15];
        }
        return new String(out);
    }

    public static String b64e(byte[] b) {
        return Base64.getEncoder().encodeToString(b);
    }

    public static byte[] b64d(String s) {
        if (s == null) throw new IllegalArgumentException("bad base64");
        try {
            return Base64.getDecoder().decode(s);
        } catch (Exception e) {
            throw new IllegalArgumentException("bad base64");
        }
    }

    public static byte[] sha256(byte[] data) {
        try {
            return MessageDigest.getInstance("SHA-256").digest(data);
        } catch (Exception e) {
            throw new RuntimeException(e);
        }
    }

    public static byte[] sha512(byte[] data) {
        try {
            return MessageDigest.getInstance("SHA-512").digest(data);
        } catch (Exception e) {
            throw new RuntimeException(e);
        }
    }

    public static byte[] hmacSha256(byte[] key, byte[] data) {
        try {
            Mac m = Mac.getInstance("HmacSHA256");
            m.init(new SecretKeySpec(key, "HmacSHA256"));
            return m.doFinal(data);
        } catch (Exception e) {
            throw new RuntimeException(e);
        }
    }

    public static byte[] hmacSha512(byte[] key, byte[] data) {
        try {
            Mac m = Mac.getInstance("HmacSHA512");
            m.init(new SecretKeySpec(key, "HmacSHA512"));
            return m.doFinal(data);
        } catch (Exception e) {
            throw new RuntimeException(e);
        }
    }

    public static byte[] concat(byte[]... parts) {
        int n = 0;
        for (byte[] p : parts) n += p.length;
        byte[] out = new byte[n];
        int off = 0;
        for (byte[] p : parts) {
            System.arraycopy(p, 0, out, off, p.length);
            off += p.length;
        }
        return out;
    }

    public static byte[] be32(int v) {
        return new byte[]{(byte) (v >>> 24), (byte) (v >>> 16), (byte) (v >>> 8), (byte) v};
    }

    public static byte[] be64(long v) {
        byte[] b = new byte[8];
        for (int i = 7; i >= 0; i--) {
            b[i] = (byte) v;
            v >>>= 8;
        }
        return b;
    }

    public static byte[] utf8(String s) {
        return s.getBytes(StandardCharsets.UTF_8);
    }

    // ---- HKDF (SHA-512) ---------------------------------------------------
    public static byte[] hkdfExtract(byte[] salt, byte[] ikm) {
        byte[] s = (salt == null || salt.length == 0) ? new byte[64] : salt;
        return hmacSha512(s, ikm);
    }

    public static byte[] hkdfExpand(byte[] prk, byte[] info, int length) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        byte[] t = new byte[0];
        int counter = 1;
        while (out.size() < length) {
            t = hmacSha512(prk, concat(t, info, new byte[]{(byte) counter}));
            out.write(t, 0, t.length);
            counter++;
        }
        byte[] all = out.toByteArray();
        return Arrays.copyOf(all, length);
    }

    // ---- X25519 -----------------------------------------------------------
    public static byte[] x25519Public(byte[] priv) {
        return new X25519PrivateKeyParameters(priv, 0).generatePublicKey().getEncoded();
    }

    public static byte[] x25519Shared(byte[] priv, byte[] peerPub) {
        X25519PrivateKeyParameters k = new X25519PrivateKeyParameters(priv, 0);
        byte[] out = new byte[32];
        k.generateSecret(new X25519PublicKeyParameters(peerPub, 0), out, 0);
        return out;
    }

    // ---- Ed25519 ----------------------------------------------------------
    public static byte[] ed25519Public(byte[] seed) {
        return new Ed25519PrivateKeyParameters(seed, 0).generatePublicKey().getEncoded();
    }

    public static byte[] ed25519Sign(byte[] seed, byte[] msg) {
        Ed25519Signer s = new Ed25519Signer();
        s.init(true, new Ed25519PrivateKeyParameters(seed, 0));
        s.update(msg, 0, msg.length);
        return s.generateSignature();
    }

    public static boolean ed25519Verify(byte[] pub, byte[] msg, byte[] sig) {
        try {
            Ed25519Signer s = new Ed25519Signer();
            s.init(false, new Ed25519PublicKeyParameters(pub, 0));
            s.update(msg, 0, msg.length);
            return s.verifySignature(sig);
        } catch (Exception e) {
            return false;
        }
    }

    // ---- ML-KEM-768 -------------------------------------------------------
    public static final class KemKeyPair {
        public final byte[] ek;
        public final MLKEMPrivateKeyParameters sk;
        public KemKeyPair(byte[] ek, MLKEMPrivateKeyParameters sk) {
            this.ek = ek;
            this.sk = sk;
        }
    }

    public static KemKeyPair kemKeygen() {
        MLKEMKeyPairGenerator gen = new MLKEMKeyPairGenerator();
        gen.init(new MLKEMKeyGenerationParameters(RNG, KEM_PARAMS));
        AsymmetricCipherKeyPair kp = gen.generateKeyPair();
        MLKEMPublicKeyParameters pub = (MLKEMPublicKeyParameters) kp.getPublic();
        MLKEMPrivateKeyParameters priv = (MLKEMPrivateKeyParameters) kp.getPrivate();
        return new KemKeyPair(pub.getEncoded(), priv);
    }

    public static KemKeyPair kemKeyDerive(byte[] seed64) {
        if (seed64.length != 64) throw new IllegalArgumentException("KEM seed must be 64 bytes");
        byte[] d = Arrays.copyOfRange(seed64, 0, 32);
        byte[] z = Arrays.copyOfRange(seed64, 32, 64);
        MLKEMKeyPairGenerator gen = new MLKEMKeyPairGenerator();
        gen.init(new MLKEMKeyGenerationParameters(RNG, KEM_PARAMS));
        AsymmetricCipherKeyPair kp = gen.internalGenerateKeyPair(d, z);
        MLKEMPublicKeyParameters pub = (MLKEMPublicKeyParameters) kp.getPublic();
        MLKEMPrivateKeyParameters priv = (MLKEMPrivateKeyParameters) kp.getPrivate();
        return new KemKeyPair(pub.getEncoded(), priv);
    }

    public static final class EncapsResult {
        public final byte[] shared;
        public final byte[] ct;
        public EncapsResult(byte[] shared, byte[] ct) { this.shared = shared; this.ct = ct; }
    }

    public static EncapsResult kemEncaps(byte[] ek) {
        MLKEMPublicKeyParameters pub = new MLKEMPublicKeyParameters(KEM_PARAMS, ek);
        SecretWithEncapsulation sw = new MLKEMGenerator(RNG).generateEncapsulated(pub);
        return new EncapsResult(sw.getSecret(), sw.getEncapsulation());
    }

    public static byte[] kemDecaps(MLKEMPrivateKeyParameters sk, byte[] ct) {
        return new MLKEMExtractor(sk).extractSecret(ct);
    }

    // ---- AEAD -------------------------------------------------------------
    public static final class Aead {
        public final String kind;
        public final byte[] key;
        public Aead(String kind, byte[] key) {
            if (!kind.equals("aesgcm") && !kind.equals("sm-shake")) throw new IllegalArgumentException("unknown AEAD");
            if (key.length != 32) throw new IllegalArgumentException("AEAD key must be 32 bytes");
            this.kind = kind;
            this.key = key;
        }
        public int overhead() { return kind.equals("aesgcm") ? 16 : 32; }
        public byte[] encrypt(byte[] nonce, byte[] plaintext, byte[] aad) {
            if (nonce.length != 12) throw new IllegalArgumentException("nonce must be 12 bytes");
            if (kind.equals("aesgcm")) {
                try {
                    Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
                    c.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(key, "AES"), new GCMParameterSpec(128, nonce));
                    if (aad != null && aad.length > 0) c.updateAAD(aad);
                    return c.doFinal(plaintext);
                } catch (Exception e) {
                    throw new RuntimeException(e);
                }
            }
            byte[] fk = hmacSha256(key, concat(utf8("SM-AEAD-1-key"), nonce));
            byte[] ks = shake256(concat(utf8("SM-AEAD-1-stream"), fk, nonce), plaintext.length);
            byte[] ct = xor(plaintext, ks);
            byte[] tag = hmacSha256(fk, concat(utf8("SM-AEAD-1-tag"), nonce, aad == null ? new byte[0] : aad, ct));
            return concat(ct, tag);
        }
        public byte[] decrypt(byte[] nonce, byte[] ciphertext, byte[] aad) {
            if (nonce.length != 12) throw new IllegalArgumentException("nonce must be 12 bytes");
            if (kind.equals("aesgcm")) {
                try {
                    Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
                    c.init(Cipher.DECRYPT_MODE, new SecretKeySpec(key, "AES"), new GCMParameterSpec(128, nonce));
                    if (aad != null && aad.length > 0) c.updateAAD(aad);
                    return c.doFinal(ciphertext);
                } catch (Exception e) {
                    throw new IllegalArgumentException("authentication failed");
                }
            }
            if (ciphertext.length < 32) throw new IllegalArgumentException("bad ciphertext");
            byte[] ct = Arrays.copyOf(ciphertext, ciphertext.length - 32);
            byte[] tag = Arrays.copyOfRange(ciphertext, ciphertext.length - 32, ciphertext.length);
            byte[] fk = hmacSha256(key, concat(utf8("SM-AEAD-1-key"), nonce));
            byte[] want = hmacSha256(fk, concat(utf8("SM-AEAD-1-tag"), nonce, aad == null ? new byte[0] : aad, ct));
            if (!MessageDigest.isEqual(want, tag)) throw new IllegalArgumentException("authentication failed");
            byte[] ks = shake256(concat(utf8("SM-AEAD-1-stream"), fk, nonce), ct.length);
            return xor(ct, ks);
        }
    }

    public static byte[] shake256(byte[] data, int len) {
        SHAKEDigest d = new SHAKEDigest(256);
        d.update(data, 0, data.length);
        byte[] out = new byte[len];
        if (len > 0) d.doFinal(out, 0, len);
        return out;
    }

    public static byte[] xor(byte[] a, byte[] b) {
        int n = Math.min(a.length, b.length);
        byte[] out = new byte[n];
        for (int i = 0; i < n; i++) out[i] = (byte) (a[i] ^ b[i]);
        return out;
    }

    public static String chooseAead(List<String> peerCaps) {
        for (String k : new String[]{"aesgcm", "sm-shake"}) {
            if (peerCaps.contains(k)) return k;
        }
        throw new IllegalArgumentException("no common AEAD");
    }

    // ---- Canonical JSON (matches Python json.dumps sort_keys=True,separators=(',',':'),ensure_ascii=False)
    public static String canon(Object obj) {
        StringBuilder sb = new StringBuilder();
        canonInto(obj, sb);
        return sb.toString();
    }

    private static void canonInto(Object obj, StringBuilder sb) {
        if (obj == null || obj == Json.NULL) {
            sb.append("null");
        } else if (obj instanceof JsonObject) {
            JsonObject o = (JsonObject) obj;
            List<String> keys = new ArrayList<>();
            Iterator<String> it = o.keys();
            while (it.hasNext()) keys.add(it.next());
            Collections.sort(keys);
            sb.append('{');
            boolean first = true;
            for (String k : keys) {
                if (!first) sb.append(',');
                first = false;
                canonString(k, sb);
                sb.append(':');
                canonInto(o.opt(k), sb);
            }
            sb.append('}');
        } else if (obj instanceof Map) {
            Map<?, ?> m = (Map<?, ?>) obj;
            List<String> keys = new ArrayList<>();
            for (Object k : m.keySet()) keys.add(String.valueOf(k));
            Collections.sort(keys);
            sb.append('{');
            boolean first = true;
            for (String k : keys) {
                if (!first) sb.append(',');
                first = false;
                canonString(k, sb);
                sb.append(':');
                canonInto(m.get(k), sb);
            }
            sb.append('}');
        } else if (obj instanceof JsonArray) {
            JsonArray a = (JsonArray) obj;
            sb.append('[');
            for (int i = 0; i < a.length(); i++) {
                if (i > 0) sb.append(',');
                canonInto(a.opt(i), sb);
            }
            sb.append(']');
        } else if (obj instanceof Iterable) {
            sb.append('[');
            boolean first = true;
            for (Object v : (Iterable<?>) obj) {
                if (!first) sb.append(',');
                first = false;
                canonInto(v, sb);
            }
            sb.append(']');
        } else if (obj instanceof String) {
            canonString((String) obj, sb);
        } else if (obj instanceof Boolean) {
            sb.append(((Boolean) obj) ? "true" : "false");
        } else if (obj instanceof Number) {
            if (obj instanceof Double || obj instanceof Float) {
                double d = ((Number) obj).doubleValue();
                if (d == Math.rint(d) && !Double.isInfinite(d)) sb.append((long) d);
                else sb.append(d);
            } else {
                sb.append(((Number) obj).longValue());
            }
        } else {
            canonString(String.valueOf(obj), sb);
        }
    }

    private static void canonString(String s, StringBuilder sb) {
        sb.append('"');
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            switch (c) {
                case '"': sb.append("\\\""); break;
                case '\\': sb.append("\\\\"); break;
                case '\b': sb.append("\\b"); break;
                case '\f': sb.append("\\f"); break;
                case '\n': sb.append("\\n"); break;
                case '\r': sb.append("\\r"); break;
                case '\t': sb.append("\\t"); break;
                default:
                    if (c < 0x20) sb.append(String.format("\\u%04x", (int) c));
                    else sb.append(c);
            }
        }
        sb.append('"');
    }

    public static byte[] canonBytes(Object obj) {
        return utf8(canon(obj));
    }
}
