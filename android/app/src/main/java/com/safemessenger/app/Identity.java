package com.safemessenger.app;

import com.safemessenger.app.Json.JsonObject;
import com.safemessenger.app.Json.JsonArray;


import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;

/** Same identity.json format as safe-mesenger.py so keys/bundles are interchangeable. */
public final class Identity {
    public static final int MAX_NAME = 120;

    public final File home;
    public final File path;
    public byte[] edSeed;
    public byte[] xPriv;
    public byte[] kemSeed;
    public byte[] idPub;
    public byte[] xPub;
    public byte[] kemEk;
    public Crypto.KemKeyPair kemKeyPair;
    public byte[] bundle;
    public String fp;
    public String name;
    public String instanceId;
    private JsonObject data;

    public Identity(File home, String nameHint) throws Exception {
        this.home = home;
        this.path = new File(home, "identity.json");
        if (!home.exists()) home.mkdirs();
        JsonObject d = null;
        if (path.isFile()) {
            String raw = readFile(path);
            d = Json.parseObject(raw);
        }
        boolean created = false;
        if (d == null) {
            created = true;
            d = new JsonObject();
            d.put("v", 1);
            d.put("ed_seed", Crypto.b64e(Crypto.randomBytes(32)));
            d.put("x_priv", Crypto.b64e(Crypto.randomBytes(32)));
            d.put("kem_seed", Crypto.b64e(Crypto.randomBytes(64)));
            String nm = (nameHint == null ? "" : nameHint.trim());
            if (nm.isEmpty()) nm = "android";
            if (nm.length() > MAX_NAME) nm = nm.substring(0, MAX_NAME);
            d.put("name", nm);
            d.put("instance_id", Crypto.hex(Crypto.randomBytes(16)));
            d.put("created", System.currentTimeMillis() / 1000.0);
        }
        this.edSeed = Crypto.b64d(d.getString("ed_seed"));
        this.xPriv = Crypto.b64d(d.getString("x_priv"));
        this.kemSeed = Crypto.b64d(d.getString("kem_seed"));
        if (edSeed.length != 32 || xPriv.length != 32 || kemSeed.length != 64) {
            throw new IllegalStateException("invalid identity key sizes");
        }
        this.idPub = Crypto.ed25519Public(edSeed);
        this.xPub = Crypto.x25519Public(xPriv);
        this.kemKeyPair = Crypto.kemKeyDerive(kemSeed);
        this.kemEk = kemKeyPair.ek;
        this.bundle = Crypto.concat(idPub, xPub, kemEk);
        this.fp = Crypto.hex(Crypto.sha256(Crypto.concat(Crypto.utf8("SM-ID-v1"), bundle))).substring(0, 32);
        this.name = d.optString("name", "android");
        if (nameHint != null && !nameHint.trim().isEmpty() && !nameHint.trim().equals(name)) {
            name = nameHint.trim();
            if (name.length() > MAX_NAME) name = name.substring(0, MAX_NAME);
            d.put("name", name);
        }
        this.instanceId = d.optString("instance_id", "");
        if (instanceId.isEmpty()) {
            instanceId = Crypto.hex(Crypto.randomBytes(16));
            d.put("instance_id", instanceId);
        }
        this.data = d;
        if (created || !path.isFile()) save();
    }

    public void setName(String newName) throws Exception {
        String nm = newName == null ? "" : newName.trim();
        if (nm.isEmpty()) throw new IllegalArgumentException("name cannot be empty");
        if (nm.length() > MAX_NAME) nm = nm.substring(0, MAX_NAME);
        this.name = nm;
        data.put("name", nm);
        save();
    }

    public synchronized void save() throws Exception {
        if (!home.exists()) home.mkdirs();
        File tmp = new File(home, "identity.json.tmp");
        try (FileOutputStream fos = new FileOutputStream(tmp)) {
            fos.write(data.toString(1).getBytes(StandardCharsets.UTF_8));
            fos.getFD().sync();
        }
        if (path.exists()) path.delete();
        if (!tmp.renameTo(path)) {
            try (FileOutputStream fos = new FileOutputStream(path)) {
                fos.write(data.toString(1).getBytes(StandardCharsets.UTF_8));
            }
            tmp.delete();
        }
        path.setReadable(false, false);
        path.setReadable(true, true);
        path.setWritable(false, false);
        path.setWritable(true, true);
    }

    public JsonObject publicInfo() {
        JsonObject o = new JsonObject();
        o.put("fp", fp);
        o.put("name", name);
        o.put("id", Crypto.b64e(idPub));
        o.put("x", Crypto.b64e(xPub));
        o.put("kem_sha256", Crypto.hex(Crypto.sha256(kemEk)).substring(0, 16));
        o.put("instance_id", instanceId);
        return o;
    }

    public static String readFile(File f) throws Exception {
        FileInputStream in = new FileInputStream(f);
        try {
            byte[] b = new byte[(int) f.length()];
            int off = 0;
            while (off < b.length) {
                int r = in.read(b, off, b.length - off);
                if (r < 0) break;
                off += r;
            }
            return new String(b, 0, off, StandardCharsets.UTF_8);
        } finally {
            in.close();
        }
    }

    /** Returns {safety_text, digest_hex} exactly like safe-mesenger.py compute_safety_number. */
    public static String[] computeSafetyNumber(byte[] bundleA, byte[] bundleB) {
        String a = canonBundle(bundleA);
        String b = canonBundle(bundleB);
        List<String> parts = new ArrayList<>();
        parts.add(a);
        parts.add(b);
        Collections.sort(parts);
        byte[] digest = Crypto.sha512(Crypto.concat(Crypto.utf8("SM-SAFETY-NUMBER-v1"),
                Crypto.utf8(parts.get(0)), Crypto.utf8("\n"), Crypto.utf8(parts.get(1))));
        StringBuilder s = new StringBuilder();
        for (int i = 0; i < 12; i++) {
            if (i == 6) s.append('\n'); else if (i > 0) s.append(' ');
            long v = ((digest[i * 4] & 0xffL) << 24) | ((digest[i * 4 + 1] & 0xffL) << 16)
                    | ((digest[i * 4 + 2] & 0xffL) << 8) | (digest[i * 4 + 3] & 0xffL);
            s.append(String.format("%05d", v % 100000));
        }
        return new String[]{s.toString(), Crypto.hex(digest)};
    }

    private static String canonBundle(byte[] bundle) {
        JsonObject o = new JsonObject();
        try {
            o.put("id", Crypto.b64e(Arrays.copyOfRange(bundle, 0, 32)));
            o.put("x", Crypto.b64e(Arrays.copyOfRange(bundle, 32, 64)));
            o.put("kem", Crypto.b64e(Arrays.copyOfRange(bundle, 64, bundle.length)));
        } catch (Exception e) {
            throw new RuntimeException(e);
        }
        return Crypto.canon(o);
    }
}
