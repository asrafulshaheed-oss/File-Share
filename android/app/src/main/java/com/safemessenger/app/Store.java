package com.safemessenger.app;

import com.safemessenger.app.Json.JsonObject;
import com.safemessenger.app.Json.JsonArray;


import java.io.File;
import java.io.FileOutputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.Iterator;
import java.util.List;

/** Persistent JSON state store (peers, addresses, messages, transfers, local files). */
public final class Store {
    public final File home;
    public final File file;
    public JsonObject data;
    public final Object lock = new Object();

    public Store(File home) throws Exception {
        this.home = home;
        if (!home.exists()) home.mkdirs();
        this.file = new File(home, "state.json");
        if (file.isFile() && file.length() > 0) {
            data = Json.parseObject(Identity.readFile(file));
        } else {
            data = new JsonObject();
        }
        if (!data.has("peers")) data.put("peers", new JsonObject());
        if (!data.has("addresses")) data.put("addresses", new JsonObject());
        if (!data.has("messages")) data.put("messages", new JsonArray());
        if (!data.has("transfers")) data.put("transfers", new JsonObject());
        if (!data.has("local_files")) data.put("local_files", new JsonObject());
    }

    public synchronized void save() {
        try {
            File tmp = new File(home, "state.json.tmp");
            try (FileOutputStream fos = new FileOutputStream(tmp)) {
                fos.write(data.toString().getBytes(StandardCharsets.UTF_8));
                fos.getFD().sync();
            }
            if (file.exists()) file.delete();
            if (!tmp.renameTo(file)) {
                try (FileOutputStream fos = new FileOutputStream(file)) {
                    fos.write(data.toString().getBytes(StandardCharsets.UTF_8));
                }
                tmp.delete();
            }
        } catch (Exception e) {
            e.printStackTrace();
        }
    }

    // ---- peers ------------------------------------------------------------
    public JsonObject getPeer(String fp) {
        JsonObject peers = data.optJSONObject("peers");
        if (peers == null || !peers.has(fp)) return null;
        return peers.optJSONObject(fp);
    }

    public List<JsonObject> listPeers() {
        List<JsonObject> out = new ArrayList<>();
        JsonObject peers = data.optJSONObject("peers");
        if (peers == null) return out;
        Iterator<String> it = peers.keys();
        while (it.hasNext()) {
            JsonObject p = peers.optJSONObject(it.next());
            if (p != null) out.add(p);
        }
        out.sort(Comparator.comparingLong(o -> o.optLong("last_seen", 0)));
        return out;
    }

    public void putPeer(JsonObject p) {
        data.getJSONObject("peers").put(p.getString("fp"), p);
        save();
    }

    public JsonObject findPeerByName(String nameOrFp) {
        if (nameOrFp == null || nameOrFp.isEmpty()) return null;
        JsonObject p = getPeer(nameOrFp);
        if (p != null) return p;
        for (JsonObject x : listPeers()) {
            String nm = x.optString("name", "");
            if (nm.equals(nameOrFp)) return x;
        }
        String low = nameOrFp.toLowerCase();
        JsonObject found = null;
        for (JsonObject x : listPeers()) {
            String nm = x.optString("name", "").toLowerCase();
            String fp = x.optString("fp", "");
            if (nm.startsWith(low) || fp.startsWith(low)) {
                if (found != null) return null;
                found = x;
            }
        }
        return found;
    }

    // ---- addresses --------------------------------------------------------
    public List<JsonObject> listAddresses() {
        List<JsonObject> out = new ArrayList<>();
        JsonObject addrs = data.optJSONObject("addresses");
        if (addrs == null) return out;
        Iterator<String> it = addrs.keys();
        while (it.hasNext()) {
            JsonObject a = addrs.optJSONObject(it.next());
            if (a != null) out.add(a);
        }
        return out;
    }

    public JsonObject getAddress(String target) {
        JsonObject addrs = data.optJSONObject("addresses");
        if (addrs == null || !addrs.has(target)) return null;
        return addrs.optJSONObject(target);
    }

    public void putAddress(JsonObject a) {
        data.getJSONObject("addresses").put(a.getString("target"), a);
        save();
    }

    public void removeAddress(String target) {
        data.getJSONObject("addresses").remove(target);
        save();
    }

    public void setAddressEnabled(String target, boolean enabled) {
        JsonObject a = getAddress(target);
        if (a != null) {
            try { a.put("enabled", enabled); } catch (Exception ignored) {}
            save();
        }
    }

    public void addressOk(String target, String fp) {
        JsonObject a = getAddress(target);
        if (a == null) {
            a = new JsonObject();
            try {
                a.put("target", target);
                a.put("fp", fp);
                a.put("enabled", true);
                a.put("auto", false);
                a.put("last_ok", System.currentTimeMillis() / 1000.0);
                a.put("fail_count", 0);
            } catch (Exception ignored) {}
        } else {
            try {
                a.put("fp", fp);
                a.put("last_ok", System.currentTimeMillis() / 1000.0);
                a.put("fail_count", 0);
            } catch (Exception ignored) {}
        }
        putAddress(a);
    }

    public void addressFail(String target) {
        JsonObject a = getAddress(target);
        if (a == null) return;
        try { a.put("fail_count", a.optInt("fail_count", 0) + 1); } catch (Exception ignored) {}
        save();
    }

    // ---- messages ---------------------------------------------------------
    public List<JsonObject> allMessages() {
        List<JsonObject> out = new ArrayList<>();
        JsonArray arr = data.optJSONArray("messages");
        if (arr == null) return out;
        for (int i = 0; i < arr.length(); i++) {
            JsonObject m = arr.optJSONObject(i);
            if (m != null) out.add(m);
        }
        return out;
    }

    public JsonObject getMessage(String id) {
        if (id == null) return null;
        for (JsonObject m : allMessages()) {
            if (id.equals(m.optString("id"))) return m;
        }
        return null;
    }

    public JsonObject addMessage(JsonObject msg) {
        synchronized (lock) {
            data.getJSONArray("messages").put(msg);
            save();
        }
        return msg;
    }

    public void updateMessage(JsonObject msg) {
        synchronized (lock) {
            JsonArray arr = data.getJSONArray("messages");
            for (int i = 0; i < arr.length(); i++) {
                JsonObject m = arr.optJSONObject(i);
                if (m != null && msg.optString("id").equals(m.optString("id"))) {
                    arr.set(i, msg);
                    break;
                }
            }
            save();
        }
    }

    public List<JsonObject> listMessages(String fp, Double beforeTs, int limit) {
        List<JsonObject> out = new ArrayList<>();
        for (JsonObject m : allMessages()) {
            if (!fp.equals(m.optString("peer"))) continue;
            if (beforeTs != null && m.optDouble("ts", 0) >= beforeTs) continue;
            out.add(m);
        }
        out.sort((a, b) -> Double.compare(a.optDouble("ts", 0), b.optDouble("ts", 0)));
        if (out.size() > limit) out = out.subList(out.size() - limit, out.size());
        return new ArrayList<>(out);
    }

    public int unreadCount(String fp) {
        int n = 0;
        for (JsonObject m : allMessages()) {
            if (fp.equals(m.optString("peer")) && "in".equals(m.optString("dir"))
                    && !m.optBoolean("read", false) && !"call".equals(m.optString("kind"))) n++;
        }
        return n;
    }

    public List<String> markReadIncoming(String fp) {
        List<String> ids = new ArrayList<>();
        JsonArray arr = data.optJSONArray("messages");
        for (int i = 0; i < arr.length(); i++) {
            JsonObject m = arr.optJSONObject(i);
            if (m != null && fp.equals(m.optString("peer")) && "in".equals(m.optString("dir"))
                    && !m.optBoolean("read", false)) {
                try { m.put("read", true); } catch (Exception ignored) {}
                ids.add(m.optString("id"));
            }
        }
        if (!ids.isEmpty()) save();
        return ids;
    }

    // ---- transfers --------------------------------------------------------
    public JsonObject getTransfer(String bid) {
        JsonObject t = data.optJSONObject("transfers");
        if (t == null || !t.has(bid)) return null;
        return t.optJSONObject(bid);
    }

    public void saveTransfer(JsonObject meta) {
        String bid = meta.optString("bid");
        if (bid.isEmpty()) return;
        data.getJSONObject("transfers").put(bid, meta);
        save();
    }

    public void deleteTransfer(String bid) {
        data.getJSONObject("transfers").remove(bid);
        save();
    }

    public List<JsonObject> listTransfers(String fp, boolean activeOnly) {
        List<JsonObject> out = new ArrayList<>();
        JsonObject ts = data.optJSONObject("transfers");
        if (ts == null) return out;
        Iterator<String> it = ts.keys();
        while (it.hasNext()) {
            JsonObject m = ts.optJSONObject(it.next());
            if (m == null) continue;
            if (fp != null && !fp.equals(m.optString("fp"))) continue;
            String st = m.optString("status");
            if (activeOnly && (st.equals("done") || st.equals("declined") || st.equals("cancelled") || st.equals("failed"))) continue;
            out.add(m);
        }
        out.sort(Comparator.comparingDouble(o -> o.optDouble("created", 0)));
        return out;
    }

    // ---- local files ------------------------------------------------------
    public JsonObject registerLocalFile(File path, String name, long size, String mime) {
        String fid = Crypto.hex(Crypto.randomBytes(8));
        JsonObject lf = new JsonObject();
        try {
            lf.put("id", fid);
            lf.put("path", path.getAbsolutePath());
            lf.put("name", name);
            lf.put("size", size);
            lf.put("mime", mime == null ? "" : mime);
            lf.put("ts", System.currentTimeMillis() / 1000.0);
            data.getJSONObject("local_files").put(fid, lf);
            save();
        } catch (Exception ignored) {}
        return lf;
    }

    public JsonObject getLocalFile(String fid) {
        JsonObject lfs = data.optJSONObject("local_files");
        if (lfs == null || !lfs.has(fid)) return null;
        return lfs.optJSONObject(fid);
    }
}
