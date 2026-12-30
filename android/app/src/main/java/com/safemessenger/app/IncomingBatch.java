package com.safemessenger.app;

import com.safemessenger.app.Json.JsonArray;
import com.safemessenger.app.Json.JsonObject;

import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.RandomAccessFile;
import java.nio.file.Files;
import java.nio.file.StandardCopyOption;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.Map;

/** Receives, SHA-256 verifies and commits files of one accepted incoming batch. */
public final class IncomingBatch {
    static final class Part {
        RandomAccessFile raf;
        long pos;
    }

    final MessengerApp app;
    final JsonObject meta;
    final String bid;
    final File dir;
    final File rootDir;
    final Object lock = new Object();
    final Map<Long, JsonObject> byTid = new LinkedHashMap<>();
    final Map<Long, Part> files = new HashMap<>();
    final Map<Long, Long> lastNeed = new HashMap<>();
    final Map<Long, Long> lastProg = new HashMap<>();
    volatile boolean finished = false;
    volatile boolean failed = false;
    private long lastSave = 0, lastPublish = 0;

    public IncomingBatch(MessengerApp app, JsonObject meta) throws IOException {
        this.app = app;
        this.meta = meta;
        this.bid = meta.optString("bid");
        this.dir = new File(app.partialsDir, bid);
        if (!dir.exists() && !dir.mkdirs()) throw new IOException("cannot create partial dir");
        String kind = meta.optString("kind");
        if ("folder".equals(kind)) {
            String rel = meta.optString("final_root_rel", "");
            if (rel.isEmpty()) {
                File root = app.uniquePath(app.downloadDir, MessengerApp.safeComponent(meta.optString("name", "Folder")));
                if (!root.exists() && !root.mkdirs()) throw new IOException("cannot create folder");
                rel = root.getName();
                meta.put("final_root_rel", rel);
            }
            this.rootDir = new File(app.downloadDir, rel);
            if (!rootDir.exists()) rootDir.mkdirs();
        } else if ("voice".equals(kind)) {
            this.rootDir = app.voiceDir;
        } else {
            this.rootDir = app.downloadDir;
        }
        JsonArray arr = meta.optJSONArray("entries");
        if (arr != null) {
            for (int i = 0; i < arr.length(); i++) {
                JsonObject e = arr.optJSONObject(i);
                if (e == null) continue;
                if ("file".equals(e.optString("type"))) {
                    long tid = e.optLong("tid", 0);
                    byTid.put(tid, e);
                    if (!"done".equals(e.optString("status"))) e.put("status", "pending");
                    if (!e.has("done")) e.put("done", 0L);
                } else if ("dir".equals(e.optString("type")) && "folder".equals(kind)) {
                    try {
                        File d = MessengerApp.safeJoin(rootDir, e.optString("rel"));
                        d.mkdirs();
                    } catch (Exception ignored) {}
                }
            }
        }
    }

    public File partialPath(long tid) {
        return new File(dir, tid + ".part");
    }

    private long sumDone() {
        long total = 0;
        for (JsonObject e : byTid.values()) {
            if ("done".equals(e.optString("status"))) total += e.optLong("size", 0);
            else total += Math.min(e.optLong("done", 0), e.optLong("size", 0));
        }
        long max = meta.optLong("total_size", 0);
        return max > 0 ? Math.min(total, max) : total;
    }

    private boolean sendCtrl(JsonObject o) {
        return app.sendCtrlToPeer(meta.optString("fp"), o);
    }

    private void sendProg(long tid, long done) {
        JsonObject p = new JsonObject();
        p.put("t", "prog");
        p.put("bid", bid);
        p.put("tid", tid);
        p.put("done", done);
        sendCtrl(p);
    }

    public void receiveData(long tid, long offset, byte[] chunk) {
        synchronized (lock) {
            if (finished || failed) return;
            JsonObject e = byTid.get(tid);
            if (e == null) return;
            String st = e.optString("status");
            if ("done".equals(st) || "verifying".equals(st) || "failed".equals(st)) return;
            long size = e.optLong("size", 0);
            Part p = files.get(tid);
            if (p == null) {
                File path = partialPath(tid);
                try {
                    RandomAccessFile raf;
                    long pos;
                    if (offset == 0) {
                        raf = new RandomAccessFile(path, "rw");
                        raf.setLength(0);
                        pos = 0;
                    } else if (path.isFile()) {
                        raf = new RandomAccessFile(path, "rw");
                        pos = raf.length();
                    } else {
                        raf = new RandomAccessFile(path, "rw");
                        pos = 0;
                    }
                    if (pos > size || (pos > offset && offset == 0)) {
                        raf.setLength(0);
                        pos = 0;
                    }
                    p = new Part();
                    p.raf = raf;
                    p.pos = pos;
                    files.put(tid, p);
                } catch (IOException ex) {
                    app.failIncomingBatch(this, "could not open partial: " + ex.getMessage());
                    return;
                }
            }
            long pos = p.pos;
            if (offset > pos) {
                long now = System.currentTimeMillis();
                Long last = lastNeed.get(tid);
                if (last == null || now - last > 500) {
                    lastNeed.put(tid, now);
                    JsonObject n = new JsonObject();
                    n.put("t", "need");
                    n.put("bid", bid);
                    n.put("tid", tid);
                    n.put("offset", pos);
                    sendCtrl(n);
                }
                return;
            }
            if (offset < pos) {
                long skip = pos - offset;
                if (skip >= chunk.length) return;
                byte[] sliced = new byte[(int) (chunk.length - skip)];
                System.arraycopy(chunk, (int) skip, sliced, 0, sliced.length);
                chunk = sliced;
                offset = pos;
            }
            long newpos = pos + chunk.length;
            if (newpos > size) {
                try { p.raf.close(); } catch (Exception ignored) {}
                files.remove(tid);
                app.failIncomingBatch(this, "received more data than announced");
                return;
            }
            try {
                p.raf.seek(pos);
                p.raf.write(chunk);
            } catch (IOException ex) {
                app.failIncomingBatch(this, "disk write failed: " + ex.getMessage());
                return;
            }
            p.pos = newpos;
            e.put("done", newpos);
            meta.put("done_bytes", sumDone());
            long now = System.currentTimeMillis();
            if (newpos == size) {
                try { p.raf.close(); } catch (Exception ignored) {}
                files.remove(tid);
                e.put("status", "verifying");
                sendProg(tid, newpos);
                app.store.saveTransfer(meta);
                app.publishTransfer(meta, true);
                final long ftid = tid;
                Thread vt = new Thread(() -> verifyAndFinalize(ftid), "sm-verify");
                vt.setDaemon(true);
                vt.start();
            } else {
                Long lp = lastProg.get(tid);
                if (lp == null || now - lp >= 250) {
                    lastProg.put(tid, now);
                    sendProg(tid, newpos);
                }
                if (now - lastPublish >= 350) {
                    lastPublish = now;
                    app.publishTransfer(meta, false);
                }
                if (now - lastSave >= 1000) {
                    lastSave = now;
                    app.store.saveTransfer(meta);
                }
            }
        }
    }

    private File destinationFor(JsonObject e) throws Exception {
        String kind = meta.optString("kind");
        if ("folder".equals(kind)) {
            File dest = MessengerApp.safeJoin(rootDir, e.optString("rel"));
            if (dest.exists()) dest = app.uniquePath(dest.getParentFile(), dest.getName());
            return dest;
        }
        if ("voice".equals(kind)) {
            String nm = meta.optString("name", e.optString("rel", "voice"));
            return app.uniquePath(app.voiceDir, MessengerApp.safeComponent(new File(nm).getName()));
        }
        String rel = e.optString("rel", "file");
        return app.uniquePath(app.downloadDir, MessengerApp.safeComponent(new File(rel).getName()));
    }

    private void verifyAndFinalize(long tid) {
        JsonObject e;
        synchronized (lock) { e = byTid.get(tid); }
        if (e == null) return;
        try {
            File part = partialPath(tid);
            long size = e.optLong("size", 0);
            if (!part.isFile() || part.length() != size) {
                restartEntry(tid, "size mismatch");
                return;
            }
            String sha = app.sha256File(part);
            String expected = e.optString("sha256", "");
            if (expected == null || expected.isEmpty() || !sha.equals(expected)) {
                restartEntry(tid, "checksum mismatch");
                return;
            }
            File dest = destinationFor(e);
            File parent = dest.getParentFile();
            if (parent != null) parent.mkdirs();
            try {
                Files.move(part.toPath(), dest.toPath(), StandardCopyOption.REPLACE_EXISTING);
            } catch (Exception ex) {
                copyFile(part, dest);
                part.delete();
            }
            try { dest.setLastModified((long) (e.optDouble("mtime", 0) * 1000)); } catch (Exception ignored) {}
            String mime = MessengerApp.guessMime(dest.getName());
            JsonObject local = app.store.registerLocalFile(dest, dest.getName(), dest.length(), mime);
            String savedTo;
            try {
                String root = app.downloadDir.getCanonicalPath();
                String dpath = dest.getCanonicalPath();
                savedTo = dpath.startsWith(root + File.separator) ? dpath.substring(root.length() + 1) : dest.getName();
            } catch (Exception ex) { savedTo = dest.getName(); }
            boolean allDone;
            synchronized (lock) {
                if (finished || failed) return;
                e.put("status", "done");
                e.put("done", size);
                e.put("sha256_actual", sha);
                e.put("file_id", local.optString("id"));
                e.put("saved_to", savedTo);
                e.put("final_name", dest.getName());
                meta.put("done_bytes", sumDone());
                allDone = allEntriesDone();
                app.store.saveTransfer(meta);
                app.publishTransfer(meta, true);
            }
            JsonObject ok = new JsonObject();
            ok.put("t", "file_done");
            ok.put("bid", bid);
            ok.put("tid", tid);
            ok.put("ok", true);
            sendCtrl(ok);
            app.incomingFileDone(this, e);
            if (allDone) app.finishIncomingBatch(this);
        } catch (Exception ex) {
            app.failIncomingBatch(this, "could not save file: " + ex.getMessage());
        }
    }

    private boolean allEntriesDone() {
        for (JsonObject e : byTid.values()) {
            if (!"done".equals(e.optString("status"))) return false;
        }
        return true;
    }

    public boolean allFilesDone() {
        synchronized (lock) { return allEntriesDone(); }
    }

    private void restartEntry(long tid, String reason) {
        synchronized (lock) {
            if (finished || failed) return;
            JsonObject e = byTid.get(tid);
            if (e == null) return;
            Part p = files.remove(tid);
            if (p != null) { try { p.raf.close(); } catch (Exception ignored) {} }
            File part = partialPath(tid);
            if (part.exists()) part.delete();
            e.put("status", "pending");
            e.put("done", 0);
            e.remove("file_id");
            e.remove("saved_to");
            e.remove("final_name");
            meta.put("done_bytes", sumDone());
            app.store.saveTransfer(meta);
            app.publishTransfer(meta, true);
        }
        JsonObject r = new JsonObject();
        r.put("t", "file_restart");
        r.put("bid", bid);
        r.put("tid", tid);
        r.put("reason", reason);
        sendCtrl(r);
    }

    public void receiveFileBegin(JsonObject obj) {
        long tid = obj.optLong("tid", -1);
        long size = obj.optLong("size", -1);
        long offset = obj.optLong("offset", 0);
        String sha = obj.optString("sha256", "");
        boolean zero = false;
        synchronized (lock) {
            if (finished || failed) return;
            JsonObject e = byTid.get(tid);
            if (e == null) return;
            if ("done".equals(e.optString("status"))) {
                JsonObject d = new JsonObject();
                d.put("t", "file_done"); d.put("bid", bid); d.put("tid", tid); d.put("ok", true);
                sendCtrl(d);
                return;
            }
            if (size != e.optLong("size", 0) || !sha.matches("^[0-9a-f]{64}$")) {
                app.failIncomingBatch(this, "file metadata mismatch");
                return;
            }
            e.put("sha256", sha);
            if (obj.optDouble("mtime", 0) > 0) e.put("mtime", obj.optDouble("mtime", 0));
            Part p = files.get(tid);
            File pf = partialPath(tid);
            long actual = p != null ? p.pos : (pf.isFile() ? pf.length() : 0);
            if (offset != actual) {
                if (p != null) { try { p.raf.close(); } catch (Exception ignored) {} files.remove(tid); }
                JsonObject n = new JsonObject();
                n.put("t", "need"); n.put("bid", bid); n.put("tid", tid); n.put("offset", actual);
                sendCtrl(n);
                return;
            }
            if (size == 0) {
                try {
                    if (pf.exists()) pf.delete();
                    if (!pf.createNewFile()) { /* existing ok */ }
                } catch (IOException ex) {
                    app.failIncomingBatch(this, "could not create empty file: " + ex.getMessage());
                    return;
                }
                e.put("status", "verifying");
                sendProg(tid, 0);
                app.store.saveTransfer(meta);
                app.publishTransfer(meta, true);
                zero = true;
            } else if (offset == 0) {
                if (p != null) { try { p.raf.close(); } catch (Exception ignored) {} files.remove(tid); }
                if (pf.exists()) pf.delete();
                e.put("done", 0);
                e.put("status", "pending");
                meta.put("done_bytes", sumDone());
            } else if (p == null) {
                try {
                    RandomAccessFile raf = new RandomAccessFile(pf, "rw");
                    Part np = new Part();
                    np.raf = raf;
                    np.pos = actual;
                    files.put(tid, np);
                } catch (IOException ignored) { return; }
            }
            app.store.saveTransfer(meta);
            app.publishTransfer(meta, true);
        }
        if (zero) {
            Thread vt = new Thread(() -> verifyAndFinalize(tid), "sm-verify");
            vt.setDaemon(true);
            vt.start();
        }
    }

    public void closeFiles() {
        synchronized (lock) {
            for (Part p : files.values()) {
                try { p.raf.close(); } catch (Exception ignored) {}
            }
            files.clear();
        }
    }

    private static void copyFile(File src, File dst) throws IOException {
        try (FileInputStream in = new FileInputStream(src); FileOutputStream out = new FileOutputStream(dst)) {
            byte[] buf = new byte[256 * 1024];
            int r;
            while ((r = in.read(buf)) > 0) out.write(buf, 0, r);
        }
    }
}
