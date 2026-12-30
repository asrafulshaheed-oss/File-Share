package com.safemessenger.app;

import com.safemessenger.app.Json.JsonArray;
import com.safemessenger.app.Json.JsonObject;

import java.io.File;
import java.io.FileInputStream;
import java.io.IOException;
import java.io.RandomAccessFile;
import java.util.ArrayDeque;
import java.util.Deque;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.Map;

/** Streams one accepted outgoing batch (parallel chunk workers, resumable offsets). */
public final class OutgoingBatch {
    static final int CHUNK = 512 * 1024;

    private static final class Task {
        long tid, offset;
        int gen;
        Task(long tid, long offset, int gen) { this.tid = tid; this.offset = offset; this.gen = gen; }
    }

    final MessengerApp app;
    final JsonObject meta;
    final String bid;
    final Session session;
    final Object lock = new Object();
    final Map<Long, JsonObject> entries = new LinkedHashMap<>();
    final Map<Long, Integer> gen = new HashMap<>();
    final Deque<Task> queue = new ArrayDeque<>();
    volatile boolean stopFlag = false;
    volatile boolean finished = false;
    private long lastSave = 0;
    private long lastPublish = 0;
    private int activeWorkers = 0;

    public OutgoingBatch(MessengerApp app, JsonObject meta, Session session, Map<Long, Long> offsets) {
        this.app = app;
        this.meta = meta;
        this.bid = meta.optString("bid");
        this.session = session;
        JsonArray arr = meta.optJSONArray("entries");
        if (arr != null) {
            for (int i = 0; i < arr.length(); i++) {
                JsonObject e = arr.optJSONObject(i);
                if (e == null || !"file".equals(e.optString("type"))) continue;
                long tid = e.optLong("tid", 0);
                entries.put(tid, e);
                gen.put(tid, 0);
                if (e.optString("status").equals("done")) continue;
                long start = offsets != null && offsets.containsKey(tid) ? offsets.get(tid) : e.optLong("sent", e.optLong("done", 0));
                if (start < 0 || start > e.optLong("size", 0)) start = 0;
                queue.addLast(new Task(tid, start, 0));
            }
        }
    }

    public void start() {
        int n = Math.max(1, Math.min(3, Math.max(1, entries.size())));
        for (int i = 0; i < n; i++) {
            Thread t = new Thread(this::workerLoop, "out-" + bid.substring(0, Math.min(4, bid.length())) + "-" + i);
            t.setDaemon(true);
            t.start();
        }
    }

    public void stop() {
        synchronized (lock) {
            stopFlag = true;
            queue.clear();
            lock.notifyAll();
        }
    }

    public void requeue(long tid, long offset) {
        synchronized (lock) {
            if (stopFlag || finished || !entries.containsKey(tid)) return;
            JsonObject e = entries.get(tid);
            e.put("status", "pending");
            e.put("done", offset);
            int g = gen.getOrDefault(tid, 0) + 1;
            gen.put(tid, g);
            queue.addLast(new Task(tid, offset, g));
            meta.put("done_bytes", computeDone(meta));
            lock.notifyAll();
        }
    }

    public static long computeDone(JsonObject meta) {
        JsonArray arr = meta.optJSONArray("entries");
        long total = 0;
        long max = meta.optLong("total_size", 0);
        if (arr != null) {
            for (int i = 0; i < arr.length(); i++) {
                JsonObject e = arr.optJSONObject(i);
                if (e == null || !"file".equals(e.optString("type"))) continue;
                if ("done".equals(e.optString("status"))) total += e.optLong("size", 0);
                else total += Math.max(e.optLong("done", 0), e.optLong("sent", 0));
            }
        }
        if (max > 0 && total > max) total = max;
        return total;
    }

    private Task poll() {
        synchronized (lock) {
            while (!stopFlag && !finished && queue.isEmpty()) {
                if (session.closed) return null;
                try { lock.wait(500); } catch (InterruptedException e) { return null; }
            }
            if (stopFlag || finished || session.closed) return null;
            return queue.pollFirst();
        }
    }

    private void workerLoop() {
        try {
            while (!stopFlag && !finished && !session.closed) {
                Task t = poll();
                if (t == null) return;
                JsonObject e;
                int myGen;
                synchronized (lock) {
                    if (gen.getOrDefault(t.tid, 0) != t.gen) continue;
                    e = entries.get(t.tid);
                    if (e == null || "done".equals(e.optString("status"))) continue;
                    myGen = t.gen;
                }
                try {
                    sendFile(e, t.tid, t.offset, myGen);
                } catch (IOException ex) {
                    if (!stopFlag && !finished && !session.closed) {
                        app.failOutgoingBatch(bid, "send failed: " + ex.getMessage());
                    }
                    return;
                }
            }
        } catch (Exception ex) {
            if (!stopFlag && !finished && !session.closed) {
                app.failOutgoingBatch(bid, "send failed: " + ex.getMessage());
            }
        }
    }

    private boolean stale(long tid, int g) {
        synchronized (lock) {
            return stopFlag || finished || session.closed || gen.getOrDefault(tid, 0) != g;
        }
    }

    private void sendFile(JsonObject e, long tid, long fromOff, int g) throws IOException {
        String path = e.optString("src");
        File f = new File(path);
        if (!f.isFile()) throw new IOException("source file is missing");
        long size = e.optLong("size", 0);
        if (f.length() != size) throw new IOException("source file changed size");
        String sha = e.optString("sha256", "");
        if (sha == null || sha.isEmpty()) {
            sha = app.sha256File(f);
            synchronized (lock) {
                if (stale(tid, g)) return;
                e.put("sha256", sha);
            }
        }
        synchronized (lock) {
            if (stale(tid, g)) return;
            e.put("status", "sending");
        }
        JsonObject fb = new JsonObject();
        fb.put("t", "file_begin");
        fb.put("bid", bid);
        fb.put("tid", tid);
        fb.put("sha256", sha);
        fb.put("size", size);
        fb.put("mtime", e.optDouble("mtime", 0));
        fb.put("offset", fromOff);
        session.sendCtrl(fb);
        long offset = fromOff;
        try (FileInputStream fis = new FileInputStream(f)) {
            long skipped = 0;
            while (skipped < offset) {
                long sk = fis.skip(offset - skipped);
                if (sk <= 0) break;
                skipped += sk;
            }
            byte[] buf = new byte[CHUNK];
            while (offset < size) {
                if (stale(tid, g)) return;
                int want = (int) Math.min(CHUNK, size - offset);
                int r = fis.read(buf, 0, want);
                if (r <= 0) throw new IOException("unexpected end of source file");
                byte[] chunk = java.util.Arrays.copyOf(buf, r);
                session.sendData(tid, offset, chunk);
                offset += r;
                synchronized (lock) {
                    e.put("sent", offset);
                    e.put("done", offset);
                    meta.put("done_bytes", computeDone(meta));
                }
                long now = System.currentTimeMillis();
                if (now - lastPublish >= 250) {
                    lastPublish = now;
                    app.publishTransfer(meta, false);
                }
                if (now - lastSave >= 1000) {
                    lastSave = now;
                    app.store.saveTransfer(meta);
                }
            }
            app.publishTransfer(meta, false);
        }
    }
}
