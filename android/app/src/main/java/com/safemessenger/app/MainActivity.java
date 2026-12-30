package com.safemessenger.app;

import android.Manifest;
import android.app.Activity;
import android.content.ContentValues;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.graphics.Color;
import android.net.Uri;
import android.os.Build;
import android.os.Bundle;
import android.os.Environment;
import android.provider.MediaStore;
import android.util.Log;
import android.view.View;
import android.view.ViewGroup;
import android.webkit.ConsoleMessage;
import android.webkit.DownloadListener;
import android.webkit.PermissionRequest;
import android.webkit.ValueCallback;
import android.webkit.WebChromeClient;
import android.webkit.WebResourceRequest;
import android.webkit.WebSettings;
import android.webkit.WebView;
import android.webkit.WebViewClient;
import android.widget.FrameLayout;
import android.widget.Toast;

import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.InputStream;
import java.io.OutputStream;
import java.util.ArrayList;
import java.util.List;

/** Dedicated native SafeMessenger Android app: Java protocol core + embedded web UI in WebView. */
public class MainActivity extends Activity {
    private static final String TAG = "SafeMessenger";
    private static final int REQ_PICK = 1001;
    private static final int REQ_PERM = 1002;
    private static final int GUI_PORT = 4455;

    private static MessengerApp core;
    private static LocalHttpServer server;

    private WebView webView;
    private ValueCallback<Uri[]> filePathCallback;
    private boolean coreStarting = false;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        getWindow().setStatusBarColor(Color.rgb(8, 13, 24));
        getWindow().setNavigationBarColor(Color.rgb(8, 13, 24));
        requestRuntimePermissions();

        FrameLayout root = new FrameLayout(this);
        root.setBackgroundColor(Color.rgb(8, 13, 24));
        webView = new WebView(this);
        webView.setBackgroundColor(Color.rgb(8, 13, 24));
        root.addView(webView, new FrameLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT));
        setContentView(root);

        configureWebView();

        if (server != null && core != null && core.running) {
            loadGui(server.entryUrl());
        } else if (!coreStarting) {
            coreStarting = true;
            new Thread(this::startCore, "sm-start").start();
        }
    }

    private void requestRuntimePermissions() {
        List<String> need = new ArrayList<>();
        if (checkSelfPermission(Manifest.permission.RECORD_AUDIO) != PackageManager.PERMISSION_GRANTED) need.add(Manifest.permission.RECORD_AUDIO);
        if (checkSelfPermission(Manifest.permission.CAMERA) != PackageManager.PERMISSION_GRANTED) need.add(Manifest.permission.CAMERA);
        if (!need.isEmpty()) requestPermissions(need.toArray(new String[0]), REQ_PERM);
    }

    private void configureWebView() {
        WebSettings s = webView.getSettings();
        s.setJavaScriptEnabled(true);
        s.setDomStorageEnabled(true);
        s.setDatabaseEnabled(true);
        s.setMediaPlaybackRequiresUserGesture(false);
        s.setAllowFileAccess(true);
        s.setAllowContentAccess(true);
        s.setJavaScriptCanOpenWindowsAutomatically(true);
        s.setSupportMultipleWindows(false);
        s.setLoadWithOverviewMode(true);
        s.setUseWideViewPort(true);
        s.setBuiltInZoomControls(false);
        s.setMixedContentMode(WebSettings.MIXED_CONTENT_ALWAYS_ALLOW);
        s.setUserAgentString(s.getUserAgentString() + " SafeMessengerAndroid/1.0");
        WebView.setWebContentsDebuggingEnabled(true);

        webView.setWebChromeClient(new WebChromeClient() {
            @Override
            public void onPermissionRequest(final PermissionRequest request) {
                requestRuntimePermissions();
                runOnUiThread(() -> {
                    try {
                        if (request != null) request.grant(request.getResources());
                    } catch (Exception e) {
                        Log.w(TAG, "permission grant failed", e);
                    }
                });
            }

            @Override
            public boolean onShowFileChooser(WebView view, ValueCallback<Uri[]> callback, FileChooserParams params) {
                if (filePathCallback != null) {
                    filePathCallback.onReceiveValue(null);
                    filePathCallback = null;
                }
                filePathCallback = callback;
                try {
                    Intent intent = new Intent(Intent.ACTION_OPEN_DOCUMENT);
                    intent.addCategory(Intent.CATEGORY_OPENABLE);
                    intent.setType("*/*");
                    intent.putExtra(Intent.EXTRA_ALLOW_MULTIPLE, true);
                    startActivityForResult(Intent.createChooser(intent, "Choose file"), REQ_PICK);
                    return true;
                } catch (Exception e) {
                    filePathCallback = null;
                    return false;
                }
            }

            @Override
            public boolean onConsoleMessage(ConsoleMessage cm) {
                Log.i(TAG, "WEB_CONSOLE " + cm.message() + " @" + cm.lineNumber());
                return true;
            }
        });

        webView.setWebViewClient(new WebViewClient() {
            @Override
            public boolean shouldOverrideUrlLoading(WebView view, WebResourceRequest request) {
                return handleUrl(request.getUrl().toString());
            }

            @Override
            @SuppressWarnings("deprecation")
            public boolean shouldOverrideUrlLoading(WebView view, String url) {
                return handleUrl(url);
            }
        });

        webView.setDownloadListener(new DownloadListener() {
            @Override
            public void onDownloadStart(String url, String userAgent, String contentDisposition, String mimetype, long contentLength) {
                if (url != null && url.contains("/media/")) saveMediaUrl(url);
            }
        });
    }

    private boolean handleUrl(String url) {
        if (url == null) return false;
        if (url.contains("/media/")) {
            saveMediaUrl(url);
            return true;
        }
        if (server != null && (url.startsWith(server.entryUrl()) || url.startsWith("http://127.0.0.1:" + server.port + "/"))) return false;
        try {
            startActivity(new Intent(Intent.ACTION_VIEW, Uri.parse(url)));
        } catch (Exception ignored) {}
        return true;
    }

    private void startCore() {
        try {
            File base = getExternalFilesDir(null);
            if (base == null) base = getFilesDir();
            File home = new File(base, "sm-home");
            if (!home.exists()) home.mkdirs();
            String html = readAsset("gui.html");
            core = new MessengerApp(home, 4444, "Android Phone");
            core.start();
            server = new LocalHttpServer(core, html, GUI_PORT);
            server.start();
            String url = server.entryUrl();
            Log.i(TAG, "GUI_URL=" + url);
            Log.i(TAG, "PEER_FP=" + core.identity.fp + " LISTEN_PORT=" + core.listenPort + " HOME=" + home.getAbsolutePath());
            runOnUiThread(() -> loadGui(url));
        } catch (Throwable t) {
            Log.e(TAG, "core start failed", t);
            runOnUiThread(() -> {
                Toast.makeText(this, "SafeMessenger failed to start: " + t, Toast.LENGTH_LONG).show();
                finish();
            });
        }
    }

    private String readAsset(String name) throws Exception {
        try (InputStream in = getAssets().open(name)) {
            java.io.ByteArrayOutputStream b = new java.io.ByteArrayOutputStream();
            byte[] buf = new byte[32768];
            int r;
            while ((r = in.read(buf)) > 0) b.write(buf, 0, r);
            return new String(b.toByteArray(), "UTF-8");
        }
    }

    private void loadGui(String url) {
        if (webView == null) return;
        webView.loadUrl(url);
        Log.i(TAG, "WebView loading " + url);
    }

    @Override
    protected void onActivityResult(int requestCode, int resultCode, Intent data) {
        super.onActivityResult(requestCode, resultCode, data);
        if (requestCode == REQ_PICK) {
            Uri[] result = null;
            if (resultCode == RESULT_OK && data != null) {
                if (data.getClipData() != null) {
                    int count = data.getClipData().getItemCount();
                    List<Uri> list = new ArrayList<>();
                    for (int i = 0; i < count; i++) list.add(data.getClipData().getItemAt(i).getUri());
                    result = list.toArray(new Uri[0]);
                } else if (data.getData() != null) {
                    result = new Uri[]{data.getData()};
                }
            }
            if (filePathCallback != null) {
                filePathCallback.onReceiveValue(result);
                filePathCallback = null;
            }
        }
    }

    @Override
    public void onRequestPermissionsResult(int requestCode, String[] permissions, int[] grantResults) {
        super.onRequestPermissionsResult(requestCode, permissions, grantResults);
    }

    @Override
    public void onBackPressed() {
        if (webView != null && webView.canGoBack()) webView.goBack();
        else moveTaskToBack(true);
    }

    @Override
    protected void onDestroy() {
        super.onDestroy();
        if (isFinishing()) {
            try { if (server != null) server.stop(); } catch (Exception ignored) {}
            try { if (core != null) core.stop(); } catch (Exception ignored) {}
            server = null;
            core = null;
        }
    }

    /** Saves a received file/voice message to public Downloads/SafeMessenger via MediaStore. */
    private void saveMediaUrl(String url) {
        try {
            int idx = url.indexOf("/media/");
            String fid = url.substring(idx + "/media/".length());
            int q = fid.indexOf('?');
            if (q >= 0) fid = fid.substring(0, q);
            final String ffid = fid;
            new Thread(() -> {
                try {
                    Json.JsonObject lf = core != null ? core.getLocalFile(ffid) : null;
                    if (lf == null) throw new Exception("file not found");
                    File src = new File(lf.optString("path"));
                    if (!src.isFile()) throw new Exception("file is no longer available");
                    String name = lf.optString("name", src.getName());
                    String mime = MessengerApp.guessMime(name);
                    String savedPath;
                    if (Build.VERSION.SDK_INT >= 29) {
                        ContentValues v = new ContentValues();
                        v.put(MediaStore.Downloads.DISPLAY_NAME, name);
                        v.put(MediaStore.Downloads.MIME_TYPE, mime);
                        v.put(MediaStore.Downloads.RELATIVE_PATH, Environment.DIRECTORY_DOWNLOADS + "/SafeMessenger");
                        v.put(MediaStore.Downloads.IS_PENDING, 1);
                        Uri uri = getContentResolver().insert(MediaStore.Downloads.EXTERNAL_CONTENT_URI, v);
                        if (uri == null) throw new Exception("could not create download");
                        try (InputStream in = new FileInputStream(src); OutputStream out = getContentResolver().openOutputStream(uri)) {
                            byte[] buf = new byte[262144];
                            int r;
                            while ((r = in.read(buf)) > 0) out.write(buf, 0, r);
                        }
                        v.clear();
                        v.put(MediaStore.Downloads.IS_PENDING, 0);
                        getContentResolver().update(uri, v, null, null);
                        savedPath = "Downloads/SafeMessenger/" + name;
                    } else {
                        File dir = new File(Environment.getExternalStoragePublicDirectory(Environment.DIRECTORY_DOWNLOADS), "SafeMessenger");
                        if (!dir.exists()) dir.mkdirs();
                        File dst = new File(dir, name);
                        try (InputStream in = new FileInputStream(src); OutputStream out = new FileOutputStream(dst)) {
                            byte[] buf = new byte[262144];
                            int r;
                            while ((r = in.read(buf)) > 0) out.write(buf, 0, r);
                        }
                        savedPath = dst.getAbsolutePath();
                    }
                    final String sp = savedPath;
                    runOnUiThread(() -> Toast.makeText(this, "Saved to " + sp, Toast.LENGTH_LONG).show());
                } catch (Exception e) {
                    Log.e(TAG, "save failed", e);
                    runOnUiThread(() -> Toast.makeText(this, "Could not save: " + e.getMessage(), Toast.LENGTH_LONG).show());
                }
            }, "sm-save").start();
        } catch (Exception e) {
            Log.e(TAG, "save media parse failed", e);
        }
    }
}
