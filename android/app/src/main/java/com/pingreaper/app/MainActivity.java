package com.pingreaper.app;

import android.Manifest;
import android.annotation.SuppressLint;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Context;
import android.content.pm.PackageManager;
import android.graphics.Color;
import android.os.Bundle;
import android.webkit.JavascriptInterface;
import android.webkit.WebChromeClient;
import android.webkit.WebSettings;
import android.webkit.WebView;
import android.webkit.WebViewClient;
import android.widget.Toast;

import androidx.appcompat.app.AppCompatActivity;
import androidx.core.app.ActivityCompat;
import androidx.core.content.ContextCompat;

public final class MainActivity extends AppCompatActivity {
    private static final int REQ_LOC = 1001;

    private RouterService routerService;
    private LocalApiServer apiServer;
    private WebView webView;

    @SuppressLint("SetJavaScriptEnabled")
    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);

        // Request optional Fine Location permission so Android can display the exact Wi-Fi SSID
        // (even if denied, the app automatically identifies routers via TLS cert fingerprint).
        if (ContextCompat.checkSelfPermission(this, Manifest.permission.ACCESS_FINE_LOCATION)
                != PackageManager.PERMISSION_GRANTED) {
            ActivityCompat.requestPermissions(this, new String[]{Manifest.permission.ACCESS_FINE_LOCATION}, REQ_LOC);
        }

        AndroidStoreProvider store = new AndroidStoreProvider(this);
        routerService = new RouterService(store);
        apiServer = new LocalApiServer(store, routerService);

        int port;
        try {
            port = apiServer.start();
        } catch (Exception e) {
            Toast.makeText(this, "Error iniciando servidor local: " + e.getMessage(), Toast.LENGTH_LONG).show();
            finish();
            return;
        }

        webView = new WebView(this);
        webView.setBackgroundColor(Color.parseColor("#0b1220"));
        WebSettings ws = webView.getSettings();
        ws.setJavaScriptEnabled(true);
        ws.setDomStorageEnabled(true);
        ws.setBuiltInZoomControls(false);
        ws.setDisplayZoomControls(false);
        ws.setUseWideViewPort(true);
        ws.setLoadWithOverviewMode(true);
        ws.setCacheMode(WebSettings.LOAD_NO_CACHE);

        webView.addJavascriptInterface(new AndroidJsBridge(this), "AndroidBridge");
        webView.setWebChromeClient(new WebChromeClient());
        webView.setWebViewClient(new WebViewClient());
        setContentView(webView);

        webView.loadUrl("http://127.0.0.1:" + port + "/");
    }

    @Override
    @SuppressWarnings("deprecation")
    public void onBackPressed() {
        if (webView != null) {
            webView.evaluateJavascript(
                    "(function(){var m=document.querySelector('.modal-backdrop.open');if(m){m.classList.remove('open');return 'modal';}" +
                    "if(window.state&&state.view!=='devices'){var b=document.querySelector('.nav-tab[data-view=\"devices\"]');if(b){b.click();return 'tab';}}return 'exit';})()",
                    (res) -> {
                        if (res == null || res.contains("exit")) {
                            MainActivity.super.onBackPressed();
                        }
                    }
            );
        } else {
            super.onBackPressed();
        }
    }

    @Override
    protected void onDestroy() {
        super.onDestroy();
        if (webView != null) webView.destroy();
        if (apiServer != null) apiServer.stop();
        if (routerService != null) routerService.shutdown();
    }

    public static final class AndroidJsBridge {
        private final Context ctx;
        AndroidJsBridge(Context ctx) { this.ctx = ctx.getApplicationContext(); }

        @JavascriptInterface
        public void copyText(String text) {
            try {
                ClipboardManager cm = (ClipboardManager) ctx.getSystemService(Context.CLIPBOARD_SERVICE);
                if (cm != null) cm.setPrimaryClip(ClipData.newPlainText("ping-reaper", text));
            } catch (Exception ignored) {}
        }
    }
}
