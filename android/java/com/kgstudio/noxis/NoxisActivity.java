package com.kgstudio.noxis;

import android.Manifest;
import android.media.MediaRecorder;
import android.webkit.JavascriptInterface;
import java.io.FileInputStream;
import android.app.Activity;
import android.graphics.Color;
import android.graphics.Insets;
import android.app.DownloadManager;
import android.content.ClipData;
import android.content.Context;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.net.Uri;
import android.hardware.Sensor;
import android.hardware.SensorEvent;
import android.hardware.SensorEventListener;
import android.hardware.SensorManager;
import android.hardware.biometrics.BiometricPrompt;
import android.hardware.biometrics.BiometricManager;
import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyProperties;
import android.security.keystore.KeyPermanentlyInvalidatedException;
import android.os.CancellationSignal;
import android.util.Base64;
import android.os.Build;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.os.PowerManager;
import android.provider.Settings;
import android.webkit.CookieManager;
import android.webkit.MimeTypeMap;
import android.webkit.PermissionRequest;
import android.webkit.URLUtil;
import android.webkit.ValueCallback;
import android.webkit.WebChromeClient;
import android.webkit.WebView;
import android.webkit.WebSettings;
import android.webkit.WebViewClient;
import android.webkit.WebStorage;
import android.widget.Toast;
import android.widget.Button;
import android.widget.FrameLayout;
import android.view.Gravity;
import android.view.WindowManager;
import android.view.View;
import android.view.ViewGroup;
import android.view.WindowInsets;

import org.kivy.android.PythonActivity;
import org.json.JSONObject;
import org.json.JSONArray;

import java.io.File;
import java.io.FileOutputStream;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.HttpURLConnection;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.security.KeyStore;
import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;

public class NoxisActivity extends PythonActivity implements SensorEventListener {
    private NoxisFileActions fileActions;
    private static volatile NoxisActivity liveInstance;

    public static NoxisActivity getLiveInstance() {
        return liveInstance;
    }

    private static final int REQ_FILE = 6011;
    private static final int REQ_SAVE = 6012;
    private static final int REQ_MIC = 6013;
    private final Handler handler = new Handler(Looper.getMainLooper());
    private ValueCallback<Uri[]> fileCallback;
    private PermissionRequest pendingWebPermission;
    private String pendingDownloadUrl;
    private String pendingDownloadUserAgent;
    private String pendingDownloadMime;
    private boolean webConfigured = false;
    private String pendingQuickRoute;
    private SensorManager sensorManager;
    private Sensor accelerometer;
    private int stableFace = 0;
    private int candidateFace = 0;
    private long candidateFaceSince = 0L;
    private long faceDownAt = 0L;
    private long lastPrivacyToggle = 0L;
    private boolean privacyLocked = false;
    private static final float FACE_Z_THRESHOLD = 7.0f;
    private static final long FACE_STABLE_MS = 120L;
    private static final long FLIP_WINDOW_MS = 2200L;
    private static final long FLIP_COOLDOWN_MS = 900L;
    private static final String BIOMETRIC_KEY_ALIAS = "noxis-biometric-v1";
    private static final String BIOMETRIC_PREFS = "noxis_biometric";
    private String backendBaseUrl = "http://127.0.0.1:8090";


    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        liveInstance = this;
        applyAndroidEdgeToEdgeInsets();
        requestNotificationPermission();
        sensorManager = (SensorManager) getSystemService(Context.SENSOR_SERVICE);
        accelerometer = sensorManager == null ? null : sensorManager.getDefaultSensor(Sensor.TYPE_ACCELEROMETER);
        writeForegroundState(true);
        scheduleWebViewConfiguration();
        if (savedInstanceState == null) handleIntegrationIntent(getIntent());
    }

    @Override
    public void onNewIntent(Intent intent) {
        super.onNewIntent(intent);
        setIntent(intent);
        handleIntegrationIntent(intent);
    }

    private void handleIntegrationIntent(Intent intent) {
        if(intent!=null&&intent.getData()!=null){
            Uri uri=intent.getData();String raw=uri.toString();
            if("noxis".equals(uri.getScheme())&&"cloud".equals(uri.getHost())&&raw.length()<=16384){
                pendingQuickRoute="noxis-cloud?link="+Uri.encode(raw);intent.setData(null);
                if(webConfigured&&mWebView!=null){String route=pendingQuickRoute;pendingQuickRoute=null;mWebView.loadUrl(backendBaseUrl+"/#"+route);}return;
            }
        }

        if(intent!=null){String route=intent.getStringExtra("noxis_main_route");
            if(route!=null&&route.matches("integration\\?ticket=[0-9a-f]{32}(?:&send=1)?")){
                pendingQuickRoute=route;intent.removeExtra("noxis_main_route");
                if(webConfigured&&mWebView!=null){pendingQuickRoute=null;mWebView.loadUrl(backendBaseUrl+"/#"+route);}return;
            }
        }

        NoxisIncoming.accept(this,intent,id->{
            Intent quick=new Intent(this,NoxisQuickActivity.class);
            quick.putExtra("noxis_ticket",id);startActivity(quick);
        });
    }

    /**
     * Android 15+ enforces edge-to-edge for NØXIS (target API 36). The p4a
     * launcher hosts the HTML interface  inside the
     * Activity content frame. Without native insets, the fixed topbar starts
     * behind Pixel's status-bar clock/camera cutout, and the bottom dock may
     * overlap gesture navigation.
     *
     * Apply the insets to the shared content frame, not to the HTML header or
     * to individual WebViews. This covers setup, local unlock, NØXIS, and the
     * the interface without cumulative CSS/native offsets.
     *
     * On Android 14 and earlier, normal window decor already fits the bars;
     * padding there would introduce an unwanted second margin.
     */
    private void applyAndroidEdgeToEdgeInsets() {
        if (Build.VERSION.SDK_INT < 35) return;

        final View content = findViewById(android.R.id.content);
        if (content == null) return;

        final int initialLeft = content.getPaddingLeft();
        final int initialTop = content.getPaddingTop();
        final int initialRight = content.getPaddingRight();
        final int initialBottom = content.getPaddingBottom();

        // The region behind translucent system bars should match the app's
        // dark background, including on devices with three-button navigation.
        content.setBackgroundColor(Color.rgb(5, 5, 10));
        content.setOnApplyWindowInsetsListener((view, windowInsets) -> {
            final Insets safe = windowInsets.getInsets(
                    WindowInsets.Type.systemBars() | WindowInsets.Type.displayCutout());
            final int left = initialLeft + safe.left;
            final int top = initialTop + safe.top;
            final int right = initialRight + safe.right;
            final int bottom = initialBottom + safe.bottom;
            if (view.getPaddingLeft() != left || view.getPaddingTop() != top
                    || view.getPaddingRight() != right || view.getPaddingBottom() != bottom) {
                view.setPadding(left, top, right, bottom);
            }
            // Do not consume the original insets: WebView IME handling and
            // Android window resize/keyboard dispatch must remain functional.
            return windowInsets;
        });
        content.requestApplyInsets();
    }

    @Override
    protected void onResume() {
        super.onResume();
        writeForegroundState(true);
        if (sensorManager != null && accelerometer != null) {
            sensorManager.registerListener(this, accelerometer, SensorManager.SENSOR_DELAY_GAME);
        }
    }

    @Override
    public void onBackPressed() {
        if(fileActions!=null&&fileActions.busy){Toast.makeText(this,"Дождитесь завершения извлечения",Toast.LENGTH_LONG).show();return;}
        super.onBackPressed();
    }

    @Override
    protected void onPause() {
        audioBridge.cancel();
        if (sensorManager != null) sensorManager.unregisterListener(this);
        writeForegroundState(false);
        CookieManager.getInstance().flush();
        super.onPause();
    }

    @Override
    public void onDestroy() {
        CookieManager.getInstance().flush();
        if (liveInstance == this) liveInstance = null;
        super.onDestroy();
    }

    @Override
    public void onSensorChanged(SensorEvent event) {
        if (event == null || event.sensor == null || event.sensor.getType() != Sensor.TYPE_ACCELEROMETER || event.values.length < 3) return;
        final float z = event.values[2];
        final int face = z >= FACE_Z_THRESHOLD ? 1 : (z <= -FACE_Z_THRESHOLD ? -1 : 0);
        final long now = android.os.SystemClock.elapsedRealtime();
        if (face == 0) {
            if (faceDownAt > 0L && now - faceDownAt > FLIP_WINDOW_MS) faceDownAt = 0L;
            return;
        }
        if (face != candidateFace) {
            candidateFace = face;
            candidateFaceSince = now;
            return;
        }
        if (now - candidateFaceSince < FACE_STABLE_MS || stableFace == face) return;
        final int previous = stableFace;
        stableFace = face;
        if (face == -1 && previous != -1) {
            // Start the gesture whenever the display becomes clearly face-down.
            // This also works when the user starts from normal portrait usage
            // where the Z axis is near zero rather than already face-up/flat.
            faceDownAt = now;
            return;
        }
        if (previous == -1 && face == 1 && faceDownAt > 0L) {
            final long elapsed = now - faceDownAt;
            faceDownAt = 0L;
            if (elapsed >= FACE_STABLE_MS && elapsed <= FLIP_WINDOW_MS && now - lastPrivacyToggle >= FLIP_COOLDOWN_MS) {
                lastPrivacyToggle = now;
                setPrivacyLocked(!privacyLocked, "android-flip");
            }
        } else if (faceDownAt > 0L && now - faceDownAt > FLIP_WINDOW_MS) {
            faceDownAt = 0L;
        }
    }

    @Override
    public void onAccuracyChanged(Sensor sensor, int accuracy) {
        // No calibration UI is required; the gesture uses only a strong Z-axis sign change.
    }

    private void setPrivacyLocked(final boolean locked, final String source) {
        privacyLocked = locked;
        runOnUiThread(() -> {
            if (locked) getWindow().addFlags(WindowManager.LayoutParams.FLAG_SECURE);
            else getWindow().clearFlags(WindowManager.LayoutParams.FLAG_SECURE);
            applyPrivacyStateToWebView(source);
        });
    }

    private void applyPrivacyStateToWebView(String source) {
        if (mWebView == null) return;
        final String js = "window.NoxisPrivacyLock&&window.NoxisPrivacyLock.setLocked(" + (privacyLocked ? "true" : "false") + "," + quoteJs(source == null ? "android" : source) + ");";
        try { mWebView.evaluateJavascript(js, null); } catch (Exception ignored) {}
    }

    private String quoteJs(String value) {
        String v = value == null ? "" : value;
        return "'" + v.replace("\\", "\\\\").replace("'", "\\'").replace("\r", "\\r").replace("\n", "\\n") + "'";
    }

    private void writeForegroundState(boolean foreground) {
        try {
            File runtimeDir = new File(new File(getFilesDir(), "Noxis"), "runtime");
            if (!runtimeDir.exists() && !runtimeDir.mkdirs()) return;
            File marker = new File(runtimeDir, "activity_foreground.flag");
            String payload = (foreground ? "1" : "0") + "|" + (System.currentTimeMillis() / 1000L);
            try (FileOutputStream out = new FileOutputStream(marker, false)) {
                out.write(payload.getBytes("UTF-8"));
                out.flush();
            }
        } catch (Exception ignored) {}
    }

    @Override
    public void onWindowFocusChanged(boolean hasFocus) {
        super.onWindowFocusChanged(hasFocus);
        if (hasFocus) scheduleWebViewConfiguration();
    }

    private void scheduleWebViewConfiguration() {
        handler.postDelayed(new Runnable() {
            @Override public void run() {
                if (mWebView == null) {
                    handler.postDelayed(this, 180);
                    return;
                }
                configureWebView(mWebView);
            }
        }, 120);
    }

    private final NativeAudio audioBridge = new NativeAudio();

    public final class NativeAudio {
        private MediaRecorder recorder;
        private File file;
        @JavascriptInterface public synchronized String start() {
            if (recorder != null) return "already_recording";
            if (Build.VERSION.SDK_INT >= 23 && checkSelfPermission(Manifest.permission.RECORD_AUDIO) != PackageManager.PERMISSION_GRANTED) {
                runOnUiThread(() -> requestPermissions(new String[]{Manifest.permission.RECORD_AUDIO}, REQ_MIC));
                return "permission_required";
            }
            try {
                file = File.createTempFile("noxis_voice_", ".m4a", getCacheDir());
                recorder = new MediaRecorder();
                recorder.setAudioSource(MediaRecorder.AudioSource.MIC);
                recorder.setOutputFormat(MediaRecorder.OutputFormat.MPEG_4);
                recorder.setAudioEncoder(MediaRecorder.AudioEncoder.AAC);
                recorder.setAudioEncodingBitRate(64000);
                recorder.setAudioSamplingRate(44100);
                recorder.setOutputFile(file.getAbsolutePath());
                recorder.setMaxDuration(125000);
                recorder.prepare();
                recorder.start();
                return "ok";
            } catch (Exception e) { cancel(); return "unavailable"; }
        }
        @JavascriptInterface public synchronized String stop() {
            if (recorder == null) return "";
            try {
                recorder.stop();
                recorder.release(); recorder = null;
                if (file.length() > 2 * 1024 * 1024) throw new Exception("recording too large");
                byte[] data = new byte[(int)file.length()];
                try (FileInputStream input = new FileInputStream(file)) {
                    int offset = 0, count;
                    while (offset < data.length && (count = input.read(data, offset, data.length-offset)) > 0) offset += count;
                    if (offset != data.length) throw new Exception("incomplete recording");
                }
                return Base64.encodeToString(data, Base64.NO_WRAP);
            } catch (Exception e) { return ""; }
            finally { cancel(); }
        }
        @JavascriptInterface public synchronized void cancel() {
            if (recorder != null) {
                try { recorder.stop(); } catch (Exception ignored) {}
                try { recorder.release(); } catch (Exception ignored) {}
                recorder = null;
            }
            if (file != null) { file.delete(); file = null; }
        }
    }

    private void configureWebView(WebView view) {
        if (webConfigured) return;
        webConfigured = true;
        view.addJavascriptInterface(audioBridge, "NoxisAudio");
        fileActions=new NoxisFileActions(this,view);
        view.getSettings().setJavaScriptEnabled(true);
        view.getSettings().setDomStorageEnabled(true);
        view.getSettings().setAllowFileAccess(false);
        view.getSettings().setAllowContentAccess(true);
        if (Build.VERSION.SDK_INT >= 16) {
            view.getSettings().setAllowFileAccessFromFileURLs(false);
            view.getSettings().setAllowUniversalAccessFromFileURLs(false);
        }
        if (Build.VERSION.SDK_INT >= 21) view.getSettings().setMixedContentMode(WebSettings.MIXED_CONTENT_NEVER_ALLOW);
        if (Build.VERSION.SDK_INT >= 26) view.getSettings().setSafeBrowsingEnabled(true);

        view.setWebViewClient(new WebViewClient() {
            @Override public boolean shouldOverrideUrlLoading(WebView v, String url) {
                Uri uri = Uri.parse(url);
                String scheme = uri.getScheme();
                if ("noxis".equalsIgnoreCase(scheme)) {
                    if ("background".equalsIgnoreCase(uri.getHost())) {
                        requestBatteryExemption();
                    } else if ("biometric-enroll".equalsIgnoreCase(uri.getHost())) {
                        startBiometricEnrollment(uri.getQueryParameter("ticket"));
                    } else if ("biometric-unlock".equalsIgnoreCase(uri.getHost())) {
                        startBiometricUnlock();
                    } else if ("biometric-merge".equalsIgnoreCase(uri.getHost())) {
                        startBiometricMerge(uri.getQueryParameter("challenge"));
                    } else if ("exit".equalsIgnoreCase(uri.getHost())) {
                        showToast("NØXIS завершает работу");
                        handler.postDelayed(() -> {
                            try { finishAndRemoveTask(); } catch (Exception ignored) { finish(); }
                            handler.postDelayed(() -> android.os.Process.killProcess(android.os.Process.myPid()), 180);
                        }, 120);
                    }
                    return true;
                }
                String host = uri.getHost();
                if ("http".equalsIgnoreCase(scheme) || "https".equalsIgnoreCase(scheme)) {
                    if (host != null && ("127.0.0.1".equals(host) || "localhost".equalsIgnoreCase(host))) return false;
                    try { startActivity(new Intent(Intent.ACTION_VIEW, uri)); } catch (Exception ignored) {}
                    return true;
                }
                if ("about".equalsIgnoreCase(scheme) && "blank".equalsIgnoreCase(uri.getSchemeSpecificPart())) return false;
                // Block file:, content:, data:, javascript: and unknown navigation
                // schemes inside the privileged NØXIS WebView. File selection and
                // downloads are handled explicitly by WebChromeClient/listeners.
                return true;
            }
            @Override public void onPageFinished(WebView v, String url) {
                CookieManager.getInstance().flush();
                try { Uri u=Uri.parse(url); String h=u.getHost(); if (h!=null && ("127.0.0.1".equals(h)||"localhost".equalsIgnoreCase(h))) backendBaseUrl=u.getScheme()+"://"+u.getAuthority(); } catch (Exception ignored) {}
                applyPrivacyStateToWebView("android-page-finished");
                if(pendingQuickRoute!=null){String route=pendingQuickRoute;pendingQuickRoute=null;view.loadUrl(backendBaseUrl+"/#"+route);}

                if (url != null && url.contains("background_setup=1")) requestBatteryExemption();
            }
        });

        view.setWebChromeClient(new WebChromeClient() {
            @Override
            public boolean onShowFileChooser(WebView webView, ValueCallback<Uri[]> callback, FileChooserParams params) {
                if (fileCallback != null) fileCallback.onReceiveValue(null);
                fileCallback = callback;
                Intent intent = new Intent(Intent.ACTION_OPEN_DOCUMENT);
                intent.addCategory(Intent.CATEGORY_OPENABLE);
                // Do not forward HTML accept filters to Android. NØXIS intentionally
                // accepts arbitrary files (models often consist of a main file plus
                // vendor-specific auxiliary modules with uncommon extensions).
                intent.setType("*/*");
                // Some Android document providers/WebView builds report MODE_OPEN_SINGLE
                // even when the HTML input has the `multiple` attribute. Allow multiple
                // selection unconditionally; single-file controls simply consume files[0].
                intent.putExtra(Intent.EXTRA_ALLOW_MULTIPLE, true);
                intent.addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION);
                intent.addFlags(Intent.FLAG_GRANT_PERSISTABLE_URI_PERMISSION);
                try { startActivityForResult(intent, REQ_FILE); }
                catch (Exception exc) { fileCallback = null; callback.onReceiveValue(null); showToast("Не удалось открыть выбор файла"); }
                return true;
            }

            @Override
            public void onPermissionRequest(final PermissionRequest request) {
                runOnUiThread(() -> {
                    List<String> grant = new ArrayList<>();
                    boolean asksAudio = false;
                    for (String res : request.getResources()) {
                        if (PermissionRequest.RESOURCE_AUDIO_CAPTURE.equals(res)) asksAudio = true;
                        else grant.add(res);
                    }
                    if (asksAudio && Build.VERSION.SDK_INT >= 23 && checkSelfPermission(Manifest.permission.RECORD_AUDIO) != PackageManager.PERMISSION_GRANTED) {
                        pendingWebPermission = request;
                        requestPermissions(new String[]{Manifest.permission.RECORD_AUDIO}, REQ_MIC);
                        return;
                    }
                    for (String res : request.getResources()) if (PermissionRequest.RESOURCE_AUDIO_CAPTURE.equals(res)) grant.add(res);
                    request.grant(grant.toArray(new String[0]));
                });
            }
        });

        view.setDownloadListener((url, userAgent, contentDisposition, mimeType, contentLength) -> {
            pendingDownloadUrl = url;
            pendingDownloadUserAgent = userAgent;
            pendingDownloadMime = (mimeType == null || mimeType.isEmpty()) ? "application/octet-stream" : mimeType;
            String name = guessDownloadName(url, contentDisposition, pendingDownloadMime);
            Intent save = new Intent(Intent.ACTION_CREATE_DOCUMENT);
            save.addCategory(Intent.CATEGORY_OPENABLE);
            save.setType(pendingDownloadMime);
            save.putExtra(Intent.EXTRA_TITLE, name);
            try { startActivityForResult(save, REQ_SAVE); }
            catch (Exception exc) { showToast("Не удалось открыть сохранение файла"); }
        });
    }

    @Override
    protected void onActivityResult(int requestCode, int resultCode, Intent data) {
        if(fileActions!=null&&fileActions.onActivityResult(requestCode,resultCode,data))return;
        if (requestCode == REQ_FILE) {
            ValueCallback<Uri[]> cb = fileCallback;
            fileCallback = null;
            if (cb == null) return;
            if (resultCode != Activity.RESULT_OK || data == null) { cb.onReceiveValue(null); return; }
            ClipData clip = data.getClipData();
            if (clip != null) {
                Uri[] out = new Uri[clip.getItemCount()];
                for (int i = 0; i < clip.getItemCount(); i++) out[i] = clip.getItemAt(i).getUri();
                cb.onReceiveValue(out);
            } else if (data.getData() != null) cb.onReceiveValue(new Uri[]{data.getData()});
            else cb.onReceiveValue(null);
            return;
        }
        if (requestCode == REQ_SAVE) {
            if (resultCode == Activity.RESULT_OK && data != null && data.getData() != null && pendingDownloadUrl != null) {
                final Uri target = data.getData();
                final String url = pendingDownloadUrl;
                final String ua = pendingDownloadUserAgent;
                new Thread(() -> downloadToUri(url, ua, target), "NoxisDownload").start();
            }
            pendingDownloadUrl = null;
            pendingDownloadUserAgent = null;
            pendingDownloadMime = null;
            return;
        }
        super.onActivityResult(requestCode, resultCode, data);
    }

    @Override
    public void onRequestPermissionsResult(int requestCode, String[] permissions, int[] grantResults) {
        if (requestCode == REQ_MIC && pendingWebPermission != null) {
            PermissionRequest req = pendingWebPermission;
            pendingWebPermission = null;
            if (grantResults.length > 0 && grantResults[0] == PackageManager.PERMISSION_GRANTED) req.grant(new String[]{PermissionRequest.RESOURCE_AUDIO_CAPTURE});
            else req.deny();
        }
        super.onRequestPermissionsResult(requestCode, permissions, grantResults);
    }

    private String guessDownloadName(String url, String contentDisposition, String mimeType) {
        String name = contentDispositionFilename(contentDisposition);
        if (name == null || name.trim().isEmpty()) {
            try {
                Uri uri = Uri.parse(url);
                String fromQuery = uri.getQueryParameter("name");
                if (fromQuery != null && !fromQuery.trim().isEmpty()) name = fromQuery;
            } catch (Exception ignored) {}
        }
        if (name == null || name.trim().isEmpty()) {
            name = URLUtil.guessFileName(url, contentDisposition, mimeType);
        }
        if (name == null || name.trim().isEmpty()) name = "noxis_file.bin";
        name = name.replaceAll("[\\/:*?\"<>|\r\n]", "_").trim();
        return name.isEmpty() ? "noxis_file.bin" : name;
    }

    private String contentDispositionFilename(String contentDisposition) {
        if (contentDisposition == null || contentDisposition.trim().isEmpty()) return null;
        String plain = null;
        for (String rawPart : contentDisposition.split(";")) {
            String part = rawPart.trim();
            String lower = part.toLowerCase(java.util.Locale.ROOT);
            if (lower.startsWith("filename*=")) {
                String value = part.substring(part.indexOf('=') + 1).trim();
                if (value.startsWith("\"") && value.endsWith("\"") && value.length() >= 2) value = value.substring(1, value.length() - 1);
                int charsetSep = value.indexOf("''");
                if (charsetSep >= 0) value = value.substring(charsetSep + 2);
                try { value = Uri.decode(value); } catch (Exception ignored) {}
                if (!value.isEmpty()) return value;
            } else if (lower.startsWith("filename=")) {
                String value = part.substring(part.indexOf('=') + 1).trim();
                if (value.startsWith("\"") && value.endsWith("\"") && value.length() >= 2) value = value.substring(1, value.length() - 1);
                try { value = Uri.decode(value); } catch (Exception ignored) {}
                if (!value.isEmpty()) plain = value;
            }
        }
        return plain;
    }

    private void downloadToUri(String urlText, String userAgent, Uri target) {
        HttpURLConnection conn = null;
        try {
            URL url = new URL(urlText);
            conn = (HttpURLConnection) url.openConnection();
            conn.setInstanceFollowRedirects(true);
            conn.setConnectTimeout(15000);
            conn.setReadTimeout(60000);
            String cookie = CookieManager.getInstance().getCookie(urlText);
            if (cookie != null) conn.setRequestProperty("Cookie", cookie);
            if (userAgent != null) conn.setRequestProperty("User-Agent", userAgent);
            conn.setRequestProperty("Accept-Encoding", "identity");
            conn.connect();
            int code = conn.getResponseCode();
            if (code < 200 || code >= 300) throw new IllegalStateException("HTTP " + code);
            try (InputStream in = conn.getInputStream(); OutputStream out = getContentResolver().openOutputStream(target, "w")) {
                if (out == null) throw new IllegalStateException("Output stream unavailable");
                byte[] buf = new byte[1024 * 1024];
                int n;
                while ((n = in.read(buf)) > 0) out.write(buf, 0, n);
                out.flush();
            }
            showToast("Файл сохранён");
        } catch (Exception exc) {
            showToast("Ошибка сохранения: " + exc.getClass().getSimpleName());
        } finally {
            if (conn != null) conn.disconnect();
        }
    }

    private static class NativeResponse {
        final int code; final String body; final List<String> cookies;
        NativeResponse(int code, String body, List<String> cookies) { this.code=code; this.body=body; this.cookies=cookies; }
    }

    private NativeResponse postLocalJson(String path, JSONObject payload) throws Exception {
        URL url=new URL(backendBaseUrl+path); HttpURLConnection conn=(HttpURLConnection)url.openConnection();
        try {
            conn.setConnectTimeout(8000); conn.setReadTimeout(15000); conn.setRequestMethod("POST"); conn.setDoOutput(true);
            conn.setRequestProperty("Content-Type","application/json; charset=utf-8"); conn.setRequestProperty("Origin","null");
            byte[] body=payload.toString().getBytes(StandardCharsets.UTF_8); conn.setFixedLengthStreamingMode(body.length);
            try(OutputStream out=conn.getOutputStream()){out.write(body);out.flush();}
            int code=conn.getResponseCode(); InputStream in=(code>=200&&code<400)?conn.getInputStream():conn.getErrorStream();
            String text=""; if(in!=null){byte[] data=new byte[8192];int n;StringBuilder b=new StringBuilder();while((n=in.read(data))>0)b.append(new String(data,0,n,StandardCharsets.UTF_8));text=b.toString();in.close();}
            List<String> cookies=new ArrayList<>();
            for(java.util.Map.Entry<String,List<String>> header:conn.getHeaderFields().entrySet()){
                String name=header.getKey();
                if(name!=null && "Set-Cookie".equalsIgnoreCase(name) && header.getValue()!=null) cookies.addAll(header.getValue());
            }
            return new NativeResponse(code,text,cookies);
        } finally { conn.disconnect(); }
    }

    private SecretKey biometricKey(boolean recreate) throws Exception {
        KeyStore store=KeyStore.getInstance("AndroidKeyStore"); store.load(null);
        if(recreate && store.containsAlias(BIOMETRIC_KEY_ALIAS)) store.deleteEntry(BIOMETRIC_KEY_ALIAS);
        if(store.containsAlias(BIOMETRIC_KEY_ALIAS)) return (SecretKey)store.getKey(BIOMETRIC_KEY_ALIAS,null);
        KeyGenerator gen=KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES,"AndroidKeyStore");
        KeyGenParameterSpec.Builder b=new KeyGenParameterSpec.Builder(BIOMETRIC_KEY_ALIAS,KeyProperties.PURPOSE_ENCRYPT|KeyProperties.PURPOSE_DECRYPT)
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM).setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setUserAuthenticationRequired(true).setInvalidatedByBiometricEnrollment(true);
        if(Build.VERSION.SDK_INT>=30)b.setUserAuthenticationParameters(0,KeyProperties.AUTH_BIOMETRIC_STRONG); else b.setUserAuthenticationValidityDurationSeconds(-1);
        gen.init(b.build()); return gen.generateKey();
    }

    private static final class BiometricCapability {
        final boolean usable;
        final String code;
        final String message;
        BiometricCapability(boolean usable, String code, String message) {
            this.usable = usable;
            this.code = code;
            this.message = message;
        }
    }

    private BiometricCapability biometricCapability() {
        if (Build.VERSION.SDK_INT < 28) {
            return new BiometricCapability(false, "android_too_old", "Биометрический вход требует Android 9 или новее.");
        }
        if (checkSelfPermission(Manifest.permission.USE_BIOMETRIC) != PackageManager.PERMISSION_GRANTED) {
            return new BiometricCapability(false, "permission_missing", "NØXIS не получил системное разрешение USE_BIOMETRIC. Обновите приложение до исправленной сборки.");
        }
        if (Build.VERSION.SDK_INT == 28) {
            // Android 9 has BiometricPrompt but no public BiometricManager capability API.
            // The prompt itself is the authoritative compatibility check on this API level.
            return new BiometricCapability(true, "prompt_probe", "Android 9: доступность проверит системный BiometricPrompt.");
        }
        try {
            BiometricManager manager = (BiometricManager) getSystemService(Context.BIOMETRIC_SERVICE);
            if (manager == null) {
                return new BiometricCapability(false, "manager_missing", "Системная служба биометрии недоступна.");
            }
            final int strong;
            if (Build.VERSION.SDK_INT >= 30) {
                strong = manager.canAuthenticate(BiometricManager.Authenticators.BIOMETRIC_STRONG);
            } else {
                strong = manager.canAuthenticate();
            }
            if (strong == BiometricManager.BIOMETRIC_SUCCESS) {
                return new BiometricCapability(true, "strong_ready", "Защищённая биометрия доступна.");
            }
            if (Build.VERSION.SDK_INT >= 30) {
                int weak = manager.canAuthenticate(BiometricManager.Authenticators.BIOMETRIC_WEAK);
                if (weak == BiometricManager.BIOMETRIC_SUCCESS) {
                    return new BiometricCapability(false, "weak_only", "Биометрия телефона работает, но Android классифицирует её как слабую. Для защищённого ключа NØXIS нужна Class 3 / strong biometric; используйте PIN или добавьте сильный отпечаток/сенсор.");
                }
            }
            if (strong == BiometricManager.BIOMETRIC_ERROR_NONE_ENROLLED) {
                return new BiometricCapability(false, "none_enrolled", "Биометрический сенсор найден, но Android не видит зарегистрированной сильной биометрии.");
            }
            if (strong == BiometricManager.BIOMETRIC_ERROR_HW_UNAVAILABLE) {
                return new BiometricCapability(false, "hw_unavailable", "Биометрический сенсор временно недоступен. Разблокируйте телефон обычным способом и повторите попытку.");
            }
            if (strong == BiometricManager.BIOMETRIC_ERROR_NO_HARDWARE) {
                return new BiometricCapability(false, "no_hardware", "Android не предоставляет приложению совместимый защищённый биометрический сенсор.");
            }
            if (Build.VERSION.SDK_INT >= 30 && strong == BiometricManager.BIOMETRIC_ERROR_SECURITY_UPDATE_REQUIRED) {
                return new BiometricCapability(false, "security_update_required", "Android требует обновление безопасности перед использованием биометрии приложениями.");
            }
            return new BiometricCapability(false, "status_" + strong, "Биометрия сейчас недоступна для защищённого входа (код Android: " + strong + ").");
        } catch (SecurityException e) {
            android.util.Log.e("NOXIS", "Biometric permission check failed", e);
            return new BiometricCapability(false, "permission_denied", "Android запретил приложению доступ к BiometricPrompt. Проверьте разрешения приложения.");
        } catch (Throwable e) {
            // OEM framework bugs should not turn a capability probe into a hard failure.
            android.util.Log.w("NOXIS", "Biometric capability probe failed; falling back to prompt", e);
            return new BiometricCapability(true, "prompt_fallback", "Проверка совместимости недоступна; используем системный BiometricPrompt.");
        }
    }

    private boolean ensureBiometricReady(String action) {
        BiometricCapability capability = biometricCapability();
        android.util.Log.i("NOXIS", "Biometric capability for " + action + ": " + capability.code + " / " + capability.message);
        if (!capability.usable) {
            showToast(capability.message);
            return false;
        }
        return true;
    }

    private static boolean isExpectedBiometricDismissal(int code) {
        return code == BiometricPrompt.BIOMETRIC_ERROR_USER_CANCELED
                || code == BiometricPrompt.BIOMETRIC_ERROR_CANCELED;
    }

    private static String biometricPromptErrorMessage(int code, CharSequence systemMessage) {
        if (code == BiometricPrompt.BIOMETRIC_ERROR_HW_NOT_PRESENT) return "Совместимый биометрический сенсор не найден.";
        if (code == BiometricPrompt.BIOMETRIC_ERROR_HW_UNAVAILABLE) return "Биометрический сенсор временно недоступен.";
        if (code == BiometricPrompt.BIOMETRIC_ERROR_NO_BIOMETRICS) return "Android не видит зарегистрированной биометрии для приложений.";
        if (code == BiometricPrompt.BIOMETRIC_ERROR_LOCKOUT) return "Биометрия временно заблокирована после нескольких неудачных попыток.";
        if (code == BiometricPrompt.BIOMETRIC_ERROR_LOCKOUT_PERMANENT) return "Биометрия заблокирована. Сначала разблокируйте телефон PIN/паролем, затем повторите.";
        if (code == BiometricPrompt.BIOMETRIC_ERROR_TIMEOUT) return "Системное окно биометрии истекло по таймауту. Повторите попытку.";
        String detail = systemMessage == null ? "" : systemMessage.toString().trim();
        return detail.isEmpty() ? ("Ошибка биометрии Android: " + code) : ("Биометрия Android: " + detail + " (код " + code + ")");
    }

    private void startBiometricEnrollment(final String ticket) {
        if(!ensureBiometricReady("enroll")) return;
        if(ticket==null||ticket.trim().isEmpty()){showToast("Запрос биометрии устарел");return;}
        new Thread(()->{try{
            NativeResponse r=postLocalJson("/api/noxis/biometric/native/claim",new JSONObject().put("ticket",ticket));
            if(r.code!=200)throw new IllegalStateException("HTTP "+r.code); String secret=new JSONObject(r.body).optString("secret",""); if(secret.isEmpty())throw new IllegalStateException("empty biometric secret");
            runOnUiThread(()->promptBiometricEncrypt(ticket,secret));
        }catch(Exception e){android.util.Log.e("NOXIS","Biometric enrollment claim failed",e);showToast("Не удалось настроить биометрию");}},"NoxisBioEnroll").start();
    }

    private void promptBiometricEncrypt(final String ticket, final String secret) {
        try {
            Cipher cipher=Cipher.getInstance("AES/GCM/NoPadding"); cipher.init(Cipher.ENCRYPT_MODE,biometricKey(true));
            BiometricPrompt prompt=new BiometricPrompt.Builder(this).setTitle("NØXIS · Биометрия").setSubtitle("Подтвердите биометрию для быстрого входа")
                    .setNegativeButton("Отмена",getMainExecutor(),(d,w)->{}).build();
            prompt.authenticate(new BiometricPrompt.CryptoObject(cipher),new CancellationSignal(),getMainExecutor(),new BiometricPrompt.AuthenticationCallback(){
                @Override public void onAuthenticationSucceeded(BiometricPrompt.AuthenticationResult result){super.onAuthenticationSucceeded(result);try{
                    Cipher c=result.getCryptoObject()!=null?result.getCryptoObject().getCipher():null;if(c==null)throw new IllegalStateException("cipher unavailable");
                    byte[] ct=c.doFinal(secret.getBytes(StandardCharsets.UTF_8)); String iv=Base64.encodeToString(c.getIV(),Base64.NO_WRAP); String enc=Base64.encodeToString(ct,Base64.NO_WRAP);
                    getSharedPreferences(BIOMETRIC_PREFS,MODE_PRIVATE).edit().putString("iv",iv).putString("ct",enc).apply();
                    new Thread(()->{try{NativeResponse rr=postLocalJson("/api/noxis/biometric/native/confirm",new JSONObject().put("ticket",ticket).put("secret",secret));if(rr.code!=200)throw new IllegalStateException("HTTP "+rr.code);showToast("Биометрический вход настроен");}catch(Exception e){showToast("Не удалось подтвердить биометрию");}},"NoxisBioConfirm").start();
                }catch(Exception e){android.util.Log.e("NOXIS","Biometric enrollment save failed",e);showToast("Ошибка сохранения биометрии");}}
                @Override public void onAuthenticationError(int code,CharSequence msg){super.onAuthenticationError(code,msg);if(!isExpectedBiometricDismissal(code))showToast(biometricPromptErrorMessage(code,msg));}
            });
        } catch(Exception e){android.util.Log.e("NOXIS","Biometric enrollment prompt failed",e);showToast("Не удалось открыть защищённую биометрию: "+e.getClass().getSimpleName()+". PIN остаётся доступен.");}
    }

    private void startBiometricUnlock() {
        if(!ensureBiometricReady("unlock")) return;
        try {
            String ivText=getSharedPreferences(BIOMETRIC_PREFS,MODE_PRIVATE).getString("iv",""); String ctText=getSharedPreferences(BIOMETRIC_PREFS,MODE_PRIVATE).getString("ct","");
            if(ivText.isEmpty()||ctText.isEmpty()){showToast("Биометрия ещё не настроена. Войдите по PIN.");return;}
            Cipher cipher=Cipher.getInstance("AES/GCM/NoPadding"); cipher.init(Cipher.DECRYPT_MODE,biometricKey(false),new GCMParameterSpec(128,Base64.decode(ivText,Base64.NO_WRAP)));
            final byte[] encrypted=Base64.decode(ctText,Base64.NO_WRAP);
            BiometricPrompt prompt=new BiometricPrompt.Builder(this).setTitle("NØXIS").setSubtitle("Вход по биометрии")
                    .setNegativeButton("Использовать PIN",getMainExecutor(),(d,w)->{}).build();
            prompt.authenticate(new BiometricPrompt.CryptoObject(cipher),new CancellationSignal(),getMainExecutor(),new BiometricPrompt.AuthenticationCallback(){
                @Override public void onAuthenticationSucceeded(BiometricPrompt.AuthenticationResult result){super.onAuthenticationSucceeded(result);try{
                    Cipher c=result.getCryptoObject()!=null?result.getCryptoObject().getCipher():null;if(c==null)throw new IllegalStateException("cipher unavailable");final String secret=new String(c.doFinal(encrypted),StandardCharsets.UTF_8);
                    new Thread(()->completeBiometricUnlock(secret),"NoxisBioUnlock").start();
                }catch(Exception e){android.util.Log.e("NOXIS","Biometric decrypt failed",e);showToast("Биометрия изменилась. Войдите по PIN и настройте её заново.");}}
                @Override public void onAuthenticationError(int code,CharSequence msg){super.onAuthenticationError(code,msg);if(!isExpectedBiometricDismissal(code))showToast(biometricPromptErrorMessage(code,msg));}
            });
        } catch(KeyPermanentlyInvalidatedException e){getSharedPreferences(BIOMETRIC_PREFS,MODE_PRIVATE).edit().clear().apply();showToast("Биометрия была изменена. Войдите по PIN и настройте её заново.");}
        catch(Exception e){android.util.Log.e("NOXIS","Biometric unlock failed",e);showToast("Не удалось открыть биометрию: "+e.getClass().getSimpleName()+". Используйте PIN.");}
    }

    private void startBiometricMerge(final String challenge) {
        if (challenge == null || challenge.length() < 20 || challenge.length() > 120) {
            showToast("Некорректный запрос подтверждения переноса"); return;
        }
        if (!ensureBiometricReady("direct-merge")) return;
        try {
            String ivText=getSharedPreferences(BIOMETRIC_PREFS,MODE_PRIVATE).getString("iv","");
            String ctText=getSharedPreferences(BIOMETRIC_PREFS,MODE_PRIVATE).getString("ct","");
            if (ivText.isEmpty() || ctText.isEmpty()) { showToast("Сначала настройте биометрию или используйте PIN."); return; }
            Cipher cipher=Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.DECRYPT_MODE,biometricKey(false),new GCMParameterSpec(128,Base64.decode(ivText,Base64.NO_WRAP)));
            final byte[] encrypted=Base64.decode(ctText,Base64.NO_WRAP);
            BiometricPrompt prompt=new BiometricPrompt.Builder(this)
                .setTitle("NØXIS · Перенос на ПК")
                .setSubtitle("Подтвердите передачу данных на другой компьютер")
                .setNegativeButton("Отмена",getMainExecutor(),(d,w)->{}).build();
            prompt.authenticate(new BiometricPrompt.CryptoObject(cipher),new CancellationSignal(),getMainExecutor(),new BiometricPrompt.AuthenticationCallback(){
                @Override public void onAuthenticationSucceeded(BiometricPrompt.AuthenticationResult result) {
                    super.onAuthenticationSucceeded(result);
                    try {
                        Cipher c=result.getCryptoObject()!=null?result.getCryptoObject().getCipher():null;
                        if (c==null) throw new IllegalStateException("cipher unavailable");
                        final String secret=new String(c.doFinal(encrypted),StandardCharsets.UTF_8);
                        new Thread(()->{
                            try {
                                NativeResponse rr=postLocalJson("/api/noxis/biometric/native/merge-confirm",
                                    new JSONObject().put("challenge",challenge).put("secret",secret));
                                if(rr.code!=200) throw new IllegalStateException("HTTP "+rr.code);
                            } catch(Exception e) { showToast("Подтверждение переноса не удалось."); }
                        },"NoxisMergeBiometric").start();
                    } catch(Exception e) { showToast("Не удалось подтвердить биометрию."); }
                }
                @Override public void onAuthenticationError(int code,CharSequence msg) {
                    super.onAuthenticationError(code,msg);
                    if(!isExpectedBiometricDismissal(code)) showToast(biometricPromptErrorMessage(code,msg));
                }
            });
        } catch(Exception e) { showToast("Биометрия недоступна для переноса. Используйте PIN."); }
    }

    private void completeBiometricUnlock(String secret) {
        try {
            NativeResponse r=postLocalJson("/api/noxis/biometric/native/unlock",new JSONObject().put("secret",secret)); if(r.code!=200)throw new IllegalStateException("HTTP "+r.code);
            for(String cookie:r.cookies)if(cookie!=null&&!cookie.isEmpty())CookieManager.getInstance().setCookie(backendBaseUrl,cookie);
            CookieManager.getInstance().flush(); runOnUiThread(()->{if(mWebView!=null)mWebView.loadUrl(backendBaseUrl+"/");});
        } catch(Exception e){android.util.Log.e("NOXIS","Biometric server unlock failed",e);showToast("Биометрический вход отклонён. Используйте PIN.");}
    }

    private void requestNotificationPermission() {
        if (Build.VERSION.SDK_INT >= 33 && checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED) {
            requestPermissions(new String[]{Manifest.permission.POST_NOTIFICATIONS}, 6014);
        }
    }

    private void requestBatteryExemption() {
        if (Build.VERSION.SDK_INT < 23) return;
        try {
            PowerManager pm = (PowerManager) getSystemService(Context.POWER_SERVICE);
            String pkg = getPackageName();
            if (pm != null && pm.isIgnoringBatteryOptimizations(pkg)) return;
            Intent intent = new Intent(Settings.ACTION_REQUEST_IGNORE_BATTERY_OPTIMIZATIONS);
            intent.setData(Uri.parse("package:" + pkg));
            startActivity(intent);
        } catch (Exception exc) {
            try {
                Intent details = new Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS, Uri.parse("package:" + getPackageName()));
                startActivity(details);
            } catch (Exception ignored) {}
        }
    }


    private void showToast(final String text) {
        runOnUiThread(() -> Toast.makeText(NoxisActivity.this, text, Toast.LENGTH_LONG).show());
    }
}
