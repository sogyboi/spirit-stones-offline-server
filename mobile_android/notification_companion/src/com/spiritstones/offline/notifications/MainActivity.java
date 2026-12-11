package com.spiritstones.offline.notifications;

import android.Manifest;
import android.app.Activity;
import android.app.AlarmManager;
import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.app.Service;
import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.content.SharedPreferences;
import android.content.pm.PackageManager;
import android.graphics.Color;
import android.net.Uri;
import android.os.Build;
import android.os.Bundle;
import android.os.Handler;
import android.os.IBinder;
import android.os.Looper;
import android.provider.Settings;
import android.text.InputType;
import android.view.Gravity;
import android.view.View;
import android.widget.Button;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;

import org.json.JSONArray;
import org.json.JSONObject;

import java.io.BufferedReader;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.net.HttpURLConnection;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

public class MainActivity extends Activity {
    static final String PREFS = "spirit_alerts";
    static final String DEFAULT_URL = "";
    static final String GAME_PACKAGE = "com.gamevil.spiritstones.global.free";
    static final int NOTIFICATION_PERMISSION_REQUEST = 33;
    EditText endpoint;
    EditText token;
    TextView status;

    @Override public void onCreate(Bundle state) {
        super.onCreate(state);
        NotificationSupport.createChannels(this);
        SharedPreferences prefs = getSharedPreferences(PREFS, MODE_PRIVATE);

        LinearLayout panel = new LinearLayout(this);
        panel.setOrientation(LinearLayout.VERTICAL);
        panel.setPadding(36, 48, 36, 48);
        panel.setBackgroundColor(Color.rgb(22, 12, 12));

        TextView title = text("Spirit Stones Alerts", 28, Color.rgb(255, 214, 128));
        panel.addView(title);
        TextView explanation = text(
            "Modern offline notification bridge\n\nHandles stamina, Hell Boss, trade, emblem, and server announcement alerts. " +
            "It restores schedules after reboot and opens Spirit Stones when an alert is tapped.", 16, Color.WHITE);
        explanation.setPadding(0, 18, 0, 24);
        panel.addView(explanation);

        endpoint = field("HTTPS server poll URL", prefs.getString("endpoint", DEFAULT_URL));
        panel.addView(endpoint);
        token = field("Shared token (blank for same-phone server)", prefs.getString("token", ""));
        token.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_PASSWORD);
        panel.addView(token);

        panel.addView(button("Enable alerts", new View.OnClickListener() {
            @Override public void onClick(View view) {
                try {
                    pollUrl(endpoint.getText().toString().trim());
                } catch (java.net.MalformedURLException error) {
                    updateStatus("Enter a valid HTTPS server poll URL.");
                    return;
                }
                save(); prefs.edit().putBoolean("enabled", true).apply();
                requestNotificationPermission(); NotificationSupport.startBridge(MainActivity.this);
                updateStatus("Enabled. Polling the offline server now.");
            }
        }));
        panel.addView(button("Disable alerts", new View.OnClickListener() {
            @Override public void onClick(View view) {
                prefs.edit().putBoolean("enabled", false).apply();
                stopService(new Intent(MainActivity.this, BridgeService.class));
                updateStatus("Disabled. Existing posted alerts remain dismissible.");
            }
        }));
        panel.addView(button("Send test alert", new View.OnClickListener() {
            @Override public void onClick(View view) {
                requestNotificationPermission();
                NotificationSupport.post(MainActivity.this, "test-manual", "announcement", "Spirit Stones Test", "Notification bridge is working.");
                updateStatus("Test alert requested.");
            }
        }));
        panel.addView(button("Open Spirit Stones", new View.OnClickListener() {
            @Override public void onClick(View view) { NotificationSupport.openGame(MainActivity.this); }
        }));
        panel.addView(button("Notification settings", new View.OnClickListener() {
            @Override public void onClick(View view) {
                Intent i = new Intent(Settings.ACTION_APP_NOTIFICATION_SETTINGS)
                    .putExtra(Settings.EXTRA_APP_PACKAGE, getPackageName());
                startActivity(i);
            }
        }));

        status = text("", 15, Color.LTGRAY);
        status.setPadding(0, 28, 0, 0);
        panel.addView(status);
        ScrollView scroll = new ScrollView(this);
        scroll.addView(panel);
        setContentView(scroll);
        updateStatus(prefs.getBoolean("enabled", false) ? "Enabled" : "Disabled");
    }

    TextView text(String value, int size, int color) {
        TextView view = new TextView(this);
        view.setText(value); view.setTextSize(size); view.setTextColor(color);
        return view;
    }
    EditText field(String hint, String value) {
        EditText view = new EditText(this);
        view.setHint(hint); view.setText(value); view.setTextColor(Color.WHITE);
        view.setHintTextColor(Color.GRAY); view.setSingleLine(true);
        view.setPadding(12, 12, 12, 12);
        return view;
    }
    Button button(String label, View.OnClickListener listener) {
        Button view = new Button(this);
        view.setText(label); view.setAllCaps(false); view.setGravity(Gravity.CENTER);
        view.setOnClickListener(listener);
        LinearLayout.LayoutParams params = new LinearLayout.LayoutParams(-1, -2);
        params.setMargins(0, 12, 0, 0); view.setLayoutParams(params);
        return view;
    }
    static URL pollUrl(String endpoint) throws java.net.MalformedURLException {
        URL url = new URL(endpoint);
        if (!"https".equalsIgnoreCase(url.getProtocol()) || url.getHost().isEmpty()
                || url.getUserInfo() != null || url.getRef() != null) {
            throw new java.net.MalformedURLException("Expected an HTTPS URL without user info or fragments");
        }
        return url;
    }
    void save() {
        getSharedPreferences(PREFS, MODE_PRIVATE).edit()
            .putString("endpoint", endpoint.getText().toString().trim())
            .putString("token", token.getText().toString())
            .apply();
    }
    void requestNotificationPermission() {
        if (Build.VERSION.SDK_INT >= 33 && checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED) {
            requestPermissions(new String[]{Manifest.permission.POST_NOTIFICATIONS}, NOTIFICATION_PERMISSION_REQUEST);
        }
    }
    void updateStatus(String message) { status.setText(message + "\nEndpoint: " + endpoint.getText().toString().trim()); }

    public static class BridgeService extends Service {
        final Handler handler = new Handler(Looper.getMainLooper());
        final ExecutorService executor = Executors.newSingleThreadExecutor();
        volatile boolean stopped;
        int pollSeconds = 60;

        @Override public void onCreate() {
            super.onCreate();
            NotificationSupport.createChannels(this);
            startForeground(NotificationSupport.SERVICE_ID, NotificationSupport.serviceNotification(this, "Checking offline alerts"));
        }
        @Override public int onStartCommand(Intent intent, int flags, int startId) {
            stopped = false; pollSoon(0); return START_STICKY;
        }
        void pollSoon(long delay) {
            handler.removeCallbacksAndMessages(null);
            handler.postDelayed(new Runnable() {
                @Override public void run() {
                    executor.execute(new Runnable() { @Override public void run() { poll(); } });
                }
            }, delay);
        }
        void poll() {
            SharedPreferences prefs = getSharedPreferences(PREFS, MODE_PRIVATE);
            if (stopped || !prefs.getBoolean("enabled", false)) { stopSelf(); return; }
            String endpoint = prefs.getString("endpoint", DEFAULT_URL);
            String token = prefs.getString("token", "");
            String statusText;
            try {
                JSONObject data = pollServer(endpoint, token);
                pollSeconds = Math.max(15, Math.min(3600, data.optInt("pollSeconds", 60)));
                consume(data.optJSONArray("events"), false);
                consume(data.optJSONArray("schedules"), true);
                statusText = "Connected; next check in " + pollSeconds + " seconds";
            } catch (Exception error) {
                pollSeconds = Math.min(900, Math.max(60, pollSeconds * 2));
                statusText = "Server unavailable; retrying in " + pollSeconds + " seconds";
            }
            NotificationManager manager = (NotificationManager)getSystemService(NOTIFICATION_SERVICE);
            manager.notify(NotificationSupport.SERVICE_ID, NotificationSupport.serviceNotification(this, statusText));
            pollSoon(pollSeconds * 1000L);
        }
        JSONObject pollServer(String endpoint, String token) throws Exception {
            HttpURLConnection connection = (HttpURLConnection)pollUrl(endpoint).openConnection();
            connection.setInstanceFollowRedirects(false);
            connection.setConnectTimeout(10000); connection.setReadTimeout(10000);
            connection.setRequestMethod("POST"); connection.setDoOutput(true);
            connection.setRequestProperty("Content-Type", "application/x-www-form-urlencoded; charset=utf-8");
            byte[] body = ("token=" + Uri.encode(token)).getBytes(StandardCharsets.UTF_8);
            connection.setFixedLengthStreamingMode(body.length);
            StringBuilder text = new StringBuilder();
            try {
                try (OutputStream out = connection.getOutputStream()) { out.write(body); }
                int responseCode = connection.getResponseCode();
                if (responseCode < 200 || responseCode >= 300) {
                    throw new java.io.IOException("Unexpected poll status: " + responseCode);
                }
                try (InputStream input = connection.getInputStream();
                     BufferedReader reader = new BufferedReader(new InputStreamReader(input, StandardCharsets.UTF_8))) {
                    char[] buffer = new char[2048];
                    for (int count; (count = reader.read(buffer)) != -1; ) {
                        if (text.length() + count > 1024 * 1024) {
                            throw new java.io.IOException("Poll response exceeds size limit");
                        }
                        text.append(buffer, 0, count);
                    }
                }
            } finally {
                connection.disconnect();
            }
            JSONObject outer = new JSONObject(text.toString());
            if (!outer.optString("error", "").isEmpty()) throw new IllegalStateException(outer.optString("error"));
            JSONObject data = outer.optJSONObject("data");
            if (data == null) throw new IllegalStateException("Missing data object");
            return data;
        }
        void consume(JSONArray rows, boolean forceSchedule) {
            if (rows == null) return;
            long now = System.currentTimeMillis();
            for (int i = 0; i < rows.length(); i++) {
                JSONObject row = rows.optJSONObject(i); if (row == null) continue;
                String key = row.optString("key", ""); if (key.isEmpty()) continue;
                String kind = row.optString("kind", "announcement");
                String title = row.optString("title", "Spirit Stones");
                String message = row.optString("message", "An event is ready.");
                long at = forceSchedule ? row.optLong("at", now) : row.optLong("deliverAt", now);
                if (at > now + 3000) NotificationSupport.schedule(this, key, kind, title, message, at);
                else NotificationSupport.postOnce(this, key, kind, title, message);
            }
        }
        @Override public void onDestroy() {
            stopped = true; handler.removeCallbacksAndMessages(null); executor.shutdownNow(); super.onDestroy();
        }
        @Override public IBinder onBind(Intent intent) { return null; }
    }

    public static class AlarmReceiver extends BroadcastReceiver {
        @Override public void onReceive(Context context, Intent intent) {
            NotificationSupport.postOnce(context, intent.getStringExtra("key"), intent.getStringExtra("kind"),
                intent.getStringExtra("title"), intent.getStringExtra("message"));
        }
    }

    public static class RestoreReceiver extends BroadcastReceiver {
        @Override public void onReceive(Context context, Intent intent) {
            if (context.getSharedPreferences(PREFS, MODE_PRIVATE).getBoolean("enabled", false)) {
                NotificationSupport.startBridge(context);
            }
        }
    }

    static final class NotificationSupport {
        static final int SERVICE_ID = 7000;
        static void startBridge(Context context) {
            Intent intent = new Intent(context, BridgeService.class);
            if (Build.VERSION.SDK_INT >= 26) context.startForegroundService(intent); else context.startService(intent);
        }
        static void createChannels(Context context) {
            if (Build.VERSION.SDK_INT < 26) return;
            NotificationManager manager = (NotificationManager)context.getSystemService(NOTIFICATION_SERVICE);
            channel(manager, "bridge", "Alert bridge", NotificationManager.IMPORTANCE_LOW);
            channel(manager, "stamina", "Stamina ready", NotificationManager.IMPORTANCE_DEFAULT);
            channel(manager, "hellboss", "Hell Boss", NotificationManager.IMPORTANCE_HIGH);
            channel(manager, "trade", "Trades", NotificationManager.IMPORTANCE_DEFAULT);
            channel(manager, "emblem", "Emblems", NotificationManager.IMPORTANCE_DEFAULT);
            channel(manager, "announcement", "Announcements", NotificationManager.IMPORTANCE_DEFAULT);
        }
        static void channel(NotificationManager manager, String id, String name, int importance) {
            NotificationChannel channel = new NotificationChannel(id, name, importance);
            channel.setDescription("Spirit Stones offline " + name.toLowerCase()); manager.createNotificationChannel(channel);
        }
        static Notification serviceNotification(Context context, String message) {
            Intent open = new Intent(context, MainActivity.class);
            PendingIntent pending = PendingIntent.getActivity(context, 7000, open, pendingFlags());
            Notification.Builder builder = builder(context, "bridge").setContentTitle("Spirit Stones Alerts")
                .setContentText(message).setSmallIcon(android.R.drawable.ic_popup_sync)
                .setOngoing(true).setContentIntent(pending);
            return builder.build();
        }
        static void postOnce(Context context, String key, String kind, String title, String message) {
            if (key == null || key.isEmpty()) return;
            SharedPreferences prefs = context.getSharedPreferences(PREFS, MODE_PRIVATE);
            if (prefs.getBoolean("seen:" + key, false)) return;
            post(context, key, kind, title, message);
            prefs.edit().putBoolean("seen:" + key, true).apply();
        }
        static void post(Context context, String key, String kind, String title, String message) {
            createChannels(context);
            PendingIntent launch = gamePendingIntent(context, key.hashCode());
            Notification notification = builder(context, safeKind(kind)).setContentTitle(title == null ? "Spirit Stones" : title)
                .setContentText(message == null ? "An event is ready." : message)
                .setStyle(new Notification.BigTextStyle().bigText(message))
                .setSmallIcon(android.R.drawable.ic_dialog_info).setAutoCancel(true)
                .setContentIntent(launch).build();
            ((NotificationManager)context.getSystemService(NOTIFICATION_SERVICE)).notify(notificationId(kind, key), notification);
        }
        static void schedule(Context context, String key, String kind, String title, String message, long at) {
            Intent intent = new Intent(context, AlarmReceiver.class)
                .setData(Uri.parse("spirit-alert://scheduled/" + Uri.encode(key)))
                .putExtra("key", key).putExtra("kind", kind).putExtra("title", title).putExtra("message", message);
            PendingIntent pending = PendingIntent.getBroadcast(context, key.hashCode(), intent, pendingFlags());
            AlarmManager manager = (AlarmManager)context.getSystemService(ALARM_SERVICE);
            if (Build.VERSION.SDK_INT >= 23) manager.setAndAllowWhileIdle(AlarmManager.RTC_WAKEUP, at, pending);
            else manager.set(AlarmManager.RTC_WAKEUP, at, pending);
        }
        static PendingIntent gamePendingIntent(Context context, int requestCode) {
            Intent launch = context.getPackageManager().getLaunchIntentForPackage(GAME_PACKAGE);
            if (launch == null) launch = new Intent(context, MainActivity.class);
            launch.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK | Intent.FLAG_ACTIVITY_CLEAR_TOP);
            return PendingIntent.getActivity(context, requestCode, launch, pendingFlags());
        }
        static void openGame(Context context) {
            Intent launch = context.getPackageManager().getLaunchIntentForPackage(GAME_PACKAGE);
            if (launch != null) context.startActivity(launch.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK));
        }
        static int pendingFlags() {
            return PendingIntent.FLAG_UPDATE_CURRENT | (Build.VERSION.SDK_INT >= 23 ? PendingIntent.FLAG_IMMUTABLE : 0);
        }
        static int notificationId(String kind, String key) {
            return 10000 + Math.abs((safeKind(kind) + ":" + key).hashCode() % 2000000000);
        }
        static String safeKind(String kind) {
            if ("stamina".equals(kind) || "hellboss".equals(kind) || "trade".equals(kind) || "emblem".equals(kind)) return kind;
            return "announcement";
        }
        static Notification.Builder builder(Context context, String channel) {
            return Build.VERSION.SDK_INT >= 26 ? new Notification.Builder(context, channel) : new Notification.Builder(context);
        }
    }
}
