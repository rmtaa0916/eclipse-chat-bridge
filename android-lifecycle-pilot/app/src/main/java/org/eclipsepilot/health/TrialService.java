package org.eclipsepilot.health;

import android.app.*;
import android.content.*;
import android.content.pm.ServiceInfo;
import android.os.*;
import org.json.JSONObject;
import org.json.JSONException;

public final class TrialService extends Service {
    static final String PREF = "local_trial", KEY = "receipt", STOP = "org.eclipsepilot.health.STOP";
    private static final String CHANNEL = "diagnostic";
    private static final int ID = 1;
    static boolean active = false; // only accessed on the app main thread
    private final Handler handler = new Handler(Looper.getMainLooper());
    private long start, last, maxGap, startedWall;
    private int samples;
    private boolean begun;
    private final Runnable tick = this::sample;

    @Override public IBinder onBind(Intent intent) { return null; }

    @Override public int onStartCommand(Intent intent, int flags, int startId) {
        if (intent == null || STOP.equals(intent.getAction())) {
            finishTrial("STOPPED");
            return START_NOT_STICKY;
        }
        if (begun) return START_NOT_STICKY;
        NotificationManager nm = getSystemService(NotificationManager.class);
        nm.createNotificationChannel(new NotificationChannel(CHANNEL, "Diagnostic trial", NotificationManager.IMPORTANCE_LOW));
        PendingIntent open = PendingIntent.getActivity(this, 0, new Intent(this, MainActivity.class), PendingIntent.FLAG_IMMUTABLE);
        PendingIntent stop = PendingIntent.getService(this, 1, new Intent(this, TrialService.class).setAction(STOP), PendingIntent.FLAG_IMMUTABLE);
        Notification n = new Notification.Builder(this, CHANNEL)
            .setSmallIcon(android.R.drawable.ic_menu_info_details)
            .setContentTitle("Lifecycle diagnostic")
            .setContentText("120-second local timing test")
            .setOngoing(true).setContentIntent(open)
            .addAction(new Notification.Action.Builder(null, "Stop", stop).build()).build();
        startForeground(ID, n, ServiceInfo.FOREGROUND_SERVICE_TYPE_SHORT_SERVICE);
        start = last = SystemClock.elapsedRealtime();
        startedWall = System.currentTimeMillis();
        samples = 0; maxGap = 0; begun = active = true;
        sample();
        return START_NOT_STICKY;
    }

    private void sample() {
        if (!begun) return;
        long now = SystemClock.elapsedRealtime();
        maxGap = Math.max(maxGap, now - last);
        last = now; samples++;
        if (now - start >= 120000) {
            finishTrial(maxGap <= 10000 ? "PASS" : "TIMING_FAIL");
        } else if (!save("RUNNING", now)) {
            finishTrial("STORAGE_ERROR");
        } else {
            handler.postDelayed(tick, Math.min(5000L, 120000L - (now - start)));
        }
    }

    private boolean save(String status, long now) {
        try {
            JSONObject j = new JSONObject();
            j.put("status", status); j.put("target_s", 120);
            j.put("started_utc_ms", startedWall);
            j.put("checkpoint_utc_ms", System.currentTimeMillis());
            j.put("samples", samples); j.put("elapsed_s", (now - start) / 1000.0);
            j.put("max_gap_s", maxGap / 1000.0);
            return getSharedPreferences(PREF, MODE_PRIVATE).edit().putString(KEY, j.toString(2)).commit();
        } catch (JSONException e) { return false; }
    }

    private void finishTrial(String status) {
        handler.removeCallbacks(tick);
        if (begun) save(status, SystemClock.elapsedRealtime());
        begun = active = false;
        stopForeground(STOP_FOREGROUND_REMOVE);
        stopSelf();
    }

    @Override public void onTimeout(int startId) { finishTrial("SYSTEM_TIMEOUT"); }
    @Override public void onTimeout(int startId, int fgsType) { finishTrial("SYSTEM_TIMEOUT"); }
    @Override public void onDestroy() {
        handler.removeCallbacks(tick);
        if (begun) save("SERVICE_DESTROYED", SystemClock.elapsedRealtime());
        begun = active = false;
        super.onDestroy();
    }
}
