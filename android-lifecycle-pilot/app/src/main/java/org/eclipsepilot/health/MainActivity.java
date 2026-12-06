package org.eclipsepilot.health;

import android.Manifest;
import android.app.Activity;
import android.content.*;
import android.content.pm.PackageManager;
import android.os.*;
import android.view.View;
import android.widget.*;

public final class MainActivity extends Activity {
    private TextView status;
    private Button start;
    private final Handler h = new Handler(Looper.getMainLooper());
    private final Runnable refresh = new Runnable() {
        @Override public void run() { render(); h.postDelayed(this, 1000); }
    };
    @Override public void onCreate(Bundle state) {
        super.onCreate(state);
        LinearLayout layout = new LinearLayout(this);
        layout.setOrientation(LinearLayout.VERTICAL);
        int pad = (int)(20 * getResources().getDisplayMetrics().density);
        layout.setPadding(pad,pad,pad,pad);
        TextView heading = new TextView(this); heading.setText("Android lifecycle pilot"); heading.setTextSize(24); layout.addView(heading);
        TextView detail = new TextView(this); detail.setText("120-second local timing test. No network, SMS, or automatic restart. Allow notifications to show the active diagnostic."); layout.addView(detail);
        start = button(layout,"Start trial",v -> {
            if (TrialService.active) return;
            if (checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED) {
                requestPermissions(new String[]{Manifest.permission.POST_NOTIFICATIONS},1);
                return;
            }
            startForegroundService(new Intent(this,TrialService.class));
            start.setEnabled(false);
        });
        button(layout,"Stop trial",v -> stopService(new Intent(this,TrialService.class)));
        button(layout,"Copy saved receipt",v -> {
            String receipt = getSharedPreferences(TrialService.PREF,MODE_PRIVATE).getString(TrialService.KEY,"No saved trial");
            getSystemService(ClipboardManager.class).setPrimaryClip(ClipData.newPlainText("Local health receipt",receipt));
            Toast.makeText(this,"Receipt copied",Toast.LENGTH_SHORT).show();
        });
        status = new TextView(this); status.setTextIsSelectable(true); layout.addView(status);
        ScrollView scroll = new ScrollView(this); scroll.addView(layout); setContentView(scroll);
    }
    private Button button(LinearLayout layout,String title,View.OnClickListener action) {
        Button b=new Button(this); b.setText(title); b.setOnClickListener(action); layout.addView(b); return b;
    }
    private void render() {
        String receipt = getSharedPreferences(TrialService.PREF,MODE_PRIVATE).getString(TrialService.KEY,"No saved trial");
        String prefix = TrialService.active ? "Service active in this process.\n" : "Service not active. Any saved RUNNING checkpoint is unconfirmed.\n";
        status.setText(prefix + "\n" + receipt);
        start.setEnabled(!TrialService.active);
    }
    @Override protected void onResume() { super.onResume(); h.post(refresh); }
    @Override protected void onPause() { h.removeCallbacks(refresh); super.onPause(); }
}
