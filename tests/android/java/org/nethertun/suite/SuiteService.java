package org.nethertun.suite;

import android.content.Intent;
import android.net.VpnService;
import android.util.Log;

/** The VPN service whose tunnel the suite's scenarios make their interfaces from. */
public final class SuiteService extends VpnService {
    /** The tag of every line the suite logs. */
    static final String TAG = "nethertun-suite";

    /** Whether the suite has started in this process: it runs once. */
    private static boolean started;

    static {
        System.loadLibrary("suite");
    }

    /** Runs every scenario with this service's tunnel, and logs each result. */
    private static native void run(VpnService service);

    /** Returns the run's name that `intent` carries, or "-" where it carries none. */
    static String name(Intent intent) {
        String run = intent == null ? null : intent.getStringExtra("run");
        return run == null ? "-" : run;
    }

    /** Keeps the second process up, which a scenario of a killed run ends. */
    private void keepPeer() {
        while (true) {
            try {
                startService(new Intent(this, SuitePeer.class));
            } catch (IllegalStateException e) {
                // The app is in the background: the process runs already, or
                // starts once the app is in front again.
                Log.i(TAG, "- the second process: " + e.getMessage());
            }
            try {
                Thread.sleep(1000);
            } catch (InterruptedException e) {
                return;
            }
        }
    }

    @Override
    public int onStartCommand(Intent intent, int flags, int id) {
        String run = name(intent);
        synchronized (SuiteService.class) {
            if (started) {
                Log.e(TAG, run + " ABORT a suite has already run in this process");
                return START_NOT_STICKY;
            }
            started = true;
        }
        try {
            // The library logs every line after the run's name.
            android.system.Os.setenv("NETHERTUN_RUN", run, true);
            // A handover listens in the folder the standard library names,
            // which an app may write only in its own cache.
            android.system.Os.setenv("TMPDIR", getCacheDir().getAbsolutePath(), true);
            // The checks of the device's networks and its sleep, in place of
            // the suite.
            if (intent != null && intent.getBooleanExtra("network", false)) {
                android.system.Os.setenv("NETHERTUN_NETWORK", "1", true);
            }
        } catch (android.system.ErrnoException e) {
            Log.e(TAG, run + " ABORT the environment could not be set: " + e);
            stopSelf();
            return START_NOT_STICKY;
        }
        Thread peer = new Thread(this::keepPeer);
        peer.start();
        new Thread(() -> {
            run(this);
            peer.interrupt();
            try {
                peer.join();
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
            stopService(new Intent(this, SuitePeer.class));
            stopSelf();
        }).start();
        return START_NOT_STICKY;
    }
}
