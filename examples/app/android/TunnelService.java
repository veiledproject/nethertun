package org.example.tunnel;

import android.content.Intent;
import android.net.VpnService;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.RejectedExecutionException;

/** The VPN service, whose tunnel the engine makes and carries. */
public final class TunnelService extends VpnService {
    static final String START = "org.example.tunnel.START";
    static final String STOP = "org.example.tunnel.STOP";

    static {
        // Runs JNI_OnLoad of engine.rs, in libapp.so.
        System.loadLibrary("app");
    }

    /** The functions of engine.rs, which wait: none is called on the main thread. */
    private static native long start(VpnService service);
    private static native void run(long session);
    private static native void stop(long session);

    /** Starts and stops the engine, one after the other. */
    private final ExecutorService queue = Executors.newSingleThreadExecutor();

    /** The engine's session, 0 while it has none, which the queue alone uses. */
    private long session;

    /** The last start that asked for it: stopping by it leaves a later one. */
    private int asked;

    @Override
    public int onStartCommand(Intent intent, int flags, int id) {
        if (intent != null && STOP.equals(intent.getAction())) {
            queue.execute(this::turnOff);
            stopSelf(id);
        } else {
            queue.execute(() -> turnOn(id));
        }
        return START_NOT_STICKY;
    }

    private void turnOn(int id) {
        asked = id;
        if (session != 0) {
            return;
        }
        long started = start(this);
        session = started;
        if (started == 0) {
            stopSelf(id);
            return;
        }
        // Carries packets until the end, beside the queue.
        new Thread(() -> {
            run(started);
            ended(started);
        }).start();
    }

    private void turnOff() {
        stop(session);
        session = 0;
    }

    /** The tunnel ended, by itself or by turnOff. */
    private void ended(long which) {
        try {
            queue.execute(() -> {
                if (session == which) {
                    session = 0;
                    stopSelf(asked);
                }
            });
        } catch (RejectedExecutionException e) {
            // The service is gone already.
        }
    }

    /** The user turned the VPN off in the settings, or allowed another app's. */
    @Override
    public void onRevoke() {
        queue.execute(this::turnOff);
        super.onRevoke();
    }

    /** The queue finishes what it has, the last stop included. */
    @Override
    public void onDestroy() {
        queue.execute(this::turnOff);
        queue.shutdown();
        super.onDestroy();
    }
}
