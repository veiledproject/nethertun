package org.example.tunnel;

import android.content.Intent;
import android.net.VpnService;

/** The VPN service, whose tunnel the engine makes and carries. */
public final class TunnelService extends VpnService {
    static final String START = "org.example.tunnel.START";
    static final String STOP = "org.example.tunnel.STOP";

    static {
        // Runs JNI_OnLoad of engine.rs, in libapp.so.
        System.loadLibrary("app");
    }

    /** The functions of engine.rs, which wait: none is called on the main thread. */
    private static native boolean start(VpnService service);
    private static native void run();
    private static native void stop();

    private Thread engine;

    @Override
    public int onStartCommand(Intent intent, int flags, int id) {
        if (intent != null && STOP.equals(intent.getAction())) {
            if (engine == null) {
                stopSelf();
            } else {
                new Thread(TunnelService::stop).start();
            }
        } else if (engine == null) {
            engine = new Thread(() -> {
                if (start(this)) {
                    run();
                }
                // The system keeps the service while its tunnel is up.
                stopSelf();
            });
            engine.start();
        }
        return START_NOT_STICKY;
    }

    /** The user turned the VPN off in the settings, or allowed another app's. */
    @Override
    public void onRevoke() {
        new Thread(TunnelService::stop).start();
        super.onRevoke();
    }
}
