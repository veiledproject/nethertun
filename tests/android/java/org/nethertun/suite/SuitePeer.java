package org.nethertun.suite;

import android.content.Intent;
import android.net.VpnService;

/**
 * The app's second process, which does what a scenario needs from outside the
 * process that holds the tunnel: sends datagrams, looks names up, is the
 * engine of a handover, and holds a tunnel of its own when it is killed.
 */
public final class SuitePeer extends VpnService {
    private static boolean started;

    static {
        System.loadLibrary("suite");
    }

    /** Serves the scenarios while the process lives, on a socket in the app's cache. */
    private static native void serve(VpnService service);

    @Override
    public int onStartCommand(Intent intent, int flags, int id) {
        synchronized (SuitePeer.class) {
            if (!started) {
                started = true;
                try {
                    // A handover meets in the folder both processes name.
                    android.system.Os.setenv("TMPDIR", getCacheDir().getAbsolutePath(), true);
                } catch (android.system.ErrnoException e) {
                    throw new IllegalStateException(e);
                }
                new Thread(() -> serve(this)).start();
            }
        }
        return START_NOT_STICKY;
    }
}
