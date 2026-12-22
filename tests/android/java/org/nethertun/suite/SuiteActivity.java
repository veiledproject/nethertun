package org.nethertun.suite;

import android.app.Activity;
import android.content.Intent;
import android.net.VpnService;
import android.os.Bundle;
import android.util.Log;

/**
 * Asks for the VPN permission, where it is not granted, and starts the suite
 * with the run's name, which the runner gives as the extra {@code run}.
 */
public final class SuiteActivity extends Activity {
    @Override
    protected void onCreate(Bundle state) {
        super.onCreate(state);
        // An activity made anew, as on a turn of the screen, has started
        // its run already.
        if (state != null) {
            return;
        }
        Intent consent = VpnService.prepare(this);
        if (consent != null) {
            startActivityForResult(consent, 0);
        } else {
            start();
        }
    }

    @Override
    protected void onActivityResult(int request, int result, Intent data) {
        if (result == RESULT_OK) {
            start();
        } else {
            Log.e(SuiteService.TAG, SuiteService.name(getIntent()) + " ABORT the VPN was not allowed");
            finish();
        }
    }

    /** The activity stays open, so the app is in the foreground while the suite runs. */
    private void start() {
        Intent service = new Intent(this, SuiteService.class);
        service.putExtra("run", SuiteService.name(getIntent()));
        service.putExtra("network", getIntent().getBooleanExtra("network", false));
        startService(service);
    }
}
