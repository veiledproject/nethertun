package org.example.tunnel;

import android.app.Activity;
import android.content.Intent;
import android.net.VpnService;
import android.os.Bundle;
import android.widget.Button;
import android.widget.LinearLayout;

/** The app's screen: it asks the user to allow the VPN, and turns it on and off. */
public final class TunnelActivity extends Activity {
    @Override
    protected void onCreate(Bundle state) {
        super.onCreate(state);
        LinearLayout screen = new LinearLayout(this);
        screen.setOrientation(LinearLayout.VERTICAL);
        screen.setFitsSystemWindows(true);
        screen.addView(button("Turn on", this::turnOn));
        screen.addView(button("Turn off", () -> tell(TunnelService.STOP)));
        setContentView(screen);
    }

    private Button button(String text, Runnable action) {
        Button button = new Button(this);
        button.setText(text);
        button.setOnClickListener(view -> action.run());
        return button;
    }

    private void turnOn() {
        // Null once the user has allowed this app's VPN.
        Intent consent = VpnService.prepare(this);
        if (consent != null) {
            startActivityForResult(consent, 0);
        } else {
            tell(TunnelService.START);
        }
    }

    @Override
    protected void onActivityResult(int request, int result, Intent data) {
        if (result == RESULT_OK) {
            tell(TunnelService.START);
        }
    }

    private void tell(String action) {
        startService(new Intent(this, TunnelService.class).setAction(action));
    }
}
