package com.kira.mobile;

import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;

/** After a restart or an update of Kira: re-plans the periodic jobs and turns the file guard and the web filter back on. */
public final class BootReceiver extends BroadcastReceiver {
    @Override public void onReceive(Context c, Intent i) {
        String a = i == null ? null : i.getAction();
        if (!Intent.ACTION_BOOT_COMPLETED.equals(a) && !Intent.ACTION_MY_PACKAGE_REPLACED.equals(a)) return;
        KiraJobService.schedule(c);
        if (GuardService.guardWanted(c)) GuardService.start(c);
        // 2.9.0: until now the web filter stayed off after a restart, without a word
        if (!Prefs.of(c).getBoolean("web_filter", false) || WebFilterVpn.isRunning()) return;
        try {
            if (android.net.VpnService.prepare(c) != null) { Prefs.of(c).edit().putBoolean("web_filter", false).apply(); return; }   // another VPN took its place
            WebFilterVpn.start(c, false);
        } catch (Throwable e) {      // Android refused the start from the background: one tap turns it on
            Notifier.action(c, 9202, "Filtrul web s-a oprit la repornire", "Atinge ca să deschizi Kira și să-l pornești din nou.",
                new Intent(c, MainActivity.class).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK | Intent.FLAG_ACTIVITY_CLEAR_TOP));
        }
    }
}
