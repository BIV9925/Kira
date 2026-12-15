package com.kira.mobile;

import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;

/** After a restart or an update of Kira: re-plans the periodic jobs and turns the file guard back on. */
public final class BootReceiver extends BroadcastReceiver {
    @Override public void onReceive(Context c, Intent i) {
        String a = i == null ? null : i.getAction();
        if (!Intent.ACTION_BOOT_COMPLETED.equals(a) && !Intent.ACTION_MY_PACKAGE_REPLACED.equals(a)) return;
        KiraJobService.schedule(c);
        if (GuardService.guardWanted(c)) GuardService.start(c);
    }
}
