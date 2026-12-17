package com.kira.mobile;

import android.app.Application;

/** Only sets up the local network log/offline gate before anything else runs. */
public final class KiraApp extends Application {
    @Override public void onCreate() {
        super.onCreate();
        NetLog.init(this);
    }
}
