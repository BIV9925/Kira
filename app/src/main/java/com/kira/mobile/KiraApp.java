package com.kira.mobile;

import android.app.Application;

import java.io.File;

/** Sets up the local network log/offline gate before anything else runs, and removes leftover scan copies. */
public final class KiraApp extends Application {
    @Override public void onCreate() {
        super.onCreate();
        NetLog.init(this);
        // Temporary copies made during a scan live only in Kira's private cache and are deleted when the scan ends.
        // If the app was killed mid-scan some can stay behind. Only files older than this process are removed,
        // so a scan that starts right now (boot, watcher, job, share) never loses its own temporary copy.
        final File scanDir = new File(getCacheDir(), "scan");
        final long started = System.currentTimeMillis() - 5_000;
        new Thread(new Runnable() {
            @Override public void run() {
                File[] l = scanDir.listFiles();
                if (l != null) for (File f : l) if (f.isFile() && f.lastModified() < started) f.delete();
            }
        }, "kira-cache-clean").start();
    }
}
