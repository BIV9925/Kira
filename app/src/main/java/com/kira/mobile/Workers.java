package com.kira.mobile;

import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.ThreadFactory;

/**
 * Kira's "rooms": every kind of work has its own thread, so one job never waits for another
 * and the screen never waits for any of them. Heavy work runs at background priority, which
 * lets Android give the screen and the other apps the CPU first.
 */
final class Workers {
    private Workers() {}

    /** Full app scans and the check of newly installed apps. */
    static final ExecutorService APPS = single("kira-apps", android.os.Process.THREAD_PRIORITY_BACKGROUND);
    /** Full storage / folder scans. */
    static final ExecutorService FILES = single("kira-files", android.os.Process.THREAD_PRIORITY_BACKGROUND);
    /** Automatic checks of new downloads (one file at a time). */
    static final ExecutorService WATCH = single("kira-watch", android.os.Process.THREAD_PRIORITY_BACKGROUND);
    /** Link checks and single files the user opened: short, the user is waiting for them. */
    static final ExecutorService QUICK = single("kira-quick", android.os.Process.THREAD_PRIORITY_DEFAULT);
    /** Signature downloads and imports. */
    static final ExecutorService UPDATE = single("kira-update", android.os.Process.THREAD_PRIORITY_BACKGROUND);
    /** Small jobs for the screens: database statistics, privacy audit, quarantine. */
    static final ExecutorService MISC = single("kira-misc", android.os.Process.THREAD_PRIORITY_BACKGROUND);
    /** Network requests with a deadline (short links). */
    static final ExecutorService NET = Executors.newCachedThreadPool(factory("kira-net", android.os.Process.THREAD_PRIORITY_DEFAULT));

    private static ExecutorService single(String name, int priority) {
        return Executors.newSingleThreadExecutor(factory(name, priority));
    }

    private static ThreadFactory factory(final String name, final int priority) {
        return new ThreadFactory() {
            @Override public Thread newThread(final Runnable r) {
                Thread t = new Thread(new Runnable() {
                    @Override public void run() {
                        try { android.os.Process.setThreadPriority(priority); } catch (Throwable ignored) {}
                        r.run();
                    }
                }, name);
                t.setDaemon(true);
                return t;
            }
        };
    }
}
