package com.kira.mobile;

/** 3.0.2: tells when the web filter has stopped getting answers for good, so that it can turn itself off instead of cutting the internet. */
final class DnsHealth {
    private static final int MIN_FAILS = 8;
    private static final long MIN_MS = 12_000;
    private int fails;
    private long since;

    synchronized void ok() { fails = 0; }
    synchronized void reset() { fails = 0; }

    /** True = many questions in a row, over a longer time, and not one answer. */
    synchronized boolean fail(long now) {
        if (fails++ == 0) since = now;
        return fails >= MIN_FAILS && now - since >= MIN_MS;
    }
}
