package com.kira.mobile;

import java.util.Locale;

/**
 * Checks what other apps send to Kira (share, "Verifică cu Kira", open with) before Kira uses it.
 * Plain Java (no Android classes) so the offline tests can check it.
 */
final class IntentGuard {
    private IntentGuard() {}

    /** Longer shared text is cut: a real message or link is never this long, and huge text only slows the phone. */
    static final int MAX_TEXT = 50_000;

    /** Shared or selected text, cut to {@link #MAX_TEXT} characters; null stays null. */
    static String text(CharSequence t) {
        if (t == null) return null;
        String s = t.toString();
        return s.length() > MAX_TEXT ? s.substring(0, MAX_TEXT) : s;
    }

    /** Id of a USB stick / SD card from Kira's own notification: letters, digits and '-' only, or "" (no id). Else null. */
    static String usbId(String s) {
        if (s == null) return null;
        return s.isEmpty() || s.matches("[A-Za-z0-9-]{1,64}") ? s : null;
    }

    /**
     * Only content:// links (what Android gives when you share or open a file) and file:// paths OUTSIDE Kira's own
     * private folders. An app that sends file:///data/.../com.kira.mobile/... must not make Kira open its own data.
     *
     * @param canonicalPath for file:// the real path (symlinks and ".." resolved), else ignored
     * @param ownDirs       Kira's private folders (data dir, its canonical form), already resolved
     */
    static boolean uriAllowed(String scheme, String canonicalPath, String... ownDirs) {
        if (scheme == null) return false;
        String sc = scheme.toLowerCase(Locale.ROOT);
        if ("content".equals(sc)) return true;
        if (!"file".equals(sc) || canonicalPath == null || canonicalPath.isEmpty()) return false;
        for (String d : ownDirs) {
            if (d == null || d.isEmpty()) continue;
            String dir = d.endsWith("/") ? d : d + "/";
            if (canonicalPath.equals(d) || canonicalPath.startsWith(dir)) return false;
        }
        return true;
    }
}
