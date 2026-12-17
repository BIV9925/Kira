package com.kira.mobile;

import android.content.Context;
import android.content.SharedPreferences;

import org.json.JSONArray;
import org.json.JSONObject;

import java.io.IOException;
import java.net.HttpURLConnection;
import java.net.URL;

/**
 * 2.4.0 privacy: the ONLY door from Kira to the internet. Every connection goes through {@link #open}, which
 *  - refuses everything while "Mod offline" is on, and
 *  - writes a local note (time, site, why, what is sent) that the user can read in Settings › "Ce trimite Kira pe internet".
 * The note never contains the full address, keys or file contents. It stays on the phone (last 200 entries).
 */
final class NetLog {
    private NetLog() {}

    static final class OfflineException extends IOException {
        OfflineException() { super("Mod offline activ: Kira nu se conectează la internet. Îl poți opri din Setări."); }
    }

    private static volatile Context app;
    static void init(Context c) { app = c.getApplicationContext(); }

    static boolean offline(Context c) { return Prefs.offline(c); }

    /** purpose = why; sent = what leaves the phone, in plain words. */
    static HttpURLConnection open(String url, String purpose, String sent) throws IOException {
        Context c = app;
        if (c != null && Prefs.offline(c)) {
            record(c, url, purpose, sent, false);
            throw new OfflineException();
        }
        if (c != null) record(c, url, purpose, sent, true);
        return (HttpURLConnection) new URL(url).openConnection();
    }

    private static SharedPreferences p(Context c) { return c.getSharedPreferences("kira_netlog", Context.MODE_PRIVATE); }

    private static synchronized void record(Context c, String url, String purpose, String sent, boolean allowed) {
        try {
            String host = new URL(url).getHost();
            JSONArray a = new JSONArray(p(c).getString("log", "[]"));
            JSONObject o = new JSONObject();
            o.put("t", System.currentTimeMillis()); o.put("h", host); o.put("p", purpose); o.put("s", sent); o.put("ok", allowed);
            JSONArray b = new JSONArray();
            b.put(o);
            for (int i = 0; i < a.length() && b.length() < 200; i++) b.put(a.get(i));
            p(c).edit().putString("log", b.toString()).apply();
        } catch (Exception ignored) {}
    }

    /** Newest first, as text for the screen. */
    static String text(Context c) {
        StringBuilder sb = new StringBuilder();
        try {
            JSONArray a = new JSONArray(p(c).getString("log", "[]"));
            for (int i = 0; i < a.length(); i++) {
                JSONObject o = a.getJSONObject(i);
                sb.append(android.text.format.DateFormat.format("dd.MM HH:mm", o.getLong("t"))).append("  ")
                  .append(o.optBoolean("ok", true) ? "" : "[BLOCAT, mod offline] ").append(o.getString("h")).append('\n')
                  .append("   ").append(o.getString("p")).append(" · trimis: ").append(o.getString("s")).append("\n\n");
            }
        } catch (Exception ignored) {}
        return sb.length() == 0 ? "Kira nu s-a conectat la internet (de la ultima ștergere a jurnalului)." : sb.toString().trim();
    }

    static void clear(Context c) { p(c).edit().remove("log").apply(); }
}
