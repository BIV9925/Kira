package com.kira.mobile;

import org.json.JSONObject;

import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.net.HttpURLConnection;
import java.net.URL;
import java.util.concurrent.Callable;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;

/**
 * Optional second opinion from VirusTotal, only when the user taps the button and only with the user's own API key.
 * Kira sends ONLY the SHA-256 fingerprint of the file. The file itself is never uploaded, so a private document
 * stays private: a fingerprint cannot be turned back into the file. VirusTotal sees the phone's IP address.
 */
final class VirusTotal {
    private VirusTotal() {}

    static final class Result {
        boolean known;
        int malicious, suspicious, harmless, undetected;
        String name;
        String text() {
            if (!known) return "VirusTotal nu cunoaște acest fișier (nimeni nu l-a mai trimis). Asta nu înseamnă că e sigur sau periculos.";
            int total = malicious + suspicious + harmless + undetected;
            String base = malicious + " din " + total + " antivirusuri îl consideră periculos" + (suspicious > 0 ? ", " + suspicious + " suspect" : "") + ".";
            return (name != null && !name.isEmpty() ? "„" + name + "”: " : "") + base;
        }
    }

    static Result lookup(final String key, final String sha256) throws Exception {
        if (key == null || key.isEmpty()) throw new SafeBrowsing.ApiException("Adaugă cheia VirusTotal în Setări.");
        if (sha256 == null || !sha256.matches("[0-9a-fA-F]{64}")) throw new SafeBrowsing.ApiException("Nu există amprentă SHA-256 pentru acest element.");
        Future<Result> f = Workers.NET.submit(new Callable<Result>() {
            @Override public Result call() throws Exception { return query(key, sha256.toLowerCase(java.util.Locale.ROOT)); }
        });
        try { return f.get(15, TimeUnit.SECONDS); }
        catch (TimeoutException e) { f.cancel(true); throw new SafeBrowsing.ApiException("VirusTotal n-a răspuns la timp. Încearcă din nou."); }
        catch (java.util.concurrent.ExecutionException e) {
            Throwable c = e.getCause();
            if (c instanceof SafeBrowsing.ApiException) throw (SafeBrowsing.ApiException) c;
            throw new SafeBrowsing.ApiException("Nu m-am putut conecta la VirusTotal. Verifică internetul.");
        }
    }

    private static Result query(String key, String sha) throws Exception {
        HttpURLConnection c = NetLog.open("https://www.virustotal.com/api/v3/files/" + sha, "VirusTotal (la cererea ta)", "doar amprenta SHA-256 a fișierului + cheia ta; NU fișierul");
        c.setConnectTimeout(8000); c.setReadTimeout(8000);
        c.setRequestProperty("x-apikey", key);
        c.setRequestProperty("Accept", "application/json");
        c.setRequestProperty("User-Agent", "Kira");
        c.setUseCaches(false);
        int code;
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        try {
            code = c.getResponseCode();
            InputStream in = code >= 200 && code < 300 ? c.getInputStream() : c.getErrorStream();
            if (in != null) try (InputStream x = in) {
                byte[] b = new byte[8192]; int n;
                while ((n = x.read(b)) > 0 && out.size() < 4 << 20) out.write(b, 0, n);
            }
        } finally { c.disconnect(); }
        Result r = new Result();
        if (code == 404) return r;
        if (code == 401 || code == 403) throw new SafeBrowsing.ApiException("Cheia VirusTotal nu este validă.");
        if (code == 429) throw new SafeBrowsing.ApiException("Limita gratuită VirusTotal a fost atinsă (4 verificări pe minut, 500 pe zi). Încearcă mai târziu.");
        if (code != 200) throw new SafeBrowsing.ApiException("VirusTotal a răspuns cu eroarea " + code + ".");
        JSONObject a;
        try { a = new JSONObject(out.toString("UTF-8")).getJSONObject("data").getJSONObject("attributes"); }
        catch (Exception e) { throw new SafeBrowsing.ApiException("VirusTotal a trimis un răspuns neașteptat."); }
        JSONObject st = a.optJSONObject("last_analysis_stats");
        r.known = true;
        if (st != null) {
            r.malicious = st.optInt("malicious"); r.suspicious = st.optInt("suspicious");
            r.harmless = st.optInt("harmless"); r.undetected = st.optInt("undetected");
        }
        r.name = a.optString("meaningful_name", null);
        return r;
    }
}
