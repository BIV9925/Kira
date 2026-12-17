package com.kira.mobile;

import android.util.Base64;

import org.json.JSONArray;
import org.json.JSONObject;

import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.net.HttpURLConnection;
import java.net.URL;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

/**
 * Optional online link check using Google Safe Browsing v5 "hashes:search" (no-storage real-time mode).
 *
 * Privacy: the link never leaves the phone. Kira canonicalises the URL, builds the host/path
 * combinations required by the protocol, hashes each with SHA-256 and sends only the FIRST 4 BYTES
 * of each hash. Many unrelated URLs share every 4-byte prefix, so Google cannot tell which link was
 * opened. Google returns full hashes for that prefix; the comparison happens locally.
 * Google still sees the phone's IP address, as with any internet request.
 */
public final class SafeBrowsing {
    public static final class Result {
        public boolean listed;
        public String threat;
        public int prefixesSent;
    }

    private static final Map<String, Object[]> CACHE = new HashMap<String, Object[]>(); // prefix -> {expiry, Set<fullhash:type>}
    private final String key;

    public SafeBrowsing(String apiKey) { key = apiKey == null ? "" : apiKey.trim(); }

    private static final java.util.concurrent.ExecutorService NET = java.util.concurrent.Executors.newCachedThreadPool(
        new java.util.concurrent.ThreadFactory() {
            @Override public Thread newThread(Runnable r) { Thread t = new Thread(r, "kira-safebrowsing"); t.setDaemon(true); return t; }
        });

    /** Runs {@link #check} with an overall deadline; throws TimeoutException when Google (or DNS) is too slow. */
    public static Result checkWithDeadline(final String apiKey, final String url, long millis) throws Exception {
        java.util.concurrent.Future<Result> f = NET.submit(new java.util.concurrent.Callable<Result>() {
            @Override public Result call() throws Exception { return new SafeBrowsing(apiKey).check(url); }
        });
        try {
            return f.get(millis, java.util.concurrent.TimeUnit.MILLISECONDS);
        } catch (java.util.concurrent.TimeoutException e) {
            f.cancel(true);
            throw e;
        } catch (java.util.concurrent.ExecutionException e) {
            Throwable c = e.getCause();
            if (c instanceof Exception) throw (Exception) c;
            throw new ApiException("Verificarea online a eșuat.");
        }
    }

    public Result check(String url) throws Exception {
        Result r = new Result();
        List<String> exprs = expressions(url);
        Map<String, byte[]> full = new HashMap<String, byte[]>();
        Set<String> prefixes = new LinkedHashSet<String>();
        for (String e : exprs) {
            byte[] h = Hashing.sha256Raw(e.getBytes(StandardCharsets.UTF_8));
            String hex = Hashing.hex(h);
            full.put(hex, h);
            prefixes.add(hex.substring(0, 8));
        }
        long now = System.currentTimeMillis();
        List<String> ask = new ArrayList<String>();
        synchronized (CACHE) {
            for (String p : prefixes) {
                Object[] c = CACHE.get(p);
                if (c == null || (Long) c[0] < now) ask.add(p);
            }
        }
        if (!ask.isEmpty()) query(ask, now);
        r.prefixesSent = ask.size();
        synchronized (CACHE) {
            for (String hex : full.keySet()) {
                Object[] c = CACHE.get(hex.substring(0, 8));
                if (c == null) continue;
                @SuppressWarnings("unchecked") Set<String> hits = (Set<String>) c[1];
                for (String hit : hits) {
                    if (hit.startsWith(hex + ":")) { r.listed = true; r.threat = hit.substring(65); }
                }
            }
        }
        return r;
    }

    /** Error with a message that can be shown to the user as is (Romanian, no Java details). */
    public static final class ApiException extends Exception {
        public ApiException(String msg) { super(msg); }
    }

    private void query(List<String> hexPrefixes, long now) throws Exception {
        if (key.isEmpty()) throw new ApiException("Nu ai introdus cheia Google Safe Browsing în Setări.");
        // "$alt=json": v5 answers in protobuf by default, which is what broke the JSON parser in 2.1.0.
        StringBuilder q = new StringBuilder("https://safebrowsing.googleapis.com/v5/hashes:search?%24alt=json&key=")
            .append(URLEncoder.encode(key, "UTF-8"));
        for (String p : hexPrefixes) {
            byte[] b = new byte[4];
            for (int i = 0; i < 4; i++) b[i] = (byte) Integer.parseInt(p.substring(i * 2, i * 2 + 2), 16);
            q.append("&hashPrefixes=").append(URLEncoder.encode(Base64.encodeToString(b, Base64.NO_WRAP), "UTF-8"));
        }
        int code;
        String ctype;
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        HttpURLConnection c = null;
        try {
            c = NetLog.open(q.toString(), "Google Safe Browsing (verificare anonimă a unui link)", "primii 4 octeți din hash-ul adresei + cheia ta API; NU linkul");
            c.setConnectTimeout(5000); c.setReadTimeout(5000);
            c.setRequestProperty("User-Agent", "Kira");   // no device / user identifiers
            c.setRequestProperty("Accept", "application/json");
            c.setUseCaches(false);
            code = c.getResponseCode();
            ctype = c.getContentType();
            InputStream in = code >= 200 && code < 300 ? c.getInputStream() : c.getErrorStream();
            if (in != null) try (InputStream x = in) {
                byte[] buf = new byte[8192]; int n;
                while ((n = x.read(buf)) > 0 && out.size() < 1 << 20) out.write(buf, 0, n);
            }
        } catch (java.net.UnknownHostException e) {
            throw new ApiException("Nu există conexiune la internet.");
        } catch (java.net.SocketTimeoutException e) {
            throw new ApiException("Serverul Google nu a răspuns la timp. Încearcă din nou.");
        } catch (javax.net.ssl.SSLException e) {
            throw new ApiException("Conexiunea securizată cu Google a eșuat (verifică data și ora telefonului).");
        } catch (java.io.IOException e) {
            throw new ApiException("Conexiunea la Google a eșuat. Verifică internetul.");
        } finally {
            if (c != null) c.disconnect();
        }
        String body = out.toString("UTF-8");
        JSONObject j = parseJson(body, ctype);
        if (code != 200) throw new ApiException(errorText(code, j));
        if (j == null) throw new ApiException("Google a trimis un răspuns neașteptat. Încearcă mai târziu.");
        long ttl = 300_000L;
        String cd = j.optString("cacheDuration", "");
        if (cd.endsWith("s")) try { ttl = (long) (Double.parseDouble(cd.substring(0, cd.length() - 1)) * 1000); } catch (Exception ignored) {}
        ttl = Math.min(ttl, 24L * 3600 * 1000);
        Map<String, Set<String>> byPrefix = new HashMap<String, Set<String>>();
        for (String p : hexPrefixes) byPrefix.put(p, new LinkedHashSet<String>());
        JSONArray arr = j.optJSONArray("fullHashes");
        if (arr != null) for (int i = 0; i < arr.length(); i++) {
            JSONObject fh = arr.optJSONObject(i);
            if (fh == null) continue;
            byte[] h;
            try { h = Base64.decode(fh.optString("fullHash", ""), Base64.DEFAULT); } catch (IllegalArgumentException e) { continue; }
            if (h.length != 32) continue;
            String hex = Hashing.hex(h);
            JSONArray det = fh.optJSONArray("fullHashDetails");
            if (det == null) continue;
            for (int k = 0; k < det.length(); k++) {
                JSONObject d = det.optJSONObject(k);
                if (d == null) continue;
                String type = d.optString("threatType", "");
                if (!Arrays.asList("MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE", "POTENTIALLY_HARMFUL_APPLICATION").contains(type)) continue;
                Set<String> s = byPrefix.get(hex.substring(0, 8));
                if (s != null) s.add(hex + ":" + type);
            }
        }
        synchronized (CACHE) {
            for (Map.Entry<String, Set<String>> e : byPrefix.entrySet())
                CACHE.put(e.getKey(), new Object[]{now + ttl, e.getValue()});
        }
    }

    /** Returns the JSON object, or null when the body is not JSON (e.g. protobuf or an HTML proxy page). */
    static JSONObject parseJson(String body, String contentType) {
        if (body == null) return null;
        String t = body.trim();
        if (t.isEmpty()) return contentType != null && contentType.contains("json") ? new JSONObject() : null;
        if (t.charAt(0) != '{') return null;
        try { return new JSONObject(t); } catch (org.json.JSONException e) { return null; }
    }

    static String errorText(int code, JSONObject j) {
        String reason = "", status = "", msg = "";
        if (j != null) {
            JSONObject e = j.optJSONObject("error");
            if (e != null) {
                status = e.optString("status", "");
                msg = e.optString("message", "");
                JSONArray d = e.optJSONArray("details");
                if (d != null) for (int i = 0; i < d.length(); i++) {
                    JSONObject x = d.optJSONObject(i);
                    if (x != null && x.has("reason")) { reason = x.optString("reason", ""); break; }
                }
            }
        }
        if ("API_KEY_INVALID".equals(reason) || msg.contains("API key not valid"))
            return "Cheia Google nu este validă. Verifică dacă ai copiat-o complet în Setări.";
        if ("SERVICE_DISABLED".equals(reason) || "ACCESS_TOKEN_SCOPE_INSUFFICIENT".equals(reason) || msg.contains("has not been used") || msg.contains("is disabled"))
            return "Safe Browsing API nu este activat pentru această cheie. Activează „Safe Browsing API” în Google Cloud Console.";
        if ("API_KEY_SERVICE_BLOCKED".equals(reason) || "API_KEY_HTTP_REFERRER_BLOCKED".equals(reason) || "API_KEY_ANDROID_APP_BLOCKED".equals(reason) || "API_KEY_IP_ADDRESS_BLOCKED".equals(reason))
            return "Cheia Google are restricții care blochează Safe Browsing. Scoate restricțiile sau adaugă Safe Browsing API în lista permisă.";
        if (code == 429 || "RESOURCE_EXHAUSTED".equals(status) || "RATE_LIMIT_EXCEEDED".equals(reason))
            return "S-a depășit limita de verificări Google pentru azi. Încearcă mai târziu.";
        if (code == 400) return "Google a respins cererea (cheie greșită sau API neactivat).";
        if (code == 401 || code == 403) return "Google a refuzat accesul. Verifică dacă Safe Browsing API este activat pentru cheie.";
        if (code >= 500) return "Serviciul Google are probleme momentan. Încearcă mai târziu.";
        return "Verificarea Google a eșuat (cod " + code + ").";
    }

    public static String threatText(String type) {
        if ("SOCIAL_ENGINEERING".equals(type)) return "phishing / înșelătorie";
        if ("MALWARE".equals(type)) return "distribuie malware";
        if ("UNWANTED_SOFTWARE".equals(type)) return "software nedorit";
        if ("POTENTIALLY_HARMFUL_APPLICATION".equals(type)) return "aplicații periculoase";
        return "periculos";
    }

    // ------------------------------------------------------------ URL canonicalisation (Safe Browsing spec)

    static List<String> expressions(String raw) {
        String url = raw.trim().replaceAll("[\\t\\r\\n]", "");
        int hash = url.indexOf('#');
        if (hash >= 0) url = url.substring(0, hash);
        url = unescapeAll(new String(url.getBytes(StandardCharsets.UTF_8), StandardCharsets.ISO_8859_1));
        if (!url.matches("(?i)^[a-z][a-z0-9+.-]*://.*")) url = "http://" + url;
        int schemeEnd = url.indexOf("://") + 3;
        String rest = url.substring(schemeEnd);
        int slash = indexOfAny(rest, "/?");
        String host = slash < 0 ? rest : rest.substring(0, slash);
        String pathQuery = slash < 0 ? "/" : rest.substring(slash);
        if (!pathQuery.startsWith("/")) pathQuery = "/" + pathQuery;
        int at = host.lastIndexOf('@');
        if (at >= 0) host = host.substring(at + 1);
        int colon = host.lastIndexOf(':');
        if (colon >= 0 && !host.contains("]")) host = host.substring(0, colon);
        host = host.toLowerCase(Locale.ROOT).replaceAll("^\\.+|\\.+$", "").replaceAll("\\.{2,}", ".");
        String ip = host.isEmpty() ? null : LinkAnalyzer.ParsedUrl.parseIpv4(host);
        if (ip != null) host = ip;   // spec: 3279880203 / 0xC37F000B -> 195.127.0.11
        else try { host = java.net.IDN.toASCII(new String(host.getBytes(StandardCharsets.ISO_8859_1), StandardCharsets.UTF_8)).toLowerCase(Locale.ROOT); } catch (Exception ignored) {}

        String path = pathQuery, query = null;
        int qm = pathQuery.indexOf('?');
        if (qm >= 0) { path = pathQuery.substring(0, qm); query = pathQuery.substring(qm + 1); }
        path = normalizePath(path);
        path = escape(path);
        if (query != null) query = escape(query);
        host = escape(host);

        List<String> hosts = new ArrayList<String>();
        hosts.add(host);
        if (!host.matches("^\\d+\\.\\d+\\.\\d+\\.\\d+$")) {
            String[] parts = host.split("\\.");
            int start = Math.max(1, parts.length - 5);
            for (int i = start; i <= parts.length - 2 && hosts.size() < 5; i++) {
                StringBuilder b = new StringBuilder();
                for (int k = i; k < parts.length; k++) { if (b.length() > 0) b.append('.'); b.append(parts[k]); }
                if (!hosts.contains(b.toString())) hosts.add(b.toString());
            }
        }
        List<String> paths = new ArrayList<String>();
        if (query != null) paths.add(path + "?" + query);
        paths.add(path);
        String[] comps = path.split("/");
        StringBuilder acc = new StringBuilder("/");
        if (!paths.contains("/")) paths.add("/");
        for (int i = 1; i < comps.length - 1 && paths.size() < 6; i++) {
            if (comps[i].isEmpty()) continue;
            acc.append(comps[i]).append('/');
            if (!paths.contains(acc.toString())) paths.add(acc.toString());
        }
        List<String> out = new ArrayList<String>();
        for (String h : hosts) for (String p : paths) out.add(h + p);
        return out;
    }

    private static int indexOfAny(String s, String chars) {
        for (int i = 0; i < s.length(); i++) if (chars.indexOf(s.charAt(i)) >= 0) return i;
        return -1;
    }

    private static String normalizePath(String path) {
        List<String> out = new ArrayList<String>();
        String[] segs = path.split("/", -1);
        for (int i = 0; i < segs.length; i++) {
            String s = segs[i];
            if (s.equals(".")) continue;
            if (s.equals("..")) { if (!out.isEmpty()) out.remove(out.size() - 1); continue; }
            if (s.isEmpty() && i != segs.length - 1) continue;
            out.add(s);
        }
        StringBuilder b = new StringBuilder();
        for (String s : out) b.append('/').append(s);
        String r = b.length() == 0 ? "/" : b.toString();
        if (path.endsWith("/") && !r.endsWith("/")) r += "/";
        return r;
    }

    private static String unescapeAll(String s) {
        for (int i = 0; i < 10; i++) {
            String u = unescapeOnce(s);
            if (u.equals(s)) break;
            s = u;
        }
        return s;
    }

    private static String unescapeOnce(String s) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        byte[] b = s.getBytes(StandardCharsets.ISO_8859_1);
        for (int i = 0; i < b.length; i++) {
            if (b[i] == '%' && i + 2 < b.length && isHex(b[i + 1]) && isHex(b[i + 2])) {
                out.write(Integer.parseInt(new String(b, i + 1, 2, StandardCharsets.ISO_8859_1), 16));
                i += 2;
            } else out.write(b[i]);
        }
        return new String(out.toByteArray(), StandardCharsets.ISO_8859_1);
    }

    private static boolean isHex(byte c) { return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F'); }

    private static String escape(String s) {
        StringBuilder b = new StringBuilder();
        for (byte x : s.getBytes(StandardCharsets.ISO_8859_1)) {
            int c = x & 0xff;
            if (c <= 32 || c >= 127 || c == '#' || c == '%') b.append(String.format(Locale.ROOT, "%%%02X", c));
            else b.append((char) c);
        }
        return b.toString();
    }
}
