package com.kira.mobile;

import android.content.Context;
import android.database.sqlite.SQLiteDatabase;
import android.net.Uri;

import java.io.BufferedReader;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.net.HttpURLConnection;
import java.net.IDN;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.text.SimpleDateFormat;
import java.util.ArrayList;
import java.util.Date;
import java.util.List;
import java.util.Locale;
import java.util.regex.Pattern;
import java.util.zip.GZIPInputStream;

/**
 * Downloads complete public lists to the phone. Only whole files are fetched, so the providers learn
 * nothing about what the user has installed, opened or visited. No user data is ever uploaded.
 */
public final class SignatureUpdater {
    public interface Progress { void step(String text); }

    private static final Pattern DOMAIN = Pattern.compile("^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\\.)+(?:[a-z]{2,63}|xn--[a-z0-9-]{2,59})$");
    private static final Pattern SHA256 = Pattern.compile("^[0-9a-f]{64}$");
    private static final String HAGEZI = "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/";

    private final Context context;
    private final KiraDatabase db;

    /** 3.0.0 limits: the biggest list used today (ThreatFox, complete) is well below them. */
    private static final long MAX_LIST = 512L * 1024 * 1024;
    private static final int MAX_LINE = 64 * 1024, MAX_ENTRIES = 5000000;

    private static BufferedReader reader(InputStream in) {
        return new BufferedReader(new InputStreamReader(new SafeCopy.Guarded(in, MAX_LIST, MAX_LINE), StandardCharsets.UTF_8));
    }

    private static void full(int n) { if (n > MAX_ENTRIES) throw new IllegalStateException("lista are prea multe intrări"); }

    public SignatureUpdater(Context c) { context = c.getApplicationContext(); db = KiraDatabase.get(context); }

    /** @return human readable summary. Throws only if nothing at all could be updated. */
    public String updateAll(Progress p) throws Exception {
        List<String> ok = new ArrayList<String>(), failed = new ArrayList<String>();
        domainFeed(p, "threat", HAGEZI + "tif.medium-onlydomains.txt", "Site-uri malware/phishing", ok, failed);
        domainFeed(p, "scam", HAGEZI + "fake-onlydomains.txt", "Magazine false / înșelătorii", ok, failed);
        if (Prefs.filterAdult(context)) domainFeed(p, "adult", HAGEZI + "nsfw-onlydomains.txt", "Filtru adulți", ok, failed);
        if (Prefs.filterGambling(context)) domainFeed(p, "gambling", HAGEZI + "gambling.medium-onlydomains.txt", "Filtru jocuri de noroc", ok, failed);
        String key = Prefs.bazaarKey(context);
        if (!key.isEmpty()) {
            try {
                p.step("Descarc semnăturile MalwareBazaar (ultimele 48h)…");
                int n = bazaarRecent(key);
                ok.add("MalwareBazaar: +" + n + " semnături");
            } catch (Exception e) { failed.add("MalwareBazaar (" + e.getMessage() + ")"); }
        }
        if (!key.isEmpty()) {
            abuseFeed(p, "urlhaus", "https://urlhaus-api.abuse.ch/v2/files/exports/" + Uri.encode(key) + "/recent.csv", null,
                "URLhaus (linkuri care distribuie malware)", ok, failed);
            abuseFeed(p, "threatfox", "https://threatfox-api.abuse.ch/v2/files/exports/" + Uri.encode(key) + "/recent.csv",
                "https://threatfox-api.abuse.ch/v2/files/exports/" + Uri.encode(key) + "/full.csv.zip",
                "ThreatFox (servere de comandă, phishing, malware)", ok, failed);
        }
        String stamp = new SimpleDateFormat("yyyy-MM-dd HH:mm", Locale.ROOT).format(new Date());
        if (!ok.isEmpty()) { db.setMeta("last_update", stamp); Prefs.of(context).edit().putLong("db_updated_at", System.currentTimeMillis()).apply(); }
        KiraDatabase.invalidateStats(context);
        StringBuilder b = new StringBuilder();
        for (String s : ok) b.append("✓ ").append(s).append('\n');
        for (String s : failed) b.append("✗ ").append(s).append('\n');
        if (ok.isEmpty()) throw new IllegalStateException(b.toString().trim());
        return b.toString().trim();
    }

    private void domainFeed(Progress p, String category, String url, String label, List<String> ok, List<String> failed) {
        p.step("Descarc: " + label + "…");
        SQLiteDatabase w = null; boolean success = false; int n = 0;
        try {
            HttpURLConnection c = open(url);
            try (BufferedReader r = reader(c.getInputStream())) {
                List<String> domains = new ArrayList<String>();
                String line;
                while ((line = r.readLine()) != null) {
                    String d = cleanDomain(line);
                    if (d != null) { domains.add(d); full(domains.size()); }
                }
                if (domains.size() < 100) throw new IllegalStateException("listă prea mică");
                p.step("Salvez " + domains.size() + " domenii (" + label + ")…");
                w = db.beginBulk();
                KiraDatabase.deleteDomainSource(w, "feed:" + category);
                for (String d : domains) {
                    KiraDatabase.putDomain(w, d, category, "feed:" + category);
                    if (++n % 5000 == 0) w.yieldIfContendedSafely();   // let other work in between chunks
                }
                success = true;
            } finally { c.disconnect(); }
            ok.add(label + ": " + n + " domenii");
        } catch (Exception e) {
            failed.add(label + " (" + e.getMessage() + ")");
        } finally {
            if (w != null) db.endBulk(w, success);
        }
    }

    /**
     * Big platforms where criminals only rent a corner (a GitHub repo, a Google Drive file): URLhaus lists the
     * exact link, but Kira stores whole domains, so these hosts are never added (blocking them would break the web).
     */
    private static final String[] SHARED_HOSTS = {
        "github.com", "githubusercontent.com", "github.io", "gitlab.com", "bitbucket.org", "sourceforge.net",
        "google.com", "googleusercontent.com", "googleapis.com", "appspot.com", "goo.gl", "web.app", "firebaseapp.com",
        "dropbox.com", "dropboxusercontent.com", "onedrive.live.com", "1drv.ms", "live.com", "sharepoint.com", "microsoft.com", "windows.net",
        "amazonaws.com", "cloudfront.net", "azureedge.net", "discord.com", "discordapp.com", "discordapp.net", "telegram.org", "t.me",
        "mediafire.com", "mega.nz", "pastebin.com", "archive.org", "workers.dev", "pages.dev", "r2.dev", "vercel.app", "netlify.app",
        "herokuapp.com", "ngrok.io", "ngrok-free.app", "yandex.ru", "disk.yandex.ru", "box.com", "wetransfer.com", "transfer.sh",
        "facebook.com", "fbcdn.net", "whatsapp.net", "apple.com", "icloud.com", "cdn.jsdelivr.net", "jsdelivr.net", "unpkg.com",
        "bit.ly", "tinyurl.com", "duckdns.org", "no-ip.com", "ddns.net",
    };

    private static boolean shared(String host) {
        for (String h : SHARED_HOSTS) if (host.equals(h) || host.endsWith("." + h)) return true;
        return false;
    }

    /** URLhaus / ThreatFox CSV export (abuse.ch Auth-Key): domains of malicious links + ThreatFox SHA-256 hashes. */
    private void abuseFeed(Progress p, String feed, String url, String fallbackZip, String label, List<String> ok, List<String> failed) {
        p.step("Descarc: " + label + "…");
        java.util.Set<String> domains = new java.util.LinkedHashSet<String>();
        List<String[]> hashes = new ArrayList<String[]>();
        try {
            HttpURLConnection c;
            InputStream in;
            try { c = open(url); in = c.getInputStream(); }
            catch (Exception first) {
                if (fallbackZip == null) throw first;
                c = open(fallbackZip);
                java.util.zip.ZipInputStream z = new java.util.zip.ZipInputStream(c.getInputStream());
                if (z.getNextEntry() == null) throw new IllegalStateException("arhivă goală");
                in = z;
            }
            try (BufferedReader r = reader(in)) {
                String line;
                while ((line = r.readLine()) != null) {
                    if (line.startsWith("#") || line.trim().isEmpty()) continue;
                    full(domains.size() + hashes.size());
                    String[] f = splitCsv(line);
                    String value, type, name = null;
                    if ("urlhaus".equals(feed)) { if (f.length < 3) continue; value = f[2]; type = "url"; }
                    else { if (f.length < 4) continue; value = f[2]; type = f[3].toLowerCase(Locale.ROOT); name = f.length > 7 ? f[7] : null; }
                    if ("sha256_hash".equals(type)) {
                        String h = value.toLowerCase(Locale.ROOT);
                        if (SHA256.matcher(h).matches()) hashes.add(new String[]{h, name == null || name.isEmpty() ? "Malware (ThreatFox)" : name + " (ThreatFox)"});
                        continue;
                    }
                    if (!"url".equals(type) && !"domain".equals(type)) continue;
                    String host;
                    if ("domain".equals(type)) host = cleanDomain(value);
                    else {
                        LinkAnalyzer.ParsedUrl u = LinkAnalyzer.ParsedUrl.parse(value);
                        host = u == null || u.ipv4 != null || u.ipv6 || u.localName ? null : cleanDomain(u.host);
                    }
                    if (host != null && !shared(host)) domains.add(host);
                }
            } finally { c.disconnect(); }
            if (domains.isEmpty() && hashes.isEmpty()) throw new IllegalStateException("listă goală — verifică Auth-Key");
            p.step("Salvez " + label + "…");
            SQLiteDatabase w = db.beginBulk(); boolean success = false; int n = 0;
            try {
                KiraDatabase.deleteDomainSource(w, "feed:" + feed);
                for (String d : domains) { KiraDatabase.putDomain(w, d, "threat", "feed:" + feed); if (++n % 5000 == 0) w.yieldIfContendedSafely(); }
                for (String[] h : hashes) { KiraDatabase.putHash(w, h[0], h[1], "ThreatFox"); if (++n % 5000 == 0) w.yieldIfContendedSafely(); }
                success = true;
            } finally { db.endBulk(w, success); }
            ok.add(label + ": " + domains.size() + " domenii" + (hashes.isEmpty() ? "" : ", " + hashes.size() + " semnături"));
        } catch (Exception e) {
            failed.add(label + " (" + e.getMessage() + ")");
        }
    }

    private int bazaarRecent(String key) throws Exception {
        HttpURLConnection c = open("https://mb-api.abuse.ch/v2/files/exports/" + Uri.encode(key) + "/recent.csv");
        SQLiteDatabase w = null; boolean success = false; int n = 0;
        try (BufferedReader r = reader(c.getInputStream())) {
            w = db.beginBulk();
            String line;
            while ((line = r.readLine()) != null) {
                if (line.startsWith("#") || line.trim().isEmpty()) continue;
                String[] f = splitCsv(line);
                if (f.length < 9) continue;
                String sha = f[1].toLowerCase(Locale.ROOT);
                if (!SHA256.matcher(sha).matches()) continue;
                String type = f[6], family = f[8];
                String name = ("n/a".equalsIgnoreCase(family) || family.isEmpty() ? "Malware" : family) + (type.isEmpty() ? "" : " (" + type + ")");
                KiraDatabase.putHash(w, sha, name, "MalwareBazaar");
                if (++n % 5000 == 0) w.yieldIfContendedSafely();
            }
            success = n > 0;
        } finally {
            if (w != null) db.endBulk(w, success);
            c.disconnect();
        }
        if (n == 0) throw new IllegalStateException("niciun rezultat — verifică Auth-Key");
        return n;
    }

    /** Imports a list the user copied to the phone (offline update). Lines: sha256 [name] or a domain. */
    public String importFile(InputStream raw, String fileName) throws Exception {
        InputStream in = fileName != null && fileName.toLowerCase(Locale.ROOT).endsWith(".gz") ? new GZIPInputStream(raw) : raw;
        int hashes = 0, domains = 0;
        SQLiteDatabase w = db.beginBulk(); boolean success = false;
        try (BufferedReader r = reader(in)) {
            String line;
            while ((line = r.readLine()) != null) {
                line = line.trim();
                full(hashes + domains);
                if (line.isEmpty() || line.startsWith("#")) continue;
                String[] parts = line.split("[\\s,;]+", 2);
                String first = parts[0].replace("\"", "").toLowerCase(Locale.ROOT);
                if (SHA256.matcher(first).matches()) {
                    KiraDatabase.putHash(w, first, parts.length > 1 ? parts[1].trim() : "Import manual", "import");
                    if (++hashes % 5000 == 0) w.yieldIfContendedSafely();
                } else {
                    String d = cleanDomain(line);
                    if (d == null) d = cleanDomain(first);            // "domain,comment"
                    if (d != null) { KiraDatabase.putDomain(w, d, "threat", "import"); if (++domains % 5000 == 0) w.yieldIfContendedSafely(); }
                }
            }
            success = true;
        } finally { db.endBulk(w, success); }
        KiraDatabase.invalidateStats(context);
        return "Importate: " + hashes + " semnături de fișiere, " + domains + " domenii periculoase.";
    }

    private static HttpURLConnection open(String url) throws Exception {
        HttpURLConnection c = NetLog.open(url, "Actualizare liste de semnături / site-uri periculoase", "nimic despre tine: se descarcă lista întreagă" + (url.contains("abuse.ch") ? " (cu cheia ta abuse.ch)" : ""));
        c.setConnectTimeout(20000); c.setReadTimeout(60000);
        c.setRequestProperty("User-Agent", "Kira-Updater");
        c.setUseCaches(false);
        int code = c.getResponseCode();
        if (code != 200) { c.disconnect(); throw new IllegalStateException("HTTP " + code); }
        return c;
    }

    static String cleanDomain(String line) {
        String x = line.trim().toLowerCase(Locale.ROOT);
        if (x.isEmpty() || x.startsWith("#") || x.startsWith("!")) return null;
        if (x.startsWith("||")) { x = x.substring(2); int e = x.indexOf('^'); if (e >= 0) x = x.substring(0, e); }
        String[] parts = x.split("\\s+");
        x = parts.length > 1 && (parts[0].equals("0.0.0.0") || parts[0].equals("127.0.0.1")) ? parts[1] : parts[0];
        if (x.startsWith("*.")) x = x.substring(2);
        if (x.startsWith("www.")) x = x.substring(4);
        if (x.endsWith(".")) x = x.substring(0, x.length() - 1);
        try { x = IDN.toASCII(x).toLowerCase(Locale.ROOT); } catch (Exception e) { return null; }
        return DOMAIN.matcher(x).matches() ? x : null;
    }

    private static String[] splitCsv(String line) {
        List<String> out = new ArrayList<String>();
        StringBuilder cur = new StringBuilder(); boolean q = false;
        for (int i = 0; i < line.length(); i++) {
            char ch = line.charAt(i);
            if (ch == '"') q = !q;
            else if (ch == ',' && !q) { out.add(cur.toString().trim()); cur.setLength(0); }
            else cur.append(ch);
        }
        out.add(cur.toString().trim());
        return out.toArray(new String[0]);
    }
}
