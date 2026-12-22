package com.kira.mobile;

import android.content.ContentValues;
import android.content.Context;
import android.content.SharedPreferences;
import android.database.Cursor;
import android.database.DatabaseUtils;
import android.database.sqlite.SQLiteDatabase;
import android.database.sqlite.SQLiteOpenHelper;
import android.util.Log;

import java.io.File;
import java.io.FileOutputStream;
import java.io.InputStream;
import java.io.OutputStream;
import java.util.LinkedHashSet;
import java.util.Locale;
import java.util.Set;

/**
 * Single local SQLite store for every offline signature:
 *  - hashes:   SHA-256 of known malicious files (any type, APK included)
 *  - certs:    SHA-256 (or SHA-1, Echap list) of signing certificates used by known malware
 *  - packages: package names of known malicious apps
 *  - domains:  malicious / phishing / scam / optional content-filter domains
 * Nothing in this class touches the network.
 */
public final class KiraDatabase extends SQLiteOpenHelper {
    private static final String TAG = "Kira";
    public static final String NAME = "kira.db";
    /** Change when a new bundled database must replace the installed copy. */
    private static final String BUNDLED_ASSET = "database/kira.db";
    private static final int SCHEMA = 2;

    private static KiraDatabase instance;

    public static synchronized KiraDatabase get(Context context) {
        if (instance == null) {
            Context app = context.getApplicationContext();
            installBundled(app);
            instance = new KiraDatabase(app);
            if (Prefs.of(app).getBoolean("pack_reapply", false)) Workers.UPDATE.execute(() -> {
                try { KnowledgePacks.apply(app); Prefs.of(app).edit().remove("pack_reapply").apply(); }
                catch (Throwable e) { Log.w(TAG, "pack not applied", e); }      // tried again at the next start
            });
        }
        return instance;
    }

    private KiraDatabase(Context c) {
        super(c, NAME, null, SCHEMA);
        // 2.1.3: write-ahead log. Readers (screens, scans, web filter) never wait for a signature update that is writing.
        setWriteAheadLoggingEnabled(true);
    }

    static void createSchema(SQLiteDatabase db) {
        db.execSQL("CREATE TABLE IF NOT EXISTS hashes(sha256 TEXT PRIMARY KEY, name TEXT, source TEXT) WITHOUT ROWID");
        db.execSQL("CREATE TABLE IF NOT EXISTS certs(sha256 TEXT PRIMARY KEY, name TEXT, source TEXT) WITHOUT ROWID");
        db.execSQL("CREATE TABLE IF NOT EXISTS packages(name TEXT PRIMARY KEY, label TEXT, source TEXT) WITHOUT ROWID");
        db.execSQL("CREATE TABLE IF NOT EXISTS domains(domain TEXT NOT NULL, category TEXT NOT NULL, source TEXT, PRIMARY KEY(domain, category)) WITHOUT ROWID");
        db.execSQL("CREATE TABLE IF NOT EXISTS metadata(key TEXT PRIMARY KEY, value TEXT)");
        // EICAR test files are always present, whatever database was installed or imported.
        for (String[] e : EICAR) db.execSQL("INSERT OR IGNORE INTO hashes VALUES(?,?,?)", new Object[]{e[0], e[1], "eicar.org"});
    }

    /** Official EICAR test files (harmless), published by eicar.org. */
    static final String[][] EICAR = {
        {"275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f", "EICAR-Test-File (test inofensiv)"},
        {"2546dcffc5ad854d4ddc64fbf056871cd5a00f2471cb7a5bfd4ac23b6e9eedad", "EICAR-Test-File în arhivă ZIP (test inofensiv)"},
        {"e1105070ba828007508566e28a2b8d4c65d192e9eaf3b7868382b7cae747b397", "EICAR-Test-File în arhivă ZIP dublă (test inofensiv)"},
    };

    @Override public void onCreate(SQLiteDatabase db) { createSchema(db); }
    @Override public void onUpgrade(SQLiteDatabase db, int o, int n) { createSchema(db); }
    @Override public void onOpen(SQLiteDatabase db) { if (!db.isReadOnly()) createSchema(db); }

    /** Copies the database shipped inside the APK on first run and after every app update. */
    private static void installBundled(Context context) {
        SharedPreferences p = Prefs.of(context);
        String marker = BuildInfo.versionCode(context) + ":" + BuildInfo.lastUpdate(context);
        if (marker.equals(p.getString("bundled_db_marker", ""))) return;
        File target = context.getDatabasePath(NAME);
        File parent = target.getParentFile();
        if (parent != null && !parent.exists()) parent.mkdirs();
        File tmp = new File(parent, NAME + ".tmp");
        try (InputStream in = context.getAssets().open(BUNDLED_ASSET);
             OutputStream out = new FileOutputStream(tmp)) {
            byte[] buf = new byte[65536]; int n;
            while ((n = in.read(buf)) > 0) out.write(buf, 0, n);
        } catch (Exception e) {
            Log.w(TAG, "No bundled database; starting with an empty one", e);
            tmp.delete();
            p.edit().putString("bundled_db_marker", marker).apply();
            return;
        }
        SQLiteDatabase check = null;
        try {
            check = SQLiteDatabase.openDatabase(tmp.getPath(), null, SQLiteDatabase.OPEN_READONLY);
            try (Cursor c = check.rawQuery("PRAGMA quick_check", null)) {
                if (!c.moveToFirst() || !"ok".equalsIgnoreCase(c.getString(0))) throw new IllegalStateException("integrity");
            }
            check.close(); check = null;
            if (target.exists()) keepUserRows(tmp, target);
            new File(parent, NAME + "-journal").delete();
            new File(parent, NAME + "-wal").delete();
            new File(parent, NAME + "-shm").delete();
            if (target.exists() && !target.delete()) throw new IllegalStateException("cannot replace db");
            new File(parent, NAME + "-wal").delete();
            new File(parent, NAME + "-shm").delete();
            if (!tmp.renameTo(target)) throw new IllegalStateException("cannot rename db");
            // 2.9.0: the lists of the installed Knowledge Pack live in the replaced file: copied again at the first use
            p.edit().remove("db_stats").remove("db_updated_at").putBoolean("pack_reapply", KnowledgePacks.active(context) != null)
                .putString("bundled_db_marker", marker).apply();
        } catch (Exception e) {
            Log.e(TAG, "Bundled database invalid", e);
            if (check != null) check.close();
            tmp.delete();
        }
    }

    /** 2.9.0: an update of Kira brings a new database; what the user imported or downloaded with their own key moves into it. */
    private static void keepUserRows(File fresh, File old) {
        try (SQLiteDatabase db = SQLiteDatabase.openDatabase(fresh.getPath(), null, SQLiteDatabase.OPEN_READWRITE)) {
            db.execSQL("ATTACH DATABASE ? AS old", new Object[]{old.getPath()});
            String own = " WHERE source IN ('import','MalwareBazaar','ThreatFox','feed:urlhaus','feed:threatfox')";
            db.beginTransaction();
            try {
                db.execSQL("INSERT OR IGNORE INTO hashes(sha256,name,source) SELECT sha256,name,source FROM old.hashes" + own);
                db.execSQL("INSERT OR IGNORE INTO domains(domain,category,source) SELECT domain,category,source FROM old.domains" + own);
                db.setTransactionSuccessful();
            } finally { db.endTransaction(); }
            db.execSQL("DETACH DATABASE old");
        } catch (Exception e) { Log.w(TAG, "user rows not kept", e); }
    }

    // ---------------------------------------------------------------- lookups

    public String findHash(String sha256) {
        if (sha256 == null) return null;
        try (Cursor c = getReadableDatabase().rawQuery("SELECT COALESCE(name,'') FROM hashes WHERE sha256=?",
                new String[]{sha256.toLowerCase(Locale.ROOT)})) {
            return c.moveToFirst() ? nonEmpty(c.getString(0), "Malware cunoscut") : null;
        }
    }

    /** Raw "source" column of a table row, or null. */
    private String source(String sql, String key) {
        try (Cursor c = getReadableDatabase().rawQuery(sql, new String[]{key})) { return c.moveToFirst() ? c.getString(0) : null; }
        catch (Throwable e) { return null; }
    }
    public String hashSource(String sha) { return sha == null ? null : source("SELECT source FROM hashes WHERE sha256=?", sha.toLowerCase(Locale.ROOT)); }
    public String certSource(String sha) { return sha == null ? null : source("SELECT source FROM certs WHERE sha256=?", sha.toLowerCase(Locale.ROOT)); }
    public String packageSource(String pkg) { return pkg == null ? null : source("SELECT source FROM packages WHERE name=?", pkg); }

    /** Source of a domain verdict (the host or one of its parents) for a category. */
    public String domainSource(String host, String category) {
        if (host == null) return null;
        String h = host.toLowerCase(Locale.ROOT);
        while (h.indexOf('.') > 0) {
            try (Cursor c = getReadableDatabase().rawQuery("SELECT source FROM domains WHERE domain=? AND category=?", new String[]{h, category})) {
                if (c.moveToFirst()) return c.getString(0);
            } catch (Throwable e) { return null; }
            h = h.substring(h.indexOf('.') + 1);
        }
        return null;
    }

    /** Human name of a database source tag. */
    static String sourceName(String tag) {
        if (tag == null || tag.isEmpty()) return "Baza de semnături Kira";
        String t = tag.toLowerCase(Locale.ROOT);
        if (t.contains("malwarebazaar")) return "MalwareBazaar (abuse.ch)";
        if (t.contains("threatfox")) return "ThreatFox (abuse.ch)";
        if (t.contains("urlhaus")) return "URLhaus (abuse.ch)";
        if (t.contains("eicar")) return "EICAR (fișier de test standard)";
        if (spySource(t)) return "Echap – stalkerware-indicators (CC BY 4.0)";
        if (t.equals("import")) return "Import manual";
        if (t.equals("pack")) return "Pachet de cunoștințe Kira";
        if (t.equals("feed:threat")) return "HaGeZi Threat Intelligence";
        if (t.equals("feed:scam")) return "HaGeZi Fake (magazine false)";
        if (t.equals("feed:adult")) return "HaGeZi NSFW";
        if (t.equals("feed:gambling")) return "HaGeZi Gambling";
        return tag;
    }

    /** 2.8.0: spy apps from the Echap list; "dual" = tools that are also used openly (anti-theft, GPS trackers). */
    static final String SPY = "echap", SPY_DUAL = "echap-dual";
    static boolean spySource(String tag) { return SPY.equals(tag) || SPY_DUAL.equals(tag); }

    public String findCert(String sha256) {
        if (sha256 == null) return null;
        try (Cursor c = getReadableDatabase().rawQuery("SELECT COALESCE(name,'') FROM certs WHERE sha256=?",
                new String[]{sha256.toLowerCase(Locale.ROOT)})) {
            return c.moveToFirst() ? nonEmpty(c.getString(0), "Certificat folosit de malware") : null;
        }
    }

    public String findPackage(String pkg) {
        if (pkg == null) return null;
        try (Cursor c = getReadableDatabase().rawQuery("SELECT COALESCE(label,'') FROM packages WHERE name=?", new String[]{pkg})) {
            return c.moveToFirst() ? nonEmpty(c.getString(0), "Pachet malware cunoscut") : null;
        }
    }

    /** Returns categories of the host or any parent domain (a.b.example.com -> example.com). */
    public Set<String> domainCategories(String host) {
        Set<String> found = new LinkedHashSet<String>();
        if (host == null) return found;
        String h = host.toLowerCase(Locale.ROOT);
        SQLiteDatabase db = getReadableDatabase();
        while (h.indexOf('.') > 0) {
            try (Cursor c = db.rawQuery("SELECT category FROM domains WHERE domain=?", new String[]{h})) {
                while (c.moveToNext()) found.add(c.getString(0));
            }
            h = h.substring(h.indexOf('.') + 1);
        }
        return found;
    }

    /** Rows in one of Kira's own tables. The table name is never taken from outside: only these four constants. */
    public long count(String table) {
        final String t;
        switch (table == null ? "" : table) {
            case "hashes": t = "hashes"; break;
            case "certs": t = "certs"; break;
            case "packages": t = "packages"; break;
            case "domains": t = "domains"; break;
            default: return 0;
        }
        return DatabaseUtils.queryNumEntries(getReadableDatabase(), t);
    }

    /** All statistics in ONE pass over the domains table. Slow on big lists: call it only from a worker thread. */
    public long[] stats() {
        long[] out = new long[6]; // hashes, threat, scam, adult, gambling, all domains
        SQLiteDatabase db = getReadableDatabase();
        out[0] = DatabaseUtils.queryNumEntries(db, "hashes");
        try (Cursor c = db.rawQuery("SELECT category, COUNT(*) FROM domains GROUP BY category", null)) {
            while (c.moveToNext()) {
                String cat = c.getString(0); long n = c.getLong(1);
                out[5] += n;
                if ("threat".equals(cat)) out[1] = n; else if ("scam".equals(cat)) out[2] = n;
                else if ("adult".equals(cat)) out[3] = n; else if ("gambling".equals(cat)) out[4] = n;
            }
        }
        return out;
    }

    /** Cached statistics for the screens, or null when they still have to be computed. */
    static long[] cachedStats(Context c) {
        String s = Prefs.of(c).getString("db_stats", null);
        if (s == null) return null;
        String[] p = s.split(",");
        if (p.length != 6) return null;
        long[] out = new long[6];
        try { for (int i = 0; i < 6; i++) out[i] = Long.parseLong(p[i]); } catch (Exception e) { return null; }
        return out;
    }

    static void storeStats(Context c, long[] v) {
        StringBuilder b = new StringBuilder();
        for (int i = 0; i < v.length; i++) { if (i > 0) b.append(','); b.append(v[i]); }
        Prefs.of(c).edit().putString("db_stats", b.toString()).apply();
    }

    static void invalidateStats(Context c) { Prefs.of(c).edit().remove("db_stats").apply(); }

    public long countDomains(String category) {
        try (Cursor c = getReadableDatabase().rawQuery("SELECT COUNT(*) FROM domains WHERE category=?", new String[]{category})) {
            return c.moveToFirst() ? c.getLong(0) : 0;
        }
    }

    public String meta(String key) {
        try (Cursor c = getReadableDatabase().rawQuery("SELECT value FROM metadata WHERE key=?", new String[]{key})) {
            return c.moveToFirst() ? c.getString(0) : null;
        }
    }

    // ---------------------------------------------------------------- writes (used by the updater)

    public SQLiteDatabase beginBulk() {
        SQLiteDatabase db = getWritableDatabase();
        db.beginTransaction();
        return db;
    }

    public void endBulk(SQLiteDatabase db, boolean ok) {
        if (ok) db.setTransactionSuccessful();
        db.endTransaction();
    }

    public static void putHash(SQLiteDatabase db, String sha256, String name, String source) {
        ContentValues v = new ContentValues();
        v.put("sha256", sha256.toLowerCase(Locale.ROOT)); v.put("name", name); v.put("source", source);
        put(db, "hashes", "sha256", v);
    }

    public static void putDomain(SQLiteDatabase db, String domain, String category, String source) {
        ContentValues v = new ContentValues();
        v.put("domain", domain); v.put("category", category); v.put("source", source);
        db.insertWithOnConflict("domains", null, v, SQLiteDatabase.CONFLICT_IGNORE);
    }

    /**
     * Newer lists replace older rows, except the Echap ones: a spy app found by its Echap signature gets the careful advice
     * (removing it can alert the person who installed it), and a MalwareBazaar row for the same file must not lose that.
     */
    private static void put(SQLiteDatabase db, String table, String key, ContentValues v) {
        String[] arg = {v.getAsString(key), SPY, SPY_DUAL};
        if (db.update(table, v, key + "=? AND IFNULL(source,'') NOT IN (?,?)", arg) == 0) db.insertWithOnConflict(table, null, v, SQLiteDatabase.CONFLICT_IGNORE);
    }

    /** Used by the pack… methods: a row that is already in the bundled database stays as it is, so that removing the pack cannot delete it. */
    private static boolean has(SQLiteDatabase db, String table, String column, String key) {
        try (Cursor c = db.query(table, new String[]{column}, column + "=?", new String[]{key}, null, null, null)) { return c.moveToFirst(); }
    }
    static void packHash(SQLiteDatabase db, String sha, String name, String source) { if (!has(db, "hashes", "sha256", sha.toLowerCase(Locale.ROOT))) putHash(db, sha, name, source); }
    static void packPackage(SQLiteDatabase db, String pkg, String label, String source) { if (!has(db, "packages", "name", pkg)) putPackage(db, pkg, label, source); }
    static void packCert(SQLiteDatabase db, String sha, String name, String source) { if (!has(db, "certs", "sha256", sha.toLowerCase(Locale.ROOT))) putCert(db, sha, name, source); }

    public static void putPackage(SQLiteDatabase db, String pkg, String label, String source) {
        ContentValues v = new ContentValues();
        v.put("name", pkg); v.put("label", label); v.put("source", source);
        put(db, "packages", "name", v);
    }

    public static void putCert(SQLiteDatabase db, String sha256, String name, String source) {
        ContentValues v = new ContentValues();
        v.put("sha256", sha256.toLowerCase(Locale.ROOT)); v.put("name", name); v.put("source", source);
        put(db, "certs", "sha256", v);
    }

    /** 2.4.0: removes everything one source added (used when a Knowledge Pack is replaced or rolled back). */
    public static void deleteSource(SQLiteDatabase db, String source) {
        for (String t : new String[]{"hashes", "certs", "packages", "domains"}) db.delete(t, "source=?", new String[]{source});
    }

    public static void putMeta(SQLiteDatabase db, String key, String value) {
        ContentValues v = new ContentValues();
        v.put("key", key); v.put("value", value);
        db.insertWithOnConflict("metadata", null, v, SQLiteDatabase.CONFLICT_REPLACE);
    }

    public static void deleteDomainSource(SQLiteDatabase db, String source) {
        db.delete("domains", "source=?", new String[]{source});
    }

    public void setMeta(String key, String value) {
        ContentValues v = new ContentValues();
        v.put("key", key); v.put("value", value);
        getWritableDatabase().insertWithOnConflict("metadata", null, v, SQLiteDatabase.CONFLICT_REPLACE);
    }

    private static String nonEmpty(String s, String fallback) { return s == null || s.isEmpty() ? fallback : s; }
}
