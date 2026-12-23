package com.kira.mobile;

import android.content.Context;
import android.content.SharedPreferences;
import android.net.Uri;
import android.provider.DocumentsContract;

import org.json.JSONArray;
import org.json.JSONObject;

import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.InputStream;
import java.io.OutputStream;
import java.util.ArrayList;
import java.util.List;

/**
 * Moves a dangerous file into app-private storage (not readable by other apps, never executed)
 * and removes the original. Bytes are XOR-masked so the copy cannot be opened or installed by accident.
 */
final class Quarantine {
    static final class Item { String id, name, sha256, reason, verdict; long time, size; }
    private static final byte MASK = (byte) 0x5A;
    private final Context context;
    private final SharedPreferences prefs;

    Quarantine(Context c) {
        context = c.getApplicationContext();
        prefs = context.getSharedPreferences("kira_quarantine", Context.MODE_PRIVATE);
    }

    private File dir() { File d = new File(context.getFilesDir(), "quarantine"); d.mkdirs(); return d; }

    /** Bigger files are not moved: the copy would fill the phone. */
    static final long MAX = 2L * 1024 * 1024 * 1024;

    /**
     * 3.0.0: the copy is written to the storage, read back and compared (size and SHA-256), then the list is saved, and only after
     * all that the original is deleted. Any problem before = error, nothing deleted.
     * @return true if the original was deleted as well.
     */
    boolean isolate(Uri source, Verdict v) throws Exception {
        synchronized (Quarantine.class) {
            // 2.9.0: the original could not be deleted last time and was found again: one good copy is enough
            if (!has(v.target, v.sha256)) copyIn(source, v);
        }
        allowRestored(v.sha256, false);
        try {
            if ("file".equals(source.getScheme())) return new File(source.getPath()).delete();
            return DocumentsContract.deleteDocument(context.getContentResolver(), source);
        } catch (Exception ignored) { return false; }
    }

    private boolean has(String name, String sha256) {
        if (sha256 == null) return false;
        for (Item i : list()) if (sha256.equalsIgnoreCase(i.sha256) && String.valueOf(name).equals(i.name)) {
            File f = new File(dir(), i.id + ".q");
            try { if (f.isFile() && sha256.equalsIgnoreCase(SafeCopy.hash(f, MASK))) return true; } catch (Exception ignored) {}
        }
        return false;
    }

    private void copyIn(Uri source, Verdict v) throws Exception {
        String id = Long.toHexString(System.nanoTime());
        File target = new File(dir(), id + ".q");
        SafeCopy.Done done;
        try (InputStream in = context.getContentResolver().openInputStream(source)) {
            if (in == null) throw new IllegalStateException("fișierul nu poate fi deschis");
            done = SafeCopy.store(in, target, MASK, MAX, v.sha256);
        }
        JSONArray all = load();
        JSONObject o = new JSONObject();
        o.put("id", id); o.put("name", v.target); o.put("sha256", done.sha256); o.put("reason", v.reasons.isEmpty() ? v.levelText() : v.reasons.get(0));
        o.put("time", System.currentTimeMillis()); o.put("size", done.size);
        o.put("verdict", v.toJson().toString());          // so that a restored file shows again as what it was
        all.put(o);
        if (!prefs.edit().putString("items", all.toString()).commit()) { target.delete(); throw new IllegalStateException("lista carantinei nu a putut fi salvată"); }
    }

    /** Files the user restored on purpose: still shown as threats, but not isolated again by themselves. */
    static boolean wasRestored(Context c, String sha256) {
        return sha256 != null && c.getApplicationContext().getSharedPreferences("kira_quarantine", Context.MODE_PRIVATE).getStringSet("restored", new java.util.HashSet<String>()).contains(sha256);
    }

    private void allowRestored(String sha256, boolean on) {
        if (sha256 == null) return;
        java.util.Set<String> s = new java.util.HashSet<String>(prefs.getStringSet("restored", new java.util.HashSet<String>()));
        if (on ? s.add(sha256) : s.remove(sha256)) prefs.edit().putStringSet("restored", s).apply();
    }

    List<Item> list() {
        List<Item> out = new ArrayList<Item>();
        JSONArray all = load();
        for (int i = 0; i < all.length(); i++) {
            JSONObject o = all.optJSONObject(i);
            if (o == null) continue;
            Item it = new Item();
            it.id = o.optString("id"); it.name = o.optString("name"); it.sha256 = o.optString("sha256");
            it.reason = o.optString("reason"); it.time = o.optLong("time"); it.size = o.optLong("size");
            it.verdict = o.isNull("verdict") ? null : o.optString("verdict", null);
            out.add(it);
        }
        return out;
    }

    void delete(String id) { synchronized (Quarantine.class) { deleteItem(id); } }

    private void deleteItem(String id) {
        JSONArray all = load(), keep = new JSONArray();
        for (int i = 0; i < all.length(); i++) {
            JSONObject o = all.optJSONObject(i);
            if (o != null && !id.equals(o.optString("id"))) keep.put(o);
        }
        prefs.edit().putString("items", keep.toString()).commit();
        new File(dir(), id + ".q").delete();
    }

    /**
     * Writes the original bytes back to a location the user picked (ACTION_CREATE_DOCUMENT), then reads the new file and compares it.
     * @return false when the new file could not be checked (some cloud apps): then the copy stays in quarantine too
     */
    boolean restoreTo(Item it, Uri destination) throws Exception {
        File q = new File(dir(), it.id + ".q");
        if (!q.isFile()) throw new IllegalStateException("copia nu mai există");
        final boolean before = wasRestored(context, it.sha256);
        allowRestored(it.sha256, true);                       // before the file appears: the automatic check sees it at once
        boolean written = false;
        try {
            SafeCopy.Done d;
            try (android.os.ParcelFileDescriptor p = context.getContentResolver().openFileDescriptor(destination, "w")) {
                if (p == null) throw new IllegalStateException("destinația nu poate fi scrisă");
                try (OutputStream out = new FileOutputStream(p.getFileDescriptor())) {
                    d = SafeCopy.unmask(q, MASK, out);
                    try { p.getFileDescriptor().sync(); } catch (java.io.IOException ignored) {}      // not every destination can do this
                }
            }
            if (it.size > 0 && it.size != d.size) throw new IllegalStateException("copia din carantină e deteriorată");
            String back;
            try (InputStream in = context.getContentResolver().openInputStream(destination)) {
                if (in == null) { written = true; return false; }
                back = Hashing.sha256(in, null, null, null);
            } catch (Exception e) { written = true; return false; }
            if (!back.equals(d.sha256)) throw new IllegalStateException("fișierul scris nu este identic cu cel din carantină. Copia a rămas în carantină");
            written = true;
        } finally { if (!written && !before) allowRestored(it.sha256, false); }       // a restore that failed must not switch off the protection for this file
        delete(it.id);
        return true;
    }

    private JSONArray load() {
        try { return new JSONArray(prefs.getString("items", "[]")); } catch (Exception e) { return new JSONArray(); }
    }
}
