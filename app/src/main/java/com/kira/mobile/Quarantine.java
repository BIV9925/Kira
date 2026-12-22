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
    static final class Item { String id, name, sha256, reason; long time, size; }
    private static final byte MASK = (byte) 0x5A;
    private final Context context;
    private final SharedPreferences prefs;

    Quarantine(Context c) {
        context = c.getApplicationContext();
        prefs = context.getSharedPreferences("kira_quarantine", Context.MODE_PRIVATE);
    }

    private File dir() { File d = new File(context.getFilesDir(), "quarantine"); d.mkdirs(); return d; }

    /** @return true if the original was deleted as well. */
    boolean isolate(Uri source, String name, String sha256, String reason) throws Exception {
        synchronized (Quarantine.class) {
            // 2.9.0: the original could not be deleted last time and was found again: one copy is enough
            if (!has(name, sha256)) copyIn(source, name, sha256, reason);
        }
        try {
            if ("file".equals(source.getScheme())) return new File(source.getPath()).delete();
            return DocumentsContract.deleteDocument(context.getContentResolver(), source);
        } catch (Exception ignored) { return false; }
    }

    private boolean has(String name, String sha256) {
        if (sha256 == null) return false;
        for (Item i : list()) if (sha256.equalsIgnoreCase(i.sha256) && String.valueOf(name).equals(i.name) && new File(dir(), i.id + ".q").isFile()) return true;
        return false;
    }

    private void copyIn(Uri source, String name, String sha256, String reason) throws Exception {
        String id = Long.toHexString(System.nanoTime());
        File target = new File(dir(), id + ".q");
        long size = 0;
        try (InputStream in = context.getContentResolver().openInputStream(source); OutputStream out = new FileOutputStream(target)) {
            if (in == null) throw new IllegalStateException("Fișierul nu poate fi deschis");
            byte[] buf = new byte[65536]; int n;
            while ((n = in.read(buf)) > 0) { for (int i = 0; i < n; i++) buf[i] ^= MASK; out.write(buf, 0, n); size += n; }
        } catch (Exception e) { target.delete(); throw e; }     // no half copies left behind
        JSONArray all = load();
        JSONObject o = new JSONObject();
        o.put("id", id); o.put("name", name); o.put("sha256", sha256); o.put("reason", reason);
        o.put("time", System.currentTimeMillis()); o.put("size", size);
        all.put(o);
        prefs.edit().putString("items", all.toString()).apply();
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
            out.add(it);
        }
        return out;
    }

    void delete(String id) { synchronized (Quarantine.class) { deleteItem(id); } }

    private void deleteItem(String id) {
        new File(dir(), id + ".q").delete();
        JSONArray all = load(), keep = new JSONArray();
        for (int i = 0; i < all.length(); i++) {
            JSONObject o = all.optJSONObject(i);
            if (o != null && !id.equals(o.optString("id"))) keep.put(o);
        }
        prefs.edit().putString("items", keep.toString()).apply();
    }

    /** Writes the original bytes back to a location the user picked (ACTION_CREATE_DOCUMENT). */
    void restoreTo(String id, Uri destination) throws Exception {
        try (InputStream in = new FileInputStream(new File(dir(), id + ".q"));
             OutputStream out = context.getContentResolver().openOutputStream(destination)) {
            if (out == null) throw new IllegalStateException("Destinația nu poate fi scrisă");
            byte[] buf = new byte[65536]; int n;
            while ((n = in.read(buf)) > 0) { for (int i = 0; i < n; i++) buf[i] ^= MASK; out.write(buf, 0, n); }
        }
        delete(id);
    }

    private JSONArray load() {
        try { return new JSONArray(prefs.getString("items", "[]")); } catch (Exception e) { return new JSONArray(); }
    }
}
