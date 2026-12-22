package com.kira.mobile;

import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.net.Uri;
import android.os.Build;
import android.os.Environment;
import android.os.storage.StorageManager;
import android.os.storage.StorageVolume;
import android.provider.DocumentsContract;
import android.database.Cursor;

import java.io.File;
import java.util.ArrayList;
import java.util.List;

/**
 * 2.3.0 USB Guard: when a USB stick or SD card is connected, Kira checks it (read-only).
 *
 * Honest limits (Android rules, not Kira's choice):
 *  - Kira cannot stop other apps from opening the stick before the check ends; it can only warn.
 *  - Android reads only FAT32 / exFAT (and ext4 on some phones); NTFS sticks usually are not mounted at all.
 *  - Without "All files access", Android asks the user once to choose the stick (system picker); after that
 *    Kira keeps the permission for that stick and checks it automatically next time.
 */
public final class UsbGuard {
    private UsbGuard() {}

    static final String EXTRA_USB = "usb_uuid";
    static final int NOTIF = 9201;

    static boolean enabled(Context c) { return Prefs.of(c).getBoolean("usb_guard", true); }

    /** A removable medium that is mounted now. */
    static final class Medium {
        String uuid, label; File dir; StorageVolume volume;
    }

    static List<Medium> mounted(Context c) {
        List<Medium> out = new ArrayList<Medium>();
        StorageManager sm = c.getSystemService(StorageManager.class);
        if (sm == null) return out;
        for (StorageVolume v : sm.getStorageVolumes()) {
            if (v.isPrimary() || !v.isRemovable() || !Environment.MEDIA_MOUNTED.equals(v.getState())) continue;
            Medium m = new Medium();
            m.volume = v; m.uuid = v.getUuid(); m.label = v.getDescription(c);
            if (Build.VERSION.SDK_INT >= 30) m.dir = v.getDirectory();
            else if (m.uuid != null) m.dir = new File("/storage/" + m.uuid);
            out.add(m);
        }
        return out;
    }

    static Medium find(Context c, String uuidOrPath) {
        for (Medium m : mounted(c)) {
            if (uuidOrPath == null) return m;
            if (uuidOrPath.equals(m.uuid) || (m.dir != null && uuidOrPath.equals(m.dir.getPath()))) return m;
        }
        return null;
    }

    /** Direct file access works (all-files access and the volume is readable as a folder). */
    static boolean direct(Medium m) {
        if (m.dir == null) return false;
        File[] l = m.dir.listFiles();
        return l != null;
    }

    /** A folder permission the user gave earlier for this stick (system picker), if still valid. */
    static Uri savedTree(Context c, Medium m) {
        if (m.uuid == null) return null;
        String s = Prefs.of(c).getString("usb_tree_" + m.uuid, null);
        if (s == null) return null;
        Uri u = Uri.parse(s);
        for (android.content.UriPermission p : c.getContentResolver().getPersistedUriPermissions())
            if (p.getUri().equals(u) && p.isReadPermission()) return u;
        return null;
    }

    static void saveTree(Context c, String uuid, Uri tree) {
        try { c.getContentResolver().takePersistableUriPermission(tree, Intent.FLAG_GRANT_READ_URI_PERMISSION); } catch (Exception ignored) {}
        if (uuid != null) Prefs.of(c).edit().putString("usb_tree_" + uuid, tree.toString()).apply();
    }

    /** Intent of the system picker opened directly on the stick (Android 10+), or the general picker. */
    static Intent pickerIntent(Medium m) {
        if (m != null && Build.VERSION.SDK_INT >= 29) return m.volume.createOpenDocumentTreeIntent();
        return new Intent(Intent.ACTION_OPEN_DOCUMENT_TREE);
    }

    /** Starts the check if Kira can read the stick, true if it started. */
    static boolean start(Context c, Medium m) {
        if (m == null) return false;
        if (direct(m)) return ScanEngine.startUsb(c, m.dir, null, m.label, m.dir.getPath());
        Uri t = savedTree(c, m);
        if (t != null) return ScanEngine.startUsb(c, null, t, m.label, m.dir == null ? m.uuid : m.dir.getPath());
        return false;
    }

    /** Names directly at the root (folders, files), for the USB-worm check and to recognise an install card. */
    static void rootNames(Context c, File dir, Uri tree, List<String> dirs, List<String> files) {
        try {
            if (dir != null) {
                File[] l = dir.listFiles();
                if (l != null) for (File f : l) (f.isDirectory() ? dirs : files).add(f.getName());
            } else if (tree != null) {
                Uri ch = DocumentsContract.buildChildDocumentsUriUsingTree(tree, DocumentsContract.getTreeDocumentId(tree));
                try (Cursor cur = c.getContentResolver().query(ch, new String[]{DocumentsContract.Document.COLUMN_DISPLAY_NAME,
                        DocumentsContract.Document.COLUMN_MIME_TYPE}, null, null, null)) {
                    while (cur != null && cur.moveToNext())
                        (DocumentsContract.Document.MIME_TYPE_DIR.equals(cur.getString(1)) ? dirs : files).add(cur.getString(0));
                }
            }
        } catch (Exception ignored) {}
    }

    /** Receives MEDIA_MOUNTED / UNMOUNTED / EJECT / REMOVED / BAD_REMOVAL (allowed for apps in the manifest). */
    public static final class Receiver extends BroadcastReceiver {
        @Override public void onReceive(final Context ctx, Intent i) {
            final Context c = ctx.getApplicationContext();
            String a = i.getAction();
            String path = i.getData() == null ? null : i.getData().getPath();
            if (Intent.ACTION_MEDIA_MOUNTED.equals(a)) {
                if (!enabled(c)) return;
                Medium m = path == null ? null : find(c, path);
                if (m == null) return;
                String name = m.label == null ? "Mediu extern" : m.label;
                // Automatic check only when Kira is allowed to run in the background right now
                // (protection service on); otherwise Android could stop it halfway: we ask for one tap instead.
                if (GuardService.running() && start(c, m)) {
                    Notifier.info(c, NOTIF, "Kira verifică „" + name + "”", "Verificare doar în citire. Nu deschide fișiere de pe el până la final.", "files");
                } else {
                    Intent open = new Intent(c, MainActivity.class).putExtra(MainActivity.EXTRA_TAB, "files").putExtra(EXTRA_USB, m.uuid == null ? "" : m.uuid)
                        .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK | Intent.FLAG_ACTIVITY_CLEAR_TOP);
                    Notifier.action(c, NOTIF, "„" + name + "” conectat", "Atinge ca Kira să-l verifice înainte să deschizi fișiere de pe el.", open);
                }
            } else if (Intent.ACTION_MEDIA_UNMOUNTED.equals(a) || Intent.ACTION_MEDIA_EJECT.equals(a)
                    || Intent.ACTION_MEDIA_REMOVED.equals(a) || Intent.ACTION_MEDIA_BAD_REMOVAL.equals(a)) {
                ScanEngine.mediaRemoved(path);
                UsbReports.removed(c, path);   // 2.8.0: its warnings leave the home screen, the report stays in the list
            }
        }
    }
}
