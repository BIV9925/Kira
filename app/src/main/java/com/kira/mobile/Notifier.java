package com.kira.mobile;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.content.Context;
import android.content.Intent;

final class Notifier {
    static final String CH_THREATS = "threats";
    static final String CH_STATUS = "status";
    static final String CH_USB = "usb";
    private Notifier() {}

    static void ensureChannels(Context c) {
        NotificationManager nm = c.getSystemService(NotificationManager.class);
        if (nm == null) return;
        NotificationChannel ch = new NotificationChannel(CH_THREATS, "Amenințări detectate", NotificationManager.IMPORTANCE_HIGH);
        ch.setDescription("Aplicații, fișiere sau linkuri periculoase găsite de Kira");
        nm.createNotificationChannel(ch);
        NotificationChannel st = new NotificationChannel(CH_STATUS, "Scanare și protecție în fundal", NotificationManager.IMPORTANCE_LOW);
        st.setDescription("Progresul scanărilor și verificarea automată a fișierelor noi");
        st.setShowBadge(false);
        nm.createNotificationChannel(st);
        NotificationChannel usb = new NotificationChannel(CH_USB, "Stick USB / card conectat", NotificationManager.IMPORTANCE_DEFAULT);
        usb.setDescription("Te întreabă dacă Kira să verifice un stick USB sau un card abia conectat");
        nm.createNotificationChannel(usb);
    }

    /** 3.0.0: the threat in this notification is gone. */
    static void cancel(Context c, int id) {
        NotificationManager nm = c.getSystemService(NotificationManager.class);
        try { if (nm != null) nm.cancel(id); } catch (RuntimeException ignored) {}
    }

    /** Notification that opens Kira with the given intent (USB Guard). */
    static void action(Context c, int id, String title, String text, Intent open) {
        ensureChannels(c);
        NotificationManager nm = c.getSystemService(NotificationManager.class);
        if (nm == null) return;
        PendingIntent pi = PendingIntent.getActivity(c, id, open, PendingIntent.FLAG_IMMUTABLE | PendingIntent.FLAG_UPDATE_CURRENT);
        Notification n = new Notification.Builder(c, CH_USB)
            .setSmallIcon(R.drawable.ic_stat_shield).setContentTitle(title).setContentText(text)
            .setStyle(new Notification.BigTextStyle().bigText(text))
            .setContentIntent(pi).setAutoCancel(true).build();
        try { nm.notify(id, n); } catch (SecurityException ignored) {}
    }

    /** Quiet confirmation (no sound) on the status channel. */
    static void info(Context c, int id, String title, String text, String openTab) {
        ensureChannels(c);
        NotificationManager nm = c.getSystemService(NotificationManager.class);
        if (nm == null) return;
        Intent i = new Intent(c, MainActivity.class).putExtra(MainActivity.EXTRA_TAB, openTab)
            .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK | Intent.FLAG_ACTIVITY_CLEAR_TOP);
        PendingIntent pi = PendingIntent.getActivity(c, id, i, PendingIntent.FLAG_IMMUTABLE | PendingIntent.FLAG_UPDATE_CURRENT);
        Notification n = new Notification.Builder(c, CH_STATUS)
            .setSmallIcon(R.drawable.ic_stat_shield).setContentTitle(title).setContentText(text)
            .setContentIntent(pi).setAutoCancel(true).setTimeoutAfter(30 * 60 * 1000L).build();
        try { nm.notify(id, n); } catch (SecurityException ignored) {}
    }

    /**
     * 2.8.0: the lock screen can be read by the person who installed a spy app. App names and reasons stay off it (generic
     * text when Android hides private content); a stalkerware alert does not appear there at all, only after unlocking.
     */
    private static Notification.Builder discreet(Context c, Notification.Builder b, boolean stalkerware) {
        if (stalkerware) return b.setVisibility(Notification.VISIBILITY_SECRET);
        return b.setVisibility(Notification.VISIBILITY_PRIVATE).setPublicVersion(new Notification.Builder(c, CH_THREATS)
            .setSmallIcon(R.drawable.ic_stat_shield).setContentTitle("Kira").setContentText("Deblochează telefonul ca să vezi mesajul.").build());
    }

    static void threat(Context c, int id, String title, String text, String openTab) { threat(c, id, title, text, openTab, false); }

    static void threat(Context c, int id, String title, String text, String openTab, boolean stalkerware) {
        ensureChannels(c);
        NotificationManager nm = c.getSystemService(NotificationManager.class);
        if (nm == null) return;
        Intent i = new Intent(c, MainActivity.class).putExtra(MainActivity.EXTRA_TAB, openTab)
            .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK | Intent.FLAG_ACTIVITY_CLEAR_TOP);
        PendingIntent pi = PendingIntent.getActivity(c, id, i, PendingIntent.FLAG_IMMUTABLE | PendingIntent.FLAG_UPDATE_CURRENT);
        Notification n = discreet(c, new Notification.Builder(c, CH_THREATS), stalkerware)
            .setSmallIcon(R.drawable.ic_stat_shield)
            .setContentTitle(title)
            .setContentText(text)
            .setStyle(new Notification.BigTextStyle().bigText(text))
            .setContentIntent(pi)
            .setAutoCancel(true)
            .setCategory(Notification.CATEGORY_ERROR)
            .build();
        try { nm.notify(id, n); } catch (SecurityException ignored) { /* notifications not allowed */ }
    }

    /** 2.8.0: an app got special access: opens the Android screen where it can be taken back. */
    static void access(Context c, int id, String title, String text, Intent settings, boolean threat, boolean stalkerware) {
        ensureChannels(c);
        NotificationManager nm = c.getSystemService(NotificationManager.class);
        if (nm == null) return;
        PendingIntent pi = PendingIntent.getActivity(c, id, settings, PendingIntent.FLAG_IMMUTABLE | PendingIntent.FLAG_UPDATE_CURRENT);
        Notification n = discreet(c, new Notification.Builder(c, CH_THREATS), stalkerware)
            .setSmallIcon(R.drawable.ic_stat_shield).setContentTitle(title).setContentText(text)
            .setStyle(new Notification.BigTextStyle().bigText(text))
            .setContentIntent(pi).setAutoCancel(true).setCategory(threat ? Notification.CATEGORY_ERROR : Notification.CATEGORY_STATUS)
            .addAction(new Notification.Action.Builder(null, "Oprește accesul", pi).build())
            .build();
        try { nm.notify(id, n); } catch (SecurityException ignored) {}
    }

    /** 2.6.0: urgent notification on the threats channel that runs the given intent (e.g. uninstall a malware app). */
    static void threatAction(Context c, int id, String title, String text, Intent action) {
        ensureChannels(c);
        NotificationManager nm = c.getSystemService(NotificationManager.class);
        if (nm == null) return;
        PendingIntent pi = PendingIntent.getActivity(c, id, action, PendingIntent.FLAG_IMMUTABLE | PendingIntent.FLAG_UPDATE_CURRENT);
        Notification n = discreet(c, new Notification.Builder(c, CH_THREATS), false)
            .setSmallIcon(R.drawable.ic_stat_shield).setContentTitle(title).setContentText(text)
            .setStyle(new Notification.BigTextStyle().bigText(text))
            .setContentIntent(pi).setAutoCancel(true).setCategory(Notification.CATEGORY_ERROR)
            .addAction(new Notification.Action.Builder(null, "Dezinstalează", pi).build())
            .build();
        try { nm.notify(id, n); } catch (SecurityException ignored) {}
    }
}
