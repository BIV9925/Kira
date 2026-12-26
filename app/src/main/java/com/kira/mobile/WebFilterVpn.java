package com.kira.mobile;

import android.app.Notification;
import android.app.PendingIntent;
import android.content.Context;
import android.content.Intent;
import android.content.SharedPreferences;
import android.content.pm.PackageManager;
import android.content.pm.ServiceInfo;
import android.net.ConnectivityManager;
import android.net.LinkProperties;
import android.net.Network;
import android.net.NetworkCapabilities;
import android.net.VpnService;
import android.os.Build;
import android.os.ParcelFileDescriptor;
import android.system.OsConstants;
import android.util.Log;

import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.net.DatagramSocket;
import java.net.Inet4Address;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicLong;

/**
 * Local DNS filter. Android sends only DNS questions to this app (one private address is routed into the
 * tunnel); normal web traffic never passes through Kira. Each requested domain is checked against the
 * offline lists on the phone. Blocked domains get "does not exist"; all other questions are forwarded to
 * the DNS server of the phone's own network (Wi-Fi / mobile operator), exactly as without Kira.
 * Nothing is logged or sent anywhere: only a counter of blocked requests is kept.
 */
public final class WebFilterVpn extends VpnService {
    public static final String ACTION_START = "com.kira.mobile.VPN_START", ACTION_STOP = "com.kira.mobile.VPN_STOP";
    private static final String TAG = "KiraFilter";
    private static final String TUN_ADDR = "10.111.222.1", DNS_ADDR = "10.111.222.2";
    private static volatile boolean running;
    /** 3.0.0: questions waiting for an answer. An app that asks without end can no longer fill the memory: what does not fit is dropped and asked again by the app. */
    private static final int QUEUE = 256;
    private static final long STALE_MS = 5000;
    static final AtomicLong dropped = new AtomicLong();
    /** 3.0.2: since the last start: questions received, answered (or blocked), left without an answer by the network. Shown on the filter page. */
    static final AtomicLong asked = new AtomicLong(), answered = new AtomicLong(), failed = new AtomicLong();
    /** Why the filter did not start or stopped by itself, in the user's words; null = nothing to say. */
    static volatile String problem;
    /** 3.0.3: the technical side of {@link #problem}, for a screenshot. */
    static volatile String problemDetails;
    private static volatile boolean starting;
    private static final int NOTIF_ID = 7002, NOTIF_PROBLEM = 9203;
    private static final String EXTRA_USER = "user";
    private final DnsHealth health = new DnsHealth();
    private volatile boolean stopAsked;

    private ParcelFileDescriptor tun;
    private Thread reader;
    private FileOutputStream out;
    private volatile ExecutorService pool;
    private volatile List<InetAddress> upstream = new ArrayList<InetAddress>();
    private volatile Network upstreamNet;
    /** Android checked that this network really reaches the internet. */
    private volatile boolean upstreamValid;
    private volatile long upstreamCheckedAt;
    private KiraDatabase db;
    /** 2.6.0: sites Kira found dangerous while checking links (Setări can clear the list). */
    private volatile Set<String> userBlocked = new java.util.HashSet<String>();
    private final Map<String, Boolean> cache = new LinkedHashMap<String, Boolean>(512, 0.75f, true) {
        @Override protected boolean removeEldestEntry(Map.Entry<String, Boolean> e) { return size() > 3000; }
    };

    public static boolean isRunning() { return running; }

    /** The start is being prepared: the check that names can really be resolved takes up to a few seconds. */
    static boolean isStarting() { return starting; }

    /** Changes whenever the filter page has something new to show. */
    static String signature() { return running + "|" + starting + "|" + problem + "|" + asked + "|" + answered + "|" + failed; }

    /** byUser = started from the screen: without any usable connection it is refused, with an explanation. After a restart of the phone Wi-Fi may simply come later. */
    public static void start(Context c, boolean byUser) {
        problem = null;
        starting = true;
        try { c.startForegroundService(new Intent(c, WebFilterVpn.class).setAction(ACTION_START).putExtra(EXTRA_USER, byUser)); }
        catch (RuntimeException e) { starting = false; throw e; }
    }
    /**
     * 3.0.3: turns the filter back on if it should be on: after a restart of the phone, after the system closed Kira to save battery or memory,
     * or after the network stopped answering for a while. Called at boot, when Kira is opened and every 15 minutes.
     */
    static void resume(Context c) {
        SharedPreferences p = Prefs.of(c);
        if (running || starting || !(p.getBoolean("web_filter", false) || p.getBoolean(RETRY, false))) return;
        try {
            if (prepare(c) != null) { p.edit().putBoolean("web_filter", false).remove(RETRY).apply(); return; }   // another VPN took its place
            start(c, false);
        } catch (Throwable e) {      // Android refused the start from the background: one tap turns it on. Said once, not every 15 minutes
            if (p.getBoolean(TOLD, false)) return;
            p.edit().putBoolean(TOLD, true).apply();
            Notifier.action(c, 9202, "Filtrul web s-a oprit", "Atinge ca să deschizi Kira. Filtrul pornește singur.",
                new Intent(c, MainActivity.class).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK | Intent.FLAG_ACTIVITY_CLEAR_TOP));
        }
    }
    /** RETRY: the filter was on and stopped because the network did not answer. TOLD: the notification above was already shown. */
    static final String RETRY = "web_filter_retry", TOLD = "web_filter_told";

    public static void stop(Context c) { c.startService(new Intent(c, WebFilterVpn.class).setAction(ACTION_STOP)); }

    @Override public int onStartCommand(Intent intent, int flags, int startId) {
        if (intent != null && ACTION_STOP.equals(intent.getAction())) {
            stopAsked = true;
            problem = null;
            Prefs.of(this).edit().putBoolean("web_filter", false).remove(RETRY).apply();
            shutdown();
            stopSelf();
            return START_NOT_STICKY;
        }
        foreground();
        if (intent != null && "com.kira.mobile.VPN_REFRESH".equals(intent.getAction())) {
            synchronized (cache) { cache.clear(); }
            userBlocked = AutoQuarantine.blocked(this);
            logApps = Prefs.dnsPerApp(this);
            if (tun != null) { if (intent.getBooleanExtra(EXTRA_REOPEN, false)) reopen(); return START_STICKY; }
        }
        // Android restarts the service without an intent: only if the filter was on
        if (intent == null && !Prefs.of(this).getBoolean("web_filter", false)) { shutdown(); stopSelf(); return START_NOT_STICKY; }
        if (tun == null && prep == null) {
            final boolean byUser = intent != null && intent.getBooleanExtra(EXTRA_USER, false);
            starting = true;
            stopAsked = false;
            prep = new Thread(new Runnable() { @Override public void run() {
                String why = null;
                try { why = prepareAndEstablish(byUser); }
                catch (Throwable e) { Log.e(TAG, "cannot start", e); why = "Android nu a pornit VPN-ul local. Încearcă din nou."; }
                try {
                    if (why != null && !stopAsked) giveUp(why);
                    else if (tun == null) { shutdown(); stopSelf(); }      // stopped by the user in the meantime
                } finally { prep = null; starting = false; }
            } }, "kira-dns-start");
            prep.start();
        } else if (tun != null) starting = false;
        return START_STICKY;
    }
    private volatile Thread prep;

    /**
     * 3.0.2: a foreground service, like every VPN app. Some phones (HyperOS, MIUI…) freeze apps that work in the background
     * without a notification; a frozen filter answers no question, and then nothing on the phone finds the internet.
     */
    private void foreground() {
        try {
            Notifier.ensureChannels(this);
            Intent open = new Intent(this, MainActivity.class).putExtra(MainActivity.EXTRA_TAB, "settings").addFlags(Intent.FLAG_ACTIVITY_NEW_TASK | Intent.FLAG_ACTIVITY_CLEAR_TOP);
            Notification n = new Notification.Builder(this, Notifier.CH_STATUS)
                .setSmallIcon(R.drawable.ic_stat_shield).setContentTitle("Filtrul web este pornit").setContentText("Verifică numele site-urilor pe telefon.")
                .setContentIntent(PendingIntent.getActivity(this, NOTIF_ID, open, PendingIntent.FLAG_IMMUTABLE | PendingIntent.FLAG_UPDATE_CURRENT))
                .addAction(new Notification.Action.Builder(null, "Oprește", PendingIntent.getService(this, NOTIF_ID,
                    new Intent(this, WebFilterVpn.class).setAction(ACTION_STOP), PendingIntent.FLAG_IMMUTABLE | PendingIntent.FLAG_UPDATE_CURRENT)).build())
                .setOngoing(true).build();
            if (Build.VERSION.SDK_INT >= 34) startForeground(NOTIF_ID, n, ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE);
            else startForeground(NOTIF_ID, n);
        } catch (Throwable e) { Log.w(TAG, "no foreground", e); }      // refused from the background: the filter still works, just less protected
    }

    /** The filter must never leave the phone without internet: it turns itself off and says why. */
    private void giveUp(String why) {
        problemDetails = why.equals(NO_ANSWER) || why.equals(NO_ACCESS) ? details() : null;
        problem = why;
        SharedPreferences p = Prefs.of(this);
        boolean again = p.getBoolean(RETRY, false), network = why.equals(NO_ANSWER) || why.equals(NO_ACCESS);
        // it was on, so the user wants it on: tried again later, by itself
        p.edit().putBoolean(RETRY, network && (again || p.getBoolean("web_filter", false))).putBoolean("web_filter", false).apply();
        shutdown();
        stopSelf();
        if (again && network) return;      // already said
        Notifier.action(this, NOTIF_PROBLEM, "Filtrul web s-a oprit", why,
            new Intent(this, MainActivity.class).putExtra(MainActivity.EXTRA_TAB, "settings").addFlags(Intent.FLAG_ACTIVITY_NEW_TASK | Intent.FLAG_ACTIVITY_CLEAR_TOP));
    }

    /** Runs outside the main thread. Null = the filter is on; otherwise the reason it is not. */
    private String prepareAndEstablish(boolean byUser) throws Exception {
        db = KiraDatabase.get(this);
        userBlocked = AutoQuarantine.blocked(this);
        logApps = Prefs.dnsPerApp(this);
        refreshUpstream(true);
        // 3.0.2: first make sure Kira itself gets answers. If it does not, turning the filter on would cut every app off the internet.
        if (checkSelfPermission(android.Manifest.permission.INTERNET) != PackageManager.PERMISSION_GRANTED) return NO_ACCESS;
        if (upstreamNet == null) { if (byUser) return NO_ACCESS; }
        else if (upstreamValid && !probe()) return NO_ANSWER;
        synchronized (this) {
            if (stopAsked) return null;
            establish();
        }
        if (Build.VERSION.SDK_INT >= 29 && isLockdownEnabled()) return LOCKDOWN;
        return null;
    }

    static final String NO_ACCESS = "Kira nu are acces la internet, așa că filtrul ar tăia internetul pe tot telefonul. Verifică dacă ai conexiune și dacă Android îi dă voie: Setări Android › Aplicații › Kira › Rețea sau Date mobile și Wi-Fi.";
    static final String NO_ANSWER = "Serverul DNS al rețelei nu îi răspunde lui Kira, așa că filtrul ar tăia internetul pe tot telefonul. Verifică dacă Kira are voie pe Wi-Fi și date mobile, apoi încearcă pe altă rețea.";
    static final String LOCKDOWN = "În Android este pornit „Blochează conexiunile fără VPN” pentru Kira. Filtrul trece prin el doar numele site-urilor, deci Android ar bloca tot restul. Oprește opțiunea din Setări Android › VPN › Kira, apoi pornește filtrul.";

    /** Asks the network's DNS for a name every Android phone asks for anyway. Any answer is good. */
    private boolean probe() {
        for (int i = 0; i < 2; i++) {
            byte[] q = DnsWire.query("connectivitycheck.gstatic.com", (int) (System.nanoTime() & 0xffff));
            if (ask(q, 0, q.length) != null) return true;
            refreshUpstream(true);
        }
        return false;
    }

    private void establish() throws Exception {
        Builder b = new Builder()
            .setSession("Kira – filtru web")
            .addAddress(TUN_ADDR, 32)
            .addDnsServer(DNS_ADDR)
            .addRoute(DNS_ADDR, 32)
            .allowFamily(OsConstants.AF_INET6)      // 3.0.2: without this Android blocks ALL IPv6 traffic while the filter is on
            .setBlocking(true)
            .setMtu(1500);
        if (Build.VERSION.SDK_INT >= 29) b.setMetered(false);   // otherwise Wi-Fi would count as paid mobile data
        try { b.addDisallowedApplication(getPackageName()); } catch (Exception ignored) {}
        tun = b.establish();
        if (tun == null) throw new IllegalStateException("VPN permission missing");
        out = new FileOutputStream(tun.getFileDescriptor());
        pool = new ThreadPoolExecutor(12, 12, 30, TimeUnit.SECONDS, new ArrayBlockingQueue<Runnable>(QUEUE), (r, e) -> dropped.incrementAndGet());      // a new one at every start: shutdown() ends the old one
        asked.set(0); answered.set(0); failed.set(0); dropped.set(0);
        health.reset();
        running = true;
        Prefs.of(this).edit().putBoolean("web_filter", true).remove(RETRY).remove(TOLD).apply();
        reader = new Thread(new Runnable() { @Override public void run() { loop(); } }, "kira-dns");
        reader.start();
    }

    /**
     * 3.0.3: a category was turned on or off. Android remembers the names it already asked for, so a site opened a little earlier would keep
     * opening. It only forgets them when the tunnel really closes: a new tunnel over the old one keeps the memory (seen on Android 14).
     */
    private void reopen() {
        new Thread(new Runnable() { @Override public void run() {
            synchronized (WebFilterVpn.this) {
                if (!running || stopAsked) return;
                running = false;
                ExecutorService oldPool = pool; pool = null;
                if (oldPool != null) oldPool.shutdownNow();
                try { tun.close(); } catch (Exception ignored) {}
                tun = null;
                android.os.SystemClock.sleep(REOPEN_MS);      // Android takes the old network down
                try { establish(); }
                catch (Throwable e) { Log.e(TAG, "cannot reopen", e); giveUp("Android nu a repornit VPN-ul local. Încearcă din nou."); }
            }
        } }, "kira-dns-reopen").start();
    }
    private static final int REOPEN_MS = 700;

    private void loop() {
        byte[] buf = new byte[32767];
        try (FileInputStream in = new FileInputStream(tun.getFileDescriptor())) {
            while (running) {
                int n = in.read(buf);
                if (n <= 0) continue;
                final byte[] pkt = new byte[n];
                System.arraycopy(buf, 0, pkt, 0, n);
                try { handle(pkt); } catch (RuntimeException e) { if (running) Log.w(TAG, "packet ignored", e); }   // one bad packet must not stop the filter
            }
        } catch (Exception e) {
            if (!running || Thread.currentThread() != reader) return;
            // the tunnel broke by itself: close it, otherwise the phone would keep asking a filter that no longer answers
            Log.w(TAG, "tunnel closed", e);
            shutdown();
            stopSelf();
        }
    }

    /** IPv4 + UDP + port 53 only; anything else that reaches the tunnel is dropped. */
    private void handle(final byte[] pkt) {
        if (pkt.length < 28 || (pkt[0] >> 4) != 4 || pkt[9] != 17) return;
        int ihl = (pkt[0] & 0x0f) * 4;
        if (pkt.length < ihl + 8 + 12) return;
        int dstPort = ((pkt[ihl + 2] & 0xff) << 8) | (pkt[ihl + 3] & 0xff);
        if (dstPort != 53) return;
        int udpLen = ((pkt[ihl + 4] & 0xff) << 8) | (pkt[ihl + 5] & 0xff);
        final int dnsOff = ihl + 8;
        final int dnsLen = Math.min(udpLen - 8, pkt.length - dnsOff);
        if (dnsLen < 12) return;
        asked.incrementAndGet();
        final String qname = DnsWire.qname(pkt, dnsOff, dnsLen);
        if (DnsWire.detour(qname)) {
            byte[] dns = DnsWire.answer(pkt, dnsOff, dnsLen, DnsWire.NXDOMAIN);
            reply(pkt, ihl, dns, dns.length);
            answered.incrementAndGet();
            return;
        }
        final boolean isBlocked = qname != null && blocked(qname);
        final SystemDefense.Ioc c2 = isBlocked ? SystemDefense.get(this).domain(qname) : null;
        if (c2 != null) c2Alert(pkt, ihl, qname, c2);                       // 2.7.0: always, even without the per-app log
        else if (logApps && qname != null) logOwner(pkt, ihl, qname, isBlocked);   // 2.6.0 Pro, before the answer closes the app's socket
        if (isBlocked) {
            byte[] dns = DnsWire.answer(pkt, dnsOff, dnsLen, DnsWire.NXDOMAIN);
            reply(pkt, ihl, dns, dns.length);
            answered.incrementAndGet();
            SharedPreferences p = Prefs.of(this);
            p.edit().putLong("filter_blocked", p.getLong("filter_blocked", 0) + 1).apply();
            return;
        }
        ExecutorService p = pool;
        final long at = android.os.SystemClock.elapsedRealtime();
        if (p != null) p.execute(new Runnable() {
            @Override public void run() {
                // the app has asked again by now: an old answer would only delay the new questions
                if (android.os.SystemClock.elapsedRealtime() - at > STALE_MS) { dropped.incrementAndGet(); return; }
                forward(pkt, ihl, dnsOff, dnsLen);
            }
        });
    }

    private void forward(byte[] pkt, int ihl, int dnsOff, int dnsLen) {
        refreshUpstream(false);
        byte[] dns = ask(pkt, dnsOff, dnsLen);
        if (dns == null && running) {      // Wi-Fi changed to mobile data in between? Look again, once
            List<InetAddress> old = upstream;
            Network oldNet = upstreamNet;
            refreshUpstream(true);
            if (!upstream.equals(old) || oldNet == null || !oldNet.equals(upstreamNet)) dns = ask(pkt, dnsOff, dnsLen);
        }
        if (!running) return;
        if (dns != null) {
            answered.incrementAndGet();
            health.ok();
            reply(pkt, ihl, dns, dns.length);
            return;
        }
        // 3.0.2: "try again" at once instead of silence, which kept every app waiting
        failed.incrementAndGet();
        dns = DnsWire.answer(pkt, dnsOff, dnsLen, DnsWire.SERVFAIL);
        reply(pkt, ihl, dns, dns.length);
        // Android says the network works, but no answer reaches Kira: the filter itself is what cuts the internet. Without a network it just waits.
        if (health.fail(android.os.SystemClock.elapsedRealtime())) {
            health.reset();                       // checked with a sure name: the questions may all have been for one dead site
            if (upstreamValid && !probe() && upstreamValid && running) giveUp(NO_ANSWER);
        }
    }

    /**
     * 3.0.3: the question goes first through Android's own resolver, on the network the phone really uses: the same way every app asks without Kira
     * (saved network settings and "DNS privat" included). Only if that fails, straight to the network's DNS servers. Null = no answer at all.
     */
    private byte[] ask(byte[] data, int off, int len) {
        Network net = upstreamNet;
        StringBuilder why = new StringBuilder();
        boolean system = Build.VERSION.SDK_INT >= 29 && net != null;
        if (system && !direct) { byte[] r = SystemDns.ask(net, data, off, len, why); if (r != null) return r; }
        for (InetAddress server : upstream) {
            DatagramSocket s = null;
            String what = why.length() == 0 ? "" : " · ";
            try {
                s = new DatagramSocket();
                protect(s);
                if (net != null) try { net.bindSocket(s); } catch (Exception e) { why.append(what).append("legare: ").append(DnsWire.reason(e)); what = " · "; }
                byte[] resp = DnsWire.exchange(s, new InetSocketAddress(server, 53), data, off, len, ASK_MS);
                if (resp != null) { direct = true; return resp; }
                why.append(what).append(DnsWire.kind(server)).append(": fără răspuns");
            } catch (Exception e) {
                why.append(what).append(DnsWire.kind(server)).append(": ").append(DnsWire.reason(e));
            } finally { if (s != null) s.close(); }
        }
        if (system && direct) { direct = false; byte[] r = SystemDns.ask(net, data, off, len, why); if (r != null) return r; }
        upstreamCheckedAt = 0;
        lastWhy = why.toString();
        Log.w(TAG, "no answer: " + lastWhy);
        return null;
    }
    private static final int ASK_MS = 2500;
    /** The direct way worked where Android's resolver did not. */
    private volatile boolean direct;
    private volatile String lastWhy = "";

    /** Shown under the reason on the filter page. No addresses: only what kind of server and which error. */
    private String details() {
        return "Detalii tehnice: Android " + Build.VERSION.RELEASE + " · " + upstreamKind + " · " + (lastWhy.isEmpty() ? "nicio eroare" : lastWhy);
    }

    /** Android 10+. A class of its own, so that older phones never load it. */
    @android.annotation.TargetApi(29) private static final class SystemDns {
        static byte[] ask(Network net, byte[] data, int off, int len, StringBuilder why) {
            final byte[] q = java.util.Arrays.copyOfRange(data, off, off + len);
            final byte[][] got = new byte[1][];
            final String[] err = {"fără răspuns"};
            final java.util.concurrent.CountDownLatch done = new java.util.concurrent.CountDownLatch(1);
            android.os.CancellationSignal cancel = new android.os.CancellationSignal();
            try {
                android.net.DnsResolver.getInstance().rawQuery(net, q, android.net.DnsResolver.FLAG_EMPTY, new java.util.concurrent.Executor() { @Override public void execute(Runnable r) { r.run(); } }, cancel,
                    new android.net.DnsResolver.Callback<byte[]>() {
                        @Override public void onAnswer(byte[] a, int rcode) { if (a != null && a.length >= 12) got[0] = a; done.countDown(); }
                        @Override public void onError(android.net.DnsResolver.DnsException e) { err[0] = DnsWire.reason(e.getCause() != null ? e.getCause() : e); done.countDown(); }
                    });
                if (!done.await(5, TimeUnit.SECONDS)) cancel.cancel();
            } catch (InterruptedException e) { cancel.cancel(); Thread.currentThread().interrupt(); }
            catch (Exception e) { err[0] = DnsWire.reason(e); }
            byte[] a = got[0];
            if (a == null) { why.append("Android: ").append(err[0]); return null; }
            a = a.clone(); a[0] = q[0]; a[1] = q[1];      // the app waits for its own question number
            return a;
        }
    }

    /** Sends a DNS answer back to the app that asked. */
    private void reply(byte[] req, int ihl, byte[] dns, int dnsLen) {
        byte[] p = DnsWire.wrap(req, ihl, dns, dnsLen);
        try { synchronized (this) { if (out != null) out.write(p); } } catch (Exception ignored) {}
    }

    /** 2.6.0 Pro: which app asked (Android 10+ tells the VPN app the owner of a connection). Only the domain and a counter are kept. */
    private volatile boolean logApps;
    private ConnectivityManager cmForUid;

    private final java.util.Map<String, Long> c2Alerted = new java.util.HashMap<String, Long>();

    /**
     * 2.7.0: an app asked for the server of a known backdoor / malware family. The request is already blocked; here Kira
     * finds out which app asked (Android 10+), keeps it in the domain log (the system check reads it) and warns once in 6 hours.
     */
    private void c2Alert(byte[] pkt, int ihl, String qname, SystemDefense.Ioc ioc) {
        int uid = ownerUid(pkt, ihl);
        if (uid >= 0) DnsLog.get(this).record(uid, qname, true);
        String who = null;
        boolean system = false;
        if (uid >= 0) try {
            String[] pk = getPackageManager().getPackagesForUid(uid);
            if (pk != null && pk.length > 0) {
                android.content.pm.ApplicationInfo ai = getPackageManager().getApplicationInfo(pk[0], 0);
                who = String.valueOf(ai.loadLabel(getPackageManager())) + " (" + pk[0] + ")";
                system = (ai.flags & android.content.pm.ApplicationInfo.FLAG_SYSTEM) != 0;
            }
        } catch (Exception ignored) {}
        String key = uid + "|" + ioc.family;
        long now = System.currentTimeMillis();
        synchronized (c2Alerted) {
            Long last = c2Alerted.get(key);
            if (last != null && now - last < 6L * 3600 * 1000) return;
            c2Alerted.put(key, now);
        }
        History.add(this, History.DETECTION, "Blocat: " + qname + " (" + ioc.family + ")" + (who == null ? "" : " cerut de " + who), null, null);
        Notifier.threat(this, 7300 + Math.abs(key.hashCode() % 500),
            system ? "Aplicație de sistem care vorbește cu un backdoor" : "Conexiune către un server de malware blocată",
            (who == null ? "O aplicație" : who) + " a încercat să contacteze " + qname + ", server al " + ioc.family
                + ". Kira a blocat conexiunea. " + (system ? "Deschide Kira › Aplicații › Sistemul telefonului pentru pașii următori." : "Deschide Kira și scanează aplicațiile."),
            "apps");
    }

    private int ownerUid(byte[] pkt, int ihl) {
        if (android.os.Build.VERSION.SDK_INT < 29) return -1;
        try {
            if (cmForUid == null) cmForUid = getSystemService(ConnectivityManager.class);
            InetAddress src = InetAddress.getByAddress(new byte[]{pkt[12], pkt[13], pkt[14], pkt[15]});
            InetAddress dst = InetAddress.getByAddress(new byte[]{pkt[16], pkt[17], pkt[18], pkt[19]});
            int sport = ((pkt[ihl] & 0xff) << 8) | (pkt[ihl + 1] & 0xff);
            return cmForUid.getConnectionOwnerUid(android.system.OsConstants.IPPROTO_UDP,
                new java.net.InetSocketAddress(src, sport), new java.net.InetSocketAddress(dst, 53));
        } catch (Exception e) { return -1; }
    }

    private void logOwner(byte[] pkt, int ihl, String qname, boolean wasBlocked) {
        if (android.os.Build.VERSION.SDK_INT < 29) return;
        try {
            if (cmForUid == null) cmForUid = getSystemService(ConnectivityManager.class);
            InetAddress src = InetAddress.getByAddress(new byte[]{pkt[12], pkt[13], pkt[14], pkt[15]});
            InetAddress dst = InetAddress.getByAddress(new byte[]{pkt[16], pkt[17], pkt[18], pkt[19]});
            int sport = ((pkt[ihl] & 0xff) << 8) | (pkt[ihl + 1] & 0xff);
            int uid = cmForUid.getConnectionOwnerUid(android.system.OsConstants.IPPROTO_UDP,
                new java.net.InetSocketAddress(src, sport), new java.net.InetSocketAddress(dst, 53));
            DnsLog.get(this).record(uid, qname, wasBlocked);
        } catch (Exception ignored) {}
    }

    private boolean blocked(String host) {
        synchronized (cache) { Boolean b = cache.get(host); if (b != null) return b; }
        boolean res = false;
        if (AutoQuarantine.isBlocked(userBlocked, host)) { synchronized (cache) { cache.put(host, true); } return true; }   // 2.6.0
        if (Prefs.of(this).getBoolean("filter_threats", true) && SystemDefense.get(this).domain(host) != null) { synchronized (cache) { cache.put(host, true); } return true; }   // 2.7.0 backdoor C2
        try {
            Set<String> cats = KnowledgePacks.allowedDomain(this, host) ? new java.util.HashSet<String>() : db.domainCategories(host);
            res = (Prefs.of(this).getBoolean("filter_threats", true) && (cats.contains("threat") || cats.contains("scam")))
                || (Prefs.filterAdult(this) && cats.contains("adult"))
                || (Prefs.filterGambling(this) && cats.contains("gambling"));
        } catch (Exception e) { Log.w(TAG, "list not read", e); return res; }     // not remembered: the next question looks again
        synchronized (cache) { cache.put(host, res); }
        return res;
    }

    /** Clears cached decisions after the user changes the categories. */
    static void settingsChanged(Context c) { refresh(c, false); }
    static void categoriesChanged(Context c) { refresh(c, true); }
    private static void refresh(Context c, boolean reopen) {
        if (running) c.startService(new Intent(c, WebFilterVpn.class).setAction("com.kira.mobile.VPN_REFRESH").putExtra(EXTRA_REOPEN, reopen));
    }
    private static final String EXTRA_REOPEN = "reopen";

    /** The fixed "DNS privat" server set in Android, or null. Names asked through it go encrypted past any DNS filter. */
    static String privateDns(Context c) {
        if (Build.VERSION.SDK_INT < 28) return null;
        try {
            ConnectivityManager cm = c.getSystemService(ConnectivityManager.class);
            LinkProperties lp = cm.getLinkProperties(cm.getActiveNetwork());
            return lp == null ? null : lp.getPrivateDnsServerName();
        } catch (Exception e) { return null; }
    }

    /**
     * 3.0.3: the network Android itself uses now comes first. Until now it was the first one in Android's list: with Wi-Fi and mobile data on
     * at the same time that could be the mobile one, whose DNS server does not answer over Wi-Fi, and nothing on the phone found the internet.
     */
    private void refreshUpstream(boolean force) {
        long now = System.currentTimeMillis();
        if (!force && now - upstreamCheckedAt < 60_000 && !upstream.isEmpty()) return;
        upstreamCheckedAt = now;
        List<InetAddress> found = new ArrayList<InetAddress>();
        Network chosen = null;
        int best = -1;
        boolean valid = false;
        String kind = "nicio rețea";
        ConnectivityManager cm = getSystemService(ConnectivityManager.class);
        Network active = cm == null ? null : cm.getActiveNetwork();      // Kira is outside its own VPN, so this is the real network
        if (cm != null) for (Network n : cm.getAllNetworks()) {
            NetworkCapabilities caps = cm.getNetworkCapabilities(n);
            if (caps == null || caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN) || !caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)) continue;
            LinkProperties lp = cm.getLinkProperties(n);
            if (lp == null) continue;
            List<InetAddress> dns = new ArrayList<InetAddress>();
            for (InetAddress a : lp.getDnsServers()) if (a instanceof Inet4Address) dns.add(a);
            for (InetAddress a : lp.getDnsServers()) if (!(a instanceof Inet4Address)) dns.add(a);
            if (dns.isEmpty()) continue;
            boolean validated = caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED), mobile = caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR);
            int rank = DnsWire.rank(n.equals(active), validated, mobile);
            if (rank <= best) continue;
            best = rank; chosen = n; found = dns; valid = validated;
            kind = (mobile ? "date mobile" : caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) ? "Wi-Fi" : "altă rețea") + (active == null ? ", oprită pentru Kira" : n.equals(active) ? "" : ", nu cea principală");
        }
        if (found.isEmpty()) {
            // Last resort only when the network reports no DNS server: Quad9 (non-profit, no logging of IPs).
            try { found.add(InetAddress.getByName("9.9.9.9")); } catch (Exception ignored) {}
        }
        upstream = found;
        upstreamNet = chosen;
        upstreamValid = valid;
        upstreamKind = kind;
    }
    private volatile String upstreamKind = "";

    private synchronized void shutdown() {
        running = false;
        if (logApps) try { DnsLog.get(this).save(); } catch (Exception ignored) {}
        try { if (tun != null) tun.close(); } catch (Exception ignored) {}
        tun = null;
        out = null;
        ExecutorService p = pool; pool = null;
        if (p != null) p.shutdownNow();
        try { stopForeground(true); } catch (Exception ignored) {}
    }

    @Override public void onRevoke() {
        stopAsked = true;
        Prefs.of(this).edit().putBoolean("web_filter", false).remove(RETRY).apply();
        shutdown();
        stopSelf();
    }

    @Override public void onDestroy() { stopAsked = true; starting = false; shutdown(); super.onDestroy(); }
}
