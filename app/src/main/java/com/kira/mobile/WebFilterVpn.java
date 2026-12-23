package com.kira.mobile;

import android.content.Context;
import android.content.Intent;
import android.content.SharedPreferences;
import android.net.ConnectivityManager;
import android.net.LinkProperties;
import android.net.Network;
import android.net.NetworkCapabilities;
import android.net.VpnService;
import android.os.ParcelFileDescriptor;
import android.util.Log;

import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.Inet4Address;
import java.net.InetAddress;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;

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
    static final java.util.concurrent.atomic.AtomicLong dropped = new java.util.concurrent.atomic.AtomicLong();

    private ParcelFileDescriptor tun;
    private Thread reader;
    private FileOutputStream out;
    private volatile ExecutorService pool;
    private volatile List<InetAddress> upstream = new ArrayList<InetAddress>();
    private volatile Network upstreamNet;
    private volatile long upstreamCheckedAt;
    private KiraDatabase db;
    /** 2.6.0: sites Kira found dangerous while checking links (Setări can clear the list). */
    private volatile Set<String> userBlocked = new java.util.HashSet<String>();
    private final Map<String, Boolean> cache = new LinkedHashMap<String, Boolean>(512, 0.75f, true) {
        @Override protected boolean removeEldestEntry(Map.Entry<String, Boolean> e) { return size() > 3000; }
    };

    public static boolean isRunning() { return running; }

    public static void start(Context c) { c.startService(new Intent(c, WebFilterVpn.class).setAction(ACTION_START)); }
    public static void stop(Context c) { c.startService(new Intent(c, WebFilterVpn.class).setAction(ACTION_STOP)); }

    @Override public int onStartCommand(Intent intent, int flags, int startId) {
        if (intent != null && ACTION_STOP.equals(intent.getAction())) {
            Prefs.of(this).edit().putBoolean("web_filter", false).apply();
            shutdown();
            stopSelf();
            return START_NOT_STICKY;
        }
        if (intent != null && "com.kira.mobile.VPN_REFRESH".equals(intent.getAction())) {
            synchronized (cache) { cache.clear(); }
            userBlocked = AutoQuarantine.blocked(this);
            logApps = Prefs.dnsPerApp(this);
            if (tun != null) return START_STICKY;
        }
        if (tun == null) {
            try { establish(); }
            catch (Exception e) { Log.e(TAG, "cannot start", e); shutdown(); stopSelf(); return START_NOT_STICKY; }
        }
        return START_STICKY;
    }

    private void establish() throws Exception {
        db = KiraDatabase.get(this);
        userBlocked = AutoQuarantine.blocked(this);
        logApps = Prefs.dnsPerApp(this);
        refreshUpstream(true);
        Builder b = new Builder()
            .setSession("Kira – filtru web")
            .addAddress(TUN_ADDR, 32)
            .addDnsServer(DNS_ADDR)
            .addRoute(DNS_ADDR, 32)
            .setBlocking(true)
            .setMtu(1500);
        try { b.addDisallowedApplication(getPackageName()); } catch (Exception ignored) {}
        tun = b.establish();
        if (tun == null) throw new IllegalStateException("VPN permission missing");
        out = new FileOutputStream(tun.getFileDescriptor());
        pool = new ThreadPoolExecutor(6, 6, 30, TimeUnit.SECONDS, new ArrayBlockingQueue<Runnable>(QUEUE), (r, e) -> dropped.incrementAndGet());      // a new one at every start: shutdown() ends the old one
        running = true;
        Prefs.of(this).edit().putBoolean("web_filter", true).apply();
        reader = new Thread(new Runnable() { @Override public void run() { loop(); } }, "kira-dns");
        reader.start();
    }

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
        final String qname = qname(pkt, dnsOff, dnsLen);
        final boolean isBlocked = qname != null && blocked(qname);
        final SystemDefense.Ioc c2 = isBlocked ? SystemDefense.get(this).domain(qname) : null;
        if (c2 != null) c2Alert(pkt, ihl, qname, c2);                       // 2.7.0: always, even without the per-app log
        else if (logApps && qname != null) logOwner(pkt, ihl, qname, isBlocked);   // 2.6.0 Pro, before the answer closes the app's socket
        if (isBlocked) {
            byte[] dns = new byte[dnsLen];
            System.arraycopy(pkt, dnsOff, dns, 0, dnsLen);
            dns[2] = (byte) (0x80 | (dns[2] & 0x79));   // QR=1, keep opcode + RD
            dns[3] = (byte) 0x83;                        // RA=1, RCODE=3 (NXDOMAIN)
            for (int i = 6; i < 12; i++) dns[i] = 0;     // no answers / authority / additional
            reply(pkt, ihl, dns, dns.length);
            SharedPreferences p = Prefs.of(this);
            p.edit().putLong("filter_blocked", p.getLong("filter_blocked", 0) + 1).apply();
            return;
        }
        ExecutorService p = pool;
        final long asked = android.os.SystemClock.elapsedRealtime();
        if (p != null) p.execute(new Runnable() {
            @Override public void run() {
                // the app has asked again by now: an old answer would only delay the new questions
                if (android.os.SystemClock.elapsedRealtime() - asked > STALE_MS) { dropped.incrementAndGet(); return; }
                forward(pkt, ihl, dnsOff, dnsLen);
            }
        });
    }

    private void forward(byte[] pkt, int ihl, int dnsOff, int dnsLen) {
        refreshUpstream(false);
        List<InetAddress> servers = upstream;
        for (InetAddress server : servers) {
            DatagramSocket s = null;
            try {
                s = new DatagramSocket();
                protect(s);
                Network net = upstreamNet;
                if (net != null) try { net.bindSocket(s); } catch (Exception ignored) {}
                s.setSoTimeout(4000);
                s.connect(server, 53);                    // only answers of this server are accepted
                s.send(new DatagramPacket(pkt, dnsOff, dnsLen, server, 53));
                byte[] resp = new byte[4096];
                DatagramPacket r = new DatagramPacket(resp, resp.length);
                do s.receive(r); while (r.getLength() < 12 || resp[0] != pkt[dnsOff] || resp[1] != pkt[dnsOff + 1]);   // same question number
                reply(pkt, ihl, resp, r.getLength());
                return;
            } catch (Exception e) {
                upstreamCheckedAt = 0;
            } finally { if (s != null) s.close(); }
        }
    }

    /** Wraps a DNS answer into IPv4/UDP addressed back to the app that asked. */
    private void reply(byte[] req, int ihl, byte[] dns, int dnsLen) {
        int total = 20 + 8 + dnsLen;
        byte[] p = new byte[total];
        p[0] = 0x45; p[1] = 0;
        p[2] = (byte) (total >> 8); p[3] = (byte) total;
        p[6] = 0x40; p[8] = 64; p[9] = 17;
        System.arraycopy(req, 16, p, 12, 4);   // src = original destination
        System.arraycopy(req, 12, p, 16, 4);   // dst = original source
        int sum = 0;
        for (int i = 0; i < 20; i += 2) sum += ((p[i] & 0xff) << 8) | (p[i + 1] & 0xff);
        while ((sum >> 16) != 0) sum = (sum & 0xffff) + (sum >> 16);
        int cs = ~sum & 0xffff;
        p[10] = (byte) (cs >> 8); p[11] = (byte) cs;
        p[20] = req[ihl + 2]; p[21] = req[ihl + 3];   // src port 53
        p[22] = req[ihl]; p[23] = req[ihl + 1];       // dst port = client's port
        p[24] = (byte) ((8 + dnsLen) >> 8); p[25] = (byte) (8 + dnsLen);
        System.arraycopy(dns, 0, p, 28, dnsLen);       // UDP checksum 0 = not used (allowed for IPv4)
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
        } catch (Exception ignored) {}
        synchronized (cache) { cache.put(host, res); }
        return res;
    }

    /** Clears cached decisions after the user changes the categories. */
    static void settingsChanged(Context c) {
        if (running) c.startService(new Intent(c, WebFilterVpn.class).setAction("com.kira.mobile.VPN_REFRESH"));
    }

    private void refreshUpstream(boolean force) {
        long now = System.currentTimeMillis();
        if (!force && now - upstreamCheckedAt < 60_000 && !upstream.isEmpty()) return;
        upstreamCheckedAt = now;
        List<InetAddress> found = new ArrayList<InetAddress>();
        Network chosen = null;
        ConnectivityManager cm = getSystemService(ConnectivityManager.class);
        if (cm != null) for (Network n : cm.getAllNetworks()) {
            NetworkCapabilities caps = cm.getNetworkCapabilities(n);
            if (caps == null || caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN) || !caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)) continue;
            LinkProperties lp = cm.getLinkProperties(n);
            if (lp == null) continue;
            List<InetAddress> dns = new ArrayList<InetAddress>();
            for (InetAddress a : lp.getDnsServers()) if (a instanceof Inet4Address) dns.add(a);
            for (InetAddress a : lp.getDnsServers()) if (!(a instanceof Inet4Address)) dns.add(a);
            if (dns.isEmpty()) continue;
            boolean validated = caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED);
            if (chosen == null || validated) { chosen = n; found = dns; if (validated) break; }
        }
        if (found.isEmpty()) {
            // Last resort only when the network reports no DNS server: Quad9 (non-profit, no logging of IPs).
            try { found.add(InetAddress.getByName("9.9.9.9")); } catch (Exception ignored) {}
        }
        upstream = found;
        upstreamNet = chosen;
    }

    private static String qname(byte[] p, int off, int len) {
        int i = off + 12, end = off + len;
        StringBuilder b = new StringBuilder();
        while (i < end) {
            int l = p[i] & 0xff;
            if (l == 0) break;
            if ((l & 0xc0) != 0 || i + 1 + l > end) return null;
            if (b.length() > 0) b.append('.');
            for (int k = 0; k < l; k++) b.append((char) (p[i + 1 + k] & 0xff));
            i += 1 + l;
        }
        return b.length() == 0 ? null : b.toString().toLowerCase(Locale.ROOT);
    }

    private void shutdown() {
        running = false;
        if (logApps) try { DnsLog.get(this).save(); } catch (Exception ignored) {}
        try { if (tun != null) tun.close(); } catch (Exception ignored) {}
        tun = null;
        synchronized (this) { out = null; }
        ExecutorService p = pool; pool = null;
        if (p != null) p.shutdownNow();
    }

    @Override public void onRevoke() {
        Prefs.of(this).edit().putBoolean("web_filter", false).apply();
        shutdown();
        stopSelf();
    }

    @Override public void onDestroy() { shutdown(); super.onDestroy(); }
}
