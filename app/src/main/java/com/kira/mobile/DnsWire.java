package com.kira.mobile;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.InetSocketAddress;
import java.net.SocketTimeoutException;
import java.util.Locale;

/** DNS messages of the web filter: reading the question, building answers, asking a server. Pure Java, tested offline. */
final class DnsWire {
    static final int SERVFAIL = 2, NXDOMAIN = 3;
    private DnsWire() {}

    /** Which network to ask: the one Android uses, then one that surely reaches the internet, then Wi-Fi before mobile data. */
    static int rank(boolean active, boolean validated, boolean mobile) { return (active ? 4 : 0) + (validated ? 2 : 0) + (mobile ? 0 : 1); }

    /** "IPv4 local", "IPv6 public"…: enough to understand a failure, without the address itself. */
    static String kind(java.net.InetAddress a) {
        boolean v6 = a instanceof java.net.Inet6Address, local = a.isLinkLocalAddress() || a.isSiteLocalAddress() || a.isLoopbackAddress() || v6 && (a.getAddress()[0] & 0xfe) == 0xfc;
        return (v6 ? "IPv6" : "IPv4") + (a.isLinkLocalAddress() ? " link-local" : local ? " local" : " public");
    }

    /** The error code (EPERM, ENETUNREACH…) if there is one, otherwise the kind of error. */
    static String reason(Throwable e) {
        for (Throwable t = e; t != null; t = t.getCause()) {
            java.util.regex.Matcher m = java.util.regex.Pattern.compile("\\bE[A-Z]{3,}\\b").matcher(String.valueOf(t.getMessage()));
            if (m.find()) return m.group();
        }
        return e.getClass().getSimpleName();
    }

    /** The name asked for, in small letters, or null. */
    static String qname(byte[] p, int off, int len) {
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

    /**
     * 3.0.3: names through which a phone or a browser learns that it may ask another, encrypted DNS server directly, past the filter.
     * "resolver.arpa" must not be passed on by a DNS forwarder (RFC 9462, 6.1); the others are Mozilla's sign for "this network filters names" and Firefox's
     * own servers: without them Firefox asks the phone again, like the other browsers.
     */
    static boolean detour(String name) {
        return name != null && (name.equals("resolver.arpa") || name.endsWith(".resolver.arpa") || name.equals("use-application-dns.net")
            || name.equals("mozilla.cloudflare-dns.com") || name.equals("firefox.dns.nextdns.io"));
    }

    /** An answer without records: the question comes back with this result code. */
    static byte[] answer(byte[] p, int off, int len, int rcode) {
        int end = off + 12;
        while (end < off + len && p[end] != 0) end += 1 + (p[end] & 0xff);
        int n = Math.min(len, end + 5 - off);        // header + name + type + class; what follows (EDNS) is not repeated
        byte[] dns = new byte[n];
        System.arraycopy(p, off, dns, 0, n);
        dns[2] = (byte) (0x80 | (dns[2] & 0x79));    // QR=1, keep opcode + RD
        dns[3] = (byte) (0x80 | rcode);              // RA=1
        for (int i = 6; i < 12; i++) dns[i] = 0;     // no answers / authority / additional
        return dns;
    }

    /** A question for the IPv4 address of a name. */
    static byte[] query(String host, int id) {
        ByteArrayOutputStream o = new ByteArrayOutputStream();
        byte[] head = {(byte) (id >> 8), (byte) id, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0};
        o.write(head, 0, head.length);
        for (String l : host.split("\\.")) { o.write(l.length()); for (int i = 0; i < l.length(); i++) o.write(l.charAt(i)); }
        byte[] tail = {0, 0, 1, 0, 1};
        o.write(tail, 0, tail.length);
        return o.toByteArray();
    }

    /** Sends one question and waits for its answer (same number, same server). Null = no answer in time. */
    static byte[] exchange(DatagramSocket s, InetSocketAddress server, byte[] q, int off, int len, int timeoutMs) throws IOException {
        s.connect(server);                            // only answers of this server are accepted
        s.send(new DatagramPacket(q, off, len, server));
        byte[] buf = new byte[4096];
        long end = System.nanoTime() + timeoutMs * 1_000_000L;
        while (true) {
            int left = (int) ((end - System.nanoTime()) / 1_000_000L);
            if (left <= 0) return null;
            s.setSoTimeout(left);
            DatagramPacket r = new DatagramPacket(buf, buf.length);
            try { s.receive(r); } catch (SocketTimeoutException e) { return null; }
            if (r.getLength() >= 12 && buf[0] == q[off] && buf[1] == q[off + 1]) return java.util.Arrays.copyOf(buf, r.getLength());
        }
    }

    /** Wraps a DNS answer into IPv4/UDP addressed back to the app that asked. */
    static byte[] wrap(byte[] req, int ihl, byte[] dns, int dnsLen) {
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
        return p;
    }
}
