package com.kira.mobile;

/** Test stub: tests never go online; this only keeps the code compiling. */
final class NetLog {
    static java.net.HttpURLConnection open(String url, String purpose, String sent) throws java.io.IOException {
        return (java.net.HttpURLConnection) new java.net.URL(url).openConnection();
    }
}
