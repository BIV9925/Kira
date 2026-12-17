package com.kira.mobile;

/** Test stub: never called because online checks are off in tests. */
final class SafeBrowsing {
    static final class Result { boolean listed; String threat; int prefixesSent; }
    static final class ApiException extends Exception { ApiException(String m) { super(m); } }
    static Result checkWithDeadline(String key, String url, long ms) throws Exception { throw new IllegalStateException("offline test"); }
    static String threatText(String t) { return t; }
}
