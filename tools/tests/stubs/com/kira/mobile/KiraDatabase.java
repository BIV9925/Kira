package com.kira.mobile;

/** Test stub: an empty local threat database. */
final class KiraDatabase {
    static KiraDatabase get(android.content.Context c) { return null; }
    java.util.Set<String> domainCategories(String host) { return new java.util.HashSet<String>(); }
    String domainSource(String host, String cat) { return null; }
    static String sourceName(String s) { return s; }
}
