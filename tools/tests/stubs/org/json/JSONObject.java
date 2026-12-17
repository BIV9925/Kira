package org.json;

/** Test stub (Android provides the real class). */
public class JSONObject {
    public JSONObject put(String k, Object v) throws JSONException { return this; }
    public JSONObject put(String k, boolean v) throws JSONException { return this; }
    public JSONObject put(String k, int v) throws JSONException { return this; }
    public String optString(String k) { return ""; }
    public String optString(String k, String d) { return d; }
    public int optInt(String k) { return 0; }
    public boolean optBoolean(String k) { return false; }
    public boolean isNull(String k) { return true; }
    public JSONArray optJSONArray(String k) { return null; }
}
