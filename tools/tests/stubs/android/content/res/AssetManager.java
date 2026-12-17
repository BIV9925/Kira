package android.content.res;

/** Test stub. */
public abstract class AssetManager {
    public abstract java.io.InputStream open(String name) throws java.io.IOException;
    public String[] list(String path) throws java.io.IOException { return new String[0]; }
}
