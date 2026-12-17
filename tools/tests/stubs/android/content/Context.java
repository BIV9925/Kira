package android.content;

/** Test stub: the link and message engines never touch Android when built with the test constructor. */
public abstract class Context {
    public abstract Context getApplicationContext();
    public abstract android.content.res.AssetManager getAssets();
    public abstract java.io.File getFilesDir();
}
