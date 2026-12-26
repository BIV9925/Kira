package com.kira.mobile;

import android.Manifest;
import android.annotation.TargetApi;
import android.app.Activity;
import android.app.AlertDialog;
import android.app.Dialog;
import android.content.ActivityNotFoundException;
import android.content.DialogInterface;
import android.content.Intent;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;
import android.graphics.Typeface;
import android.graphics.drawable.ColorDrawable;
import android.graphics.drawable.GradientDrawable;
import android.net.Uri;
import android.os.Build;
import android.os.Bundle;
import android.os.Environment;
import android.provider.Settings;
import android.view.Gravity;
import android.view.View;
import android.view.ViewGroup;
import android.view.WindowInsets;
import android.view.Window;
import android.window.OnBackInvokedCallback;
import android.window.OnBackInvokedDispatcher;
import android.widget.EditText;
import android.widget.ImageView;
import android.widget.LinearLayout;
import android.widget.ProgressBar;
import android.widget.ScrollView;
import android.widget.TextView;
import android.widget.Toast;

import java.io.InputStream;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/**
 * The only screen: header (Back, title, "i"), one page, five tabs. 2.8.0: every page is built by {@link Pages};
 * this class keeps the way back (a stack of pages), the intents from other apps and the actions that need Android.
 */
public final class MainActivity extends Activity {
    static final String EXTRA_TAB = "tab";
    static final int REQ_TREE = 1, REQ_FILE = 2, REQ_IMPORT = 3, REQ_RESTORE = 4, REQ_PERMS = 5, REQ_VPN = 6, REQ_PACK = 7, REQ_USB = 8, REQ_EXPORT = 9, REQ_QR = 10;

    /** One open page. The phone's Back button always returns to the page below it, at the same scroll position. */
    private static final class Page {
        final String id; final Object arg; int y;
        Page(String id, Object arg) { this.id = id; this.arg = arg; }
    }

    /** What a result page shows: the verdict and, for actions, the app or the file it is about. */
    static final class Target {
        Verdict v; final String pkg; final Uri uri; boolean loading, canDeep;
        Target(Verdict v, String pkg, Uri uri) { this.v = v; this.pkg = pkg; this.uri = uri; }
    }

    private Ui ui;
    private Pages pages;
    private final ArrayList<Page> stack = new ArrayList<Page>();
    private LinearLayout content;
    private ScrollView scroll;
    private TextView titleView;
    private View backButton;
    private Dialog sheet;
    private final List<LinearLayout> navButtons = new ArrayList<LinearLayout>();
    private String tab = "home";
    boolean ready;
    private BackHook backHook;

    // state kept across pages (scans themselves live in ScanEngine, outside the screen)
    PrivacyAudit.Result privacy;
    final List<Verdict> linkResults = new ArrayList<Verdict>();
    /** Text typed in a field and not saved yet, so that a redraw does not lose it. */
    final Map<String, String> drafts = new HashMap<String, String>();
    private String pendingLinkText, pendingUsbUuid;
    private Quarantine.Item pendingRestore;
    /** 2.6.0 Pro report waiting for the user to pick where to save it. */
    private String pendingExport;
    private boolean pendingExportPdf;
    volatile boolean updating, singleBusy, statsLoading, privacyLoading, linkBusy, trackBusy, systemBusy, systemStop;
    boolean updateRan;
    volatile String updateStep = "", trackStep = "", systemStep = "";
    List<Verdict> trackList;
    List<String> trackPkgs;
    SystemCheck.Result systemResult;
    private String renderedSig = "";
    private final ScanEngine.Listener scanListener = this::onScanStateChanged;

    // live views of the current page
    ProgressBar progress;
    TextView status, counter;

    @Override protected void onCreate(Bundle b) {
        super.onCreate(b);
        ui = new Ui(this);
        pages = new Pages(this, ui);
        stack.add(new Page("home", null));
        getWindow().setStatusBarColor(Ui.BG);
        getWindow().setNavigationBarColor(Ui.CARD);
        buildShell();
        if (Build.VERSION.SDK_INT >= 33) backHook = new BackHook(this);
        if (Build.VERSION.SDK_INT >= 33 && checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED)
            requestPermissions(new String[]{Manifest.permission.POST_NOTIFICATIONS}, REQ_PERMS);
        Notifier.ensureChannels(this);
        content.addView(ui.state("Se pregătește Kira…", Ui.TEXT, "Prima pornire durează câteva secunde."));
        content.addView(ui.bar(0, 0));
        Workers.MISC.execute(() -> {
            KiraDatabase.get(MainActivity.this);       // installs bundled signatures on first run / after an update
            ContentRules.get(MainActivity.this);
            KiraJobService.schedule(MainActivity.this);
            try { PhoneCheck.refresh(MainActivity.this, false); } catch (Throwable ignored) {}
            try { UsbReports.sync(MainActivity.this); } catch (Throwable ignored) {}   // 2.8.0: alerts of a card that was taken out
            runOnUiThread(() -> {
                ready = true;                      // the screen is usable right away; the checks below run in their own rooms
                if (GuardService.guardWanted(MainActivity.this)) GuardService.start(MainActivity.this);
                handleIntent(getIntent());
            });
            if (!ScanEngine.APPS.running) Workers.APPS.execute(() -> {
                final List<Verdict> newThreats = KiraJobService.scanChangedApps(MainActivity.this, false);
                if (newThreats.isEmpty()) return;
                Prefs.of(MainActivity.this).edit().putInt("last_threats", newThreats.size()).apply();
                ui(() -> { if (on("home", "apps")) rerender(); });
            });
        });
    }

    // ------------------------------------------------------------------ pages and the way back

    private Page top() { return stack.get(stack.size() - 1); }

    /** One of these pages is on the screen now. */
    boolean on(String... ids) {
        for (String id : ids) if (id.equals(top().id)) return true;
        return false;
    }

    /** One of the five tabs: starts a new way back. */
    void show(String t) {
        if (!t.equals(tab) || stack.size() > 1) clearKeyDrafts();
        tab = t;
        stack.clear();
        stack.add(new Page(t, null));
        render(0);
    }

    /** Opens a page above the current one. */
    void open(String id, Object arg) {
        top().y = scroll.getScrollY();
        stack.add(new Page(id, arg));
        render(0);
    }

    void open(String id) { open(id, null); }

    void openScan(ScanEngine.Job job) { if (on("scan") && top().arg == job) rerender(); else open("scan", job); }

    void back() {
        if (stack.size() < 2) return;
        clearKeyDrafts();
        stack.remove(stack.size() - 1);
        render(top().y);
    }

    /** Page removed from the way back (e.g. a finished scan replaced by its results). */
    void replace(String id, Object arg) {
        stack.remove(stack.size() - 1);
        if (stack.isEmpty() || !(top().id.equals(id) && top().arg == arg)) stack.add(new Page(id, arg));
        render(0);
    }

    /** The phone's Back button: previous page, then Acasă, then out of Kira. Up to Android 12; newer versions use {@link BackHook}. */
    @Override public void onBackPressed() { if (!backInside()) super.onBackPressed(); }

    /** Back inside Kira. False: nothing left to go back to, Android closes the screen. */
    private boolean backInside() {
        if (stack.size() > 1) { back(); return true; }
        if (!"home".equals(tab) && ready) { show("home"); return true; }
        return false;
    }

    /** 3.0.1: from Android 16 onBackPressed is no longer called. Registered only while there is a page to go back to, so Android can show its own way out. */
    @TargetApi(33) private static final class BackHook {
        private final MainActivity a;
        private final OnBackInvokedCallback callback;
        private boolean on;
        BackHook(MainActivity a) { this.a = a; callback = () -> a.backInside(); }
        void set(boolean want) {
            if (want == on) return;
            on = want;
            if (want) a.getOnBackInvokedDispatcher().registerOnBackInvokedCallback(OnBackInvokedDispatcher.PRIORITY_DEFAULT, callback);
            else a.getOnBackInvokedDispatcher().unregisterOnBackInvokedCallback(callback);
        }
    }

    /** Keys that were typed but not saved are forgotten when their page closes. */
    private void clearKeyDrafts() {
        for (java.util.Iterator<String> i = drafts.keySet().iterator(); i.hasNext(); ) if (i.next().startsWith("key_")) i.remove();
    }

    /** Re-draws the current page without jumping back to the top. */
    /** 3.0.2: the filter can turn itself off while its page is open: the page must not keep saying "pornit". */
    private final Runnable filterTick = new Runnable() { @Override public void run() {
        if (!on("filter")) return;
        if (!WebFilterVpn.signature().equals(filterSig)) rerender(); else scroll.postDelayed(this, 1500);
    } };
    private String filterSig = "";

    void rerender() { if (ready) render(scroll.getScrollY()); }

    private void render(final int y) {
        Page p = top();
        for (LinearLayout b : navButtons) {
            boolean on = tab.equals(b.getTag());
            ((ImageView) b.getChildAt(0)).setColorFilter(on ? Ui.NAV_ON : Ui.MUTED);
            TextView l = (TextView) b.getChildAt(1);
            l.setTextColor(on ? Ui.NAV_ON : Ui.MUTED);
            b.setSelected(on);
        }
        // the cursor stays in its field when the page is drawn again
        View f = content.findFocus();
        Object field = f instanceof EditText ? f.getTag() : null;
        int cursor = field == null ? 0 : ((EditText) f).getSelectionStart();
        content.removeAllViews();
        progress = null; status = null; counter = null;
        titleView.setText(pages.build(p.id, p.arg, content));
        backButton.setVisibility(stack.size() > 1 ? View.VISIBLE : View.GONE);
        if (backHook != null) backHook.set(stack.size() > 1 || !"home".equals(tab));
        renderedSig = scanSig();
        scroll.removeCallbacks(filterTick);
        if (on("filter")) { filterSig = WebFilterVpn.signature(); scroll.postDelayed(filterTick, 1500); }
        if (field != null) {
            EditText e = content.findViewWithTag(field);
            if (e != null) { e.requestFocus(); e.setSelection(Math.max(0, Math.min(cursor, e.length()))); }
        }
        scroll.scrollTo(0, y);
        if (y > 0) scroll.post(() -> { if (top() == p) scroll.scrollTo(0, y); });
    }

    /** Changes only when a scan starts or ends: then the page is drawn again. Progress updates the texts in place. */
    private String scanSig() { return ScanEngine.APPS.running + "|" + ScanEngine.FILES.running + "|" + ScanEngine.USB.running + "|" + FindingsStore.version; }

    /** Called (on the screen thread, throttled) whenever a background scan makes progress. */
    private void onScanStateChanged() {
        if (!ready) return;
        if (!scanSig().equals(renderedSig)) {
            if (on("home", "apps", "applist", "files", "usb", "usbreport", "list", "health", "quar", "scan", "system")) rerender(); else renderedSig = scanSig();
            return;
        }
        if (on("scan")) pages.scanProgress((ScanEngine.Job) top().arg);
    }

    @Override public void onTrimMemory(int level) {
        super.onTrimMemory(level);
        if (level >= TRIM_MEMORY_RUNNING_LOW) { privacy = null; if (linkResults.size() > 20 && !on("linkres")) linkResults.clear(); }
    }

    @Override protected void onNewIntent(Intent intent) { super.onNewIntent(intent); setIntent(intent); if (ready) handleIntent(intent); }

    @Override protected void onResume() {
        super.onResume();
        ScanEngine.addListener(scanListener);
        WebFilterVpn.resume(this);
        if (!ready) return;
        rerender();
        Workers.MISC.execute(() -> {
            try { UsbReports.sync(MainActivity.this); } catch (Throwable ignored) {}
            final int before = FindingsStore.version;
            try { PhoneCheck.refresh(MainActivity.this, false); } catch (Throwable ignored) {}
            try { FindingsStore.prune(MainActivity.this); } catch (Throwable ignored) {}      // 3.0.0: apps and files removed outside Kira
            final boolean gone = FindingsStore.version != before;
            ui(() -> {
                boolean here = on("verdict") && top().arg instanceof Target && ((Target) top().arg).pkg != null && !installed(((Target) top().arg).pkg);
                if (here) back(); else if (on("home", "usb") || gone && on("apps", "applist", "files", "list", "health")) rerender();
            });
        });
    }

    private boolean installed(String pkg) { return FindingsStore.installed(this, pkg); }

    @Override protected void onPause() { if (scroll != null) scroll.removeCallbacks(filterTick); ScanEngine.removeListener(scanListener); super.onPause(); }

    // Scans are NOT stopped here: they belong to ScanEngine and continue in the background.
    @Override protected void onDestroy() {
        ScanEngine.removeListener(scanListener);
        if (sheet != null) { try { sheet.dismiss(); } catch (Exception ignored) {} }
        super.onDestroy();
    }

    private void handleIntent(Intent i) {
        // Other apps can send anything here (share, "Verifică cu Kira", open with): a broken or hostile
        // intent must never crash Kira or make it open its own private files.
        try { handleIntentChecked(i); }
        catch (RuntimeException e) { setIntent(new Intent()); show(tab); }
    }

    private void handleIntentChecked(Intent i) {
        String target = i == null ? null : i.getStringExtra(EXTRA_TAB);
        if (target != null && !target.matches("home|apps|files|links|settings")) target = null;
        if (i != null && i.hasExtra(UsbGuard.EXTRA_USB)) {
            String uuid = IntentGuard.usbId(i.getStringExtra(UsbGuard.EXTRA_USB));
            setIntent(new Intent());
            show("files"); open("usb", null);
            if (uuid != null) usbStart(uuid);
            return;
        }
        if (i != null && Intent.ACTION_PROCESS_TEXT.equals(i.getAction())) {
            pendingLinkText = sharedText(i.getCharSequenceExtra(Intent.EXTRA_PROCESS_TEXT));
            setIntent(new Intent());
            show("links");
            return;
        }
        if (i != null && Intent.ACTION_SEND.equals(i.getAction())) {
            String type = i.getType() == null ? "" : i.getType();
            Uri stream = i.getParcelableExtra(Intent.EXTRA_STREAM);
            if (type.startsWith("text/") && stream == null) {
                pendingLinkText = sharedText(i.getCharSequenceExtra(Intent.EXTRA_TEXT));
                target = "links";
            } else if (stream != null) {
                setIntent(new Intent());
                if (type.startsWith("image/") && uriAllowed(stream)) { show("links"); checkQr(stream, true); return; }     // 3.0.0
                show("files");
                if (uriAllowed(stream)) scanSingleFile(stream);
                return;
            }
            setIntent(new Intent());
        } else if (i != null && Intent.ACTION_VIEW.equals(i.getAction()) && i.getData() != null) {
            Uri data = i.getData();
            setIntent(new Intent());
            show("files");
            if (uriAllowed(data)) scanSingleFile(data);
            return;
        }
        if (target == null) rerender(); else show(target);   // opened again from its icon: stays on the same page
    }

    private String sharedText(CharSequence t) {
        if (IntentGuard.tooLong(t)) toast("Textul este prea lung și nu a fost verificat. Trimite doar linkul sau mesajul.");
        return IntentGuard.text(t);
    }

    /** content:// links, or file:// paths outside Kira's own private folders (see {@link IntentGuard#uriAllowed}). */
    boolean uriAllowed(Uri u) {
        if (u == null) return false;
        String path = null;
        if ("file".equalsIgnoreCase(u.getScheme()) && u.getPath() != null) {
            try { path = new java.io.File(u.getPath()).getCanonicalPath(); } catch (java.io.IOException e) { return false; }
        }
        String data = getApplicationInfo().dataDir, dataCanon = data;
        try { dataCanon = new java.io.File(data).getCanonicalPath(); } catch (java.io.IOException ignored) {}
        String dePath = null;
        if (Build.VERSION.SDK_INT >= 24) { try { dePath = createDeviceProtectedStorageContext().getDataDir().getCanonicalPath(); } catch (Exception ignored) {} }
        return IntentGuard.uriAllowed(u.getScheme(), path, data, dataCanon, dePath, "/data/data/" + getPackageName());
    }

    // ------------------------------------------------------------------ shell

    private void buildShell() {
        LinearLayout root = ui.column();
        root.setBackgroundColor(Ui.BG);
        // 3.0.1: from Android 15 the page is drawn under the system bars; the room for them, the camera cut-out and the keyboard is left here
        if (Build.VERSION.SDK_INT >= 35) root.setOnApplyWindowInsetsListener((v, in) -> {
            android.graphics.Insets i = in.getInsets(WindowInsets.Type.systemBars() | WindowInsets.Type.displayCutout() | WindowInsets.Type.ime());
            v.setPadding(i.left, i.top, i.right, i.bottom);
            return WindowInsets.CONSUMED;
        });
        else root.setFitsSystemWindows(true);

        LinearLayout header = ui.row();
        header.setMinimumHeight(ui.dp(64));
        header.setPadding(ui.dp(16), ui.dp(8), ui.dp(8), 0);
        backButton = headerButton(R.drawable.ic_k_back, 24, "Înapoi", this::back);
        LinearLayout.LayoutParams bp = new LinearLayout.LayoutParams(ui.dp(48), ui.dp(48));
        bp.setMargins(ui.dp(-12), 0, ui.dp(4), 0);
        backButton.setVisibility(View.GONE);
        header.addView(backButton, bp);
        titleView = ui.text("Kira", 22, Ui.TEXT);
        titleView.setTypeface(Typeface.DEFAULT_BOLD);
        titleView.setMaxLines(2);
        if (Build.VERSION.SDK_INT >= 28) titleView.setAccessibilityHeading(true);
        header.addView(titleView, new LinearLayout.LayoutParams(0, -2, 1f));
        header.addView(headerButton(R.drawable.ic_k_info, 26, "Informații despre această pagină", () -> { if (ready) info(pages.info(top().id)); }),
            new LinearLayout.LayoutParams(ui.dp(48), ui.dp(48)));
        root.addView(header);

        scroll = new ScrollView(this);
        scroll.setVerticalScrollBarEnabled(false);
        content = ui.column();
        content.setPadding(ui.dp(16), ui.dp(8), ui.dp(16), ui.dp(16));
        content.setFocusableInTouchMode(true);   // a text field does not open the keyboard by itself
        scroll.addView(content);
        root.addView(scroll, new LinearLayout.LayoutParams(-1, 0, 1f));

        LinearLayout nav = ui.row();
        nav.setBackgroundColor(Ui.CARD);
        nav.setPadding(ui.dp(4), ui.dp(4), ui.dp(4), ui.dp(6));
        String[][] tabs = {{"home", "Acasă"}, {"apps", "Aplicații"}, {"files", "Fișiere"}, {"links", "Linkuri"}, {"settings", "Setări"}};
        int[] icons = {R.drawable.ic_nav_home, R.drawable.ic_nav_apps, R.drawable.ic_nav_files, R.drawable.ic_nav_links, R.drawable.ic_nav_settings};
        for (int k = 0; k < tabs.length; k++) {
            final String[] t = tabs[k];
            LinearLayout item = ui.column();
            item.setGravity(Gravity.CENTER);
            item.setMinimumHeight(ui.dp(54));
            item.setTag(t[0]);
            item.addView(ui.icon(icons[k], Ui.MUTED, 24));
            TextView label = ui.text(t[1], 12, Ui.MUTED);
            label.setTypeface(Typeface.create("sans-serif-medium", Typeface.NORMAL));
            label.setGravity(Gravity.CENTER);
            label.setPadding(0, ui.dp(2), 0, 0);
            item.addView(label);
            item.setOnClickListener(v -> { if (ready) show(t[0]); });
            nav.addView(item, new LinearLayout.LayoutParams(0, -2, 1f));
            navButtons.add(item);
        }
        root.addView(nav);
        setContentView(root);
    }

    private View headerButton(int icon, int size, String what, final Runnable r) {
        ImageView b = new ImageView(this);
        b.setImageResource(icon);
        b.setColorFilter(Ui.ICON);
        int pad = ui.dp((48 - size) / 2);
        b.setPadding(pad, pad, pad, pad);
        b.setContentDescription(what);
        b.setBackground(ui.pressable(Ui.BG, 24));
        b.setOnClickListener(v -> r.run());
        return b;
    }

    // ------------------------------------------------------------------ the "i" window

    /** @param t title, then paragraphs */
    void info(String... t) {
        if (t == null || t.length == 0 || isFinishing()) return;
        if (sheet != null && sheet.isShowing()) sheet.dismiss();
        final Dialog d = new Dialog(this);
        d.requestWindowFeature(Window.FEATURE_NO_TITLE);
        LinearLayout box = ui.column();
        GradientDrawable g = new GradientDrawable();
        g.setColor(Ui.SHEET);
        float r = ui.dp(26);
        g.setCornerRadii(new float[]{r, r, r, r, 0, 0, 0, 0});
        box.setBackground(g);
        box.setPadding(ui.dp(20), ui.dp(24), ui.dp(20), ui.dp(12));
        TextView h = ui.text(t[0], 21, Ui.TEXT);
        h.setTypeface(Typeface.DEFAULT_BOLD);
        box.addView(h);
        LinearLayout lines = ui.column();
        for (int i = 1; i < t.length; i++) {
            TextView p = ui.text(t[i], 16, 0xFFDADAE0);
            p.setTextIsSelectable(true);
            p.setPadding(0, ui.dp(12), 0, 0);
            lines.addView(p);
        }
        ScrollView sv = new ScrollView(this);
        sv.addView(lines);
        box.addView(sv, new LinearLayout.LayoutParams(-1, -2, 1f));
        View ok = ui.button("Am înțeles", true, v -> d.dismiss());
        ((LinearLayout.LayoutParams) ok.getLayoutParams()).topMargin = ui.dp(20);
        box.addView(ok);
        d.setContentView(box);
        Window w = d.getWindow();
        if (w != null) {
            w.setBackgroundDrawable(new ColorDrawable(0));
            w.setLayout(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
            w.setGravity(Gravity.BOTTOM);
            w.setDimAmount(0.66f);
            w.setWindowAnimations(android.R.style.Animation_InputMethod);
        }
        sheet = d;
        d.show();
    }

    void simpleDialog(String title, String msg) { info((title + "\n\n" + msg).split("\n\n")); }

    void toast(String s) { Toast.makeText(this, s, Toast.LENGTH_LONG).show(); }

    /** Question with a way out, for steps that delete something or go online. */
    void ask(String title, String msg, String yes, final Runnable r) {
        new AlertDialog.Builder(this, android.R.style.Theme_DeviceDefault_Dialog_Alert).setTitle(title).setMessage(msg)
            .setPositiveButton(yes, (d, w) -> r.run()).setNegativeButton("Nu", null).show();
    }

    // ------------------------------------------------------------------ actions

    /** Opens a page in the browser (never inside Kira). */
    void web(String url) {
        try { startActivity(new Intent(Intent.ACTION_VIEW, Uri.parse(url))); }
        catch (ActivityNotFoundException e) { simpleDialog("Nu am găsit un browser", "Adresa este:\n\n" + url); }
    }

    void pickFile(int request) {
        startActivityForResult(new Intent(Intent.ACTION_OPEN_DOCUMENT).addCategory(Intent.CATEGORY_OPENABLE).setType("*/*"), request);
    }

    void pickFolder() { startActivityForResult(new Intent(Intent.ACTION_OPEN_DOCUMENT_TREE), REQ_TREE); }

    void appSettings(String pkg, String hint) {
        startActivity(new Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS, Uri.parse("package:" + pkg)));
        if (hint != null) toast(hint);
    }

    /** One of Android's settings pages; the general one when the phone does not have it. */
    void settings(String action) {
        try { startActivity(new Intent(action)); }
        catch (Exception e) { try { startActivity(new Intent(Settings.ACTION_SETTINGS)); } catch (Exception ignored) {} }
    }

    /** Opens the phone app with the number written; the user presses the call button. */
    void dial(String number) {
        try { startActivity(new Intent(Intent.ACTION_DIAL, Uri.parse("tel:" + number))); }
        catch (Exception e) { simpleDialog("Numărul este", number); }
    }

    void uninstall(String pkg) {
        try { startActivity(new Intent(Intent.ACTION_DELETE, Uri.parse("package:" + pkg))); }
        catch (Exception e) { appSettings(pkg, null); }
        toast("Dacă dezinstalarea e blocată, scoate întâi aplicația din Setări › Securitate › Administratori dispozitiv.");
    }

    void restore(Quarantine.Item it) {
        pendingRestore = it;
        startActivityForResult(new Intent(Intent.ACTION_CREATE_DOCUMENT).addCategory(Intent.CATEGORY_OPENABLE)
            .setType("application/octet-stream").putExtra(Intent.EXTRA_TITLE, it.name), REQ_RESTORE);
    }

    void scanApps() {
        ScanEngine.startApps(this, Prefs.of(this).getBoolean("scan_system", false));
        openScan(ScanEngine.APPS);
    }

    void toggleFilter() {
        if (WebFilterVpn.isRunning() || WebFilterVpn.isStarting()) { WebFilterVpn.stop(this); scroll.postDelayed(() -> { if (on("filter")) rerender(); }, 600); return; }
        Intent prep = android.net.VpnService.prepare(this);
        if (prep == null) { onActivityResult(REQ_VPN, RESULT_OK, new Intent()); return; }
        // 3.0.1: what the filter does with the data is said before Android asks (also a Google Play rule)
        ask("Filtrul web folosește un VPN local",
            "Kira vede numele site-urilor pe care le caută aplicațiile (întrebările DNS), ca să le compare cu listele de pe telefon și să le blocheze pe cele periculoase.\n\n"
            + "• Verificarea se face pe telefon. Nimic nu ajunge la autorul Kira.\n"
            + "• Întrebările care nu sunt blocate merg la serverul DNS al rețelei tale, ca și fără Kira.\n"
            + "• Site-urile nu sunt notate, decât dacă pornești tu „Domenii per aplicație”.\n"
            + "• Android permite un singur VPN deodată.", "Accept", () -> startActivityForResult(prep, REQ_VPN));
    }

    /** Result page of an app: opened at once, then the app is analysed again (live permissions, trackers). */
    void openApp(Verdict known, final String pkg, String label) {
        Verdict v = known;
        if (v == null) { v = new Verdict(); v.target = label; v.detail = pkg; v.kind = "app"; }
        final Target t = new Target(v, pkg, null);
        t.loading = true;
        open("verdict", t);
        Workers.QUICK.execute(() -> {
            Verdict r = null;
            try {
                AppScanner sc = new AppScanner(MainActivity.this);
                sc.withTrackers = true;
                PackageInfo p = sc.installed(pkg);
                if (p != null) r = sc.scanInstalled(p);
                if (r != null && r.level != Verdict.Level.ERROR) FindingsStore.updateApp(MainActivity.this, r);      // 3.0.4: the lists show the same thing as the report
            } catch (Throwable ignored) {}
            final Verdict res = r;
            ui(() -> {
                t.loading = false;
                if (res != null) { if (res.kind == null || res.kind.isEmpty()) res.kind = "app"; t.v = res; }
                else if (known == null) { t.v.level = Verdict.Level.ERROR; t.v.reasons.add("Aplicația nu a putut fi analizată. Poate a fost dezinstalată."); }
                if (top().arg == t) rerender();
            });
        });
    }

    void openVerdict(Verdict v) {
        boolean file = "file".equals(v.kind) || "usb".equals(v.kind);
        if ("app".equals(v.kind) || v.kind == null || v.kind.isEmpty()) openApp(v, v.detail == null ? "" : v.detail.split(" ")[0], v.target);
        else open("verdict", new Target(v, null, file && v.uri != null && !v.uri.isEmpty() && !"null".equals(v.uri) ? Uri.parse(v.uri) : null));
    }

    private void showLinkResults() {
        if (!"links".equals(tab)) { rerender(); return; }   // the user moved on: the results wait in Linkuri
        while (stack.size() > 1) stack.remove(stack.size() - 1);
        if (linkResults.size() == 1) open("verdict", new Target(linkResults.get(0), null, null));
        else open("linkres");
    }

    /** Text shared from another app: checked at once. Called when the Linkuri page is drawn. */
    void checkPendingLink() {
        if (pendingLinkText == null) return;
        final String t = pendingLinkText;
        pendingLinkText = null;
        drafts.put("message", t);
        scroll.post(() -> checkLinks(t));
    }

    void trust(final Target t) {
        new AppScanner(this).trust(t.pkg);
        History.add(this, History.ACTION, "Marcată de încredere: " + t.v.target, null, null);
        ScanEngine.APPS.removeTarget(t.v);
        t.v.kind = "app"; FindingsStore.remove(this, t.v);
        toast("Kira va ignora această aplicație cât timp semnătura ei rămâne aceeași.");
        back();
    }

    void saveSafeBrowsing(boolean isOn, final String k) {
        Prefs.of(this).edit().putBoolean("online_sb", isOn).putString("sb_key", k).apply();
        if (!isOn || k.isEmpty()) { toast(isOn ? "Lipește și cheia, altfel verificarea nu merge." : "Salvat."); return; }
        toast("Salvat. Se verifică cheia…");
        Workers.QUICK.execute(new Runnable() {
            @Override public void run() {
                String msg;
                try {
                    SafeBrowsing.checkWithDeadline(k, "https://testsafebrowsing.appspot.com/", LinkAnalyzer.ONLINE_DEADLINE_MS);
                    msg = "Cheia Google funcționează.";
                } catch (SafeBrowsing.ApiException e) {
                    msg = e.getMessage();
                } catch (java.util.concurrent.TimeoutException e) {
                    msg = "Google n-a răspuns la timp. Cheia e salvată; încearcă din nou mai târziu.";
                } catch (Exception e) {
                    msg = "Nu am putut verifica cheia acum. Încearcă din nou.";
                }
                final String m2 = msg;
                ui(new Runnable() { @Override public void run() { Toast.makeText(MainActivity.this, m2, Toast.LENGTH_LONG).show(); } });
            }
        });
    }

    /** 2.7.0: system / firmware check; its progress shows on the page. */
    void runSystemCheck() {
        if (systemBusy) return;
        systemBusy = true; systemStop = false; systemStep = "Pornesc…";
        rerender();
        Workers.MISC.execute(() -> {
            SystemCheck.Result r0 = null;
            try {
                r0 = SystemCheck.run(MainActivity.this, new SystemCheck.Progress() {
                    @Override public void update(final String text) { systemStep = text; ui(() -> { if (on("system") && status != null) status.setText(text); }); }
                    @Override public boolean cancelled() { return systemStop; }
                });
            } catch (Throwable ignored) {}
            final SystemCheck.Result r = r0;
            ui(() -> {
                systemBusy = false;
                if (!systemStop && r != null) {
                    systemResult = r;
                    History.add(MainActivity.this, History.SCAN, "Verificare sistem: " + r.device.levelText(), r.checkedApps + " aplicații preinstalate, " + r.checkedLibs + " fișiere de sistem", null);
                } else if (!systemStop) toast("Verificarea nu a putut fi făcută pe acest telefon.");
                if (on("system")) rerender();
            });
        });
    }

    /** Kira Pro: trackers, unusual permissions and data sent for all apps. */
    void runTrackers() {
        if (trackBusy) return;
        if (ScanEngine.APPS.running) { toast("Așteaptă să se termine scanarea aplicațiilor."); return; }
        trackBusy = true; trackStep = "Pornesc…";
        rerender();
        Workers.APPS.execute(() -> {
            final List<Verdict> out = new ArrayList<Verdict>();
            final List<String> pkgs = new ArrayList<String>();
            try {
                AppScanner sc = new AppScanner(MainActivity.this);
                sc.withTrackers = true;
                Map<Integer, NetworkUsage.Stats> net = NetworkUsage.perApp(MainActivity.this, ProReport.DAYS);
                List<PackageInfo> apps = sc.installedApps(false);
                int i = 0;
                for (PackageInfo p : apps) {
                    trackStep = ++i + " din " + apps.size() + " · " + p.packageName;
                    ui(() -> { if (on("track") && status != null) status.setText(trackStep); });
                    Verdict v;
                    try { v = sc.scanInstalled(p); } catch (Throwable t) { continue; }
                    NetworkUsage.Stats st = p.applicationInfo == null ? null : net.get(p.applicationInfo.uid);
                    if (st != null && st.total() > 0) v.notes.add(new Verdict.Item("📶", "Ultimele " + ProReport.DAYS + " zile: a trimis " + NetworkUsage.size(st.tx())
                        + " (în fundal " + NetworkUsage.size(st.bgTx) + ").", "", null, 1, false));
                    if (v.kind == null || v.kind.isEmpty()) v.kind = "app";
                    out.add(v); pkgs.add(p.packageName);
                }
                ScanCache.get(MainActivity.this).flush();
            } catch (Throwable ignored) {}
            ui(() -> { trackBusy = false; trackList = out; trackPkgs = pkgs; if (on("track")) rerender(); });
        });
    }

    /** 2.6.0 Kira Pro (free): the complete report, built on the phone, exportable. */
    void proReport(final Verdict v, final String pkg) {
        toast("Se construiește raportul Pro…");
        final Page from = top();
        Workers.QUICK.execute(() -> {
            String text;
            try {
                PackageInfo p = pkg == null || pkg.isEmpty() ? null : new AppScanner(MainActivity.this).installed(pkg);
                text = ProReport.build(MainActivity.this, v, p);
            } catch (Throwable t) { text = "Raportul nu a putut fi construit (" + t.getClass().getSimpleName() + ")."; }
            final String rep = text;
            ui(() -> { if (top() == from) open("proreport", new String[]{v.target, rep}); });
        });
    }

    void loadPrivacy() {
        if (privacy != null || privacyLoading) return;
        privacyLoading = true;
        Workers.MISC.execute(() -> {
            PrivacyAudit.Result r0 = null;
            try { r0 = PrivacyAudit.run(MainActivity.this); } catch (Throwable ignored) {}
            final PrivacyAudit.Result r = r0;
            ui(() -> { privacyLoading = false; privacy = r; if (r != null && on("home", "privacy")) rerender(); });
        });
    }

    void exportReport(String name, String text, boolean pdf) {
        pendingExport = text; pendingExportPdf = pdf;
        String safe = name == null ? "aplicatie" : name.replaceAll("[^A-Za-z0-9._-]+", "_");
        Intent i = new Intent(Intent.ACTION_CREATE_DOCUMENT).addCategory(Intent.CATEGORY_OPENABLE)
            .setType(pdf ? "application/pdf" : "text/plain")
            .putExtra(Intent.EXTRA_TITLE, "Kira-raport-" + safe + (pdf ? ".pdf" : ".txt"));
        startActivityForResult(i, REQ_EXPORT);
    }

    /** Mod offline: explains why nothing happens instead of failing with a network error. */
    boolean offlineBlocked() {
        if (!Prefs.offline(this)) return false;
        simpleDialog("Mod offline activ", "Kira nu se conectează la internet cât timp „Mod offline” e pornit (Setări › Confidențialitate și internet). "
            + "Toate scanările locale funcționează normal.");
        return true;
    }

    static final String PRIVACY_TEXT =
        "Implicit: NIMIC. Kira nu are cont, statistici, reclame sau rapoarte de erori trimise automat. Scanările de aplicații, fișiere și linkuri, "
        + "istoricul și rezultatele rămân în spațiul privat al aplicației.\n\n"
        + "Doar dacă pornești sau apeși tu:\n\n"
        + "• Actualizare semnături: descarcă liste ÎNTREGI de pe GitHub (HaGeZi) și, cu cheia ta, de la abuse.ch (MalwareBazaar, URLhaus, ThreatFox). "
        + "Se trimite doar cheia abuse.ch. Serverele văd adresa IP, nu ce ai pe telefon.\n\n"
        + "• Verificare online a linkurilor (Google Safe Browsing): primii 4 octeți din amprenta SHA-256 a adresei, comuni pentru mii de site-uri. Linkul nu pleacă.\n\n"
        + "• VirusTotal (buton, cu cheia ta): doar amprenta SHA-256 a fișierului sau a aplicației. Fișierul NU este încărcat.\n\n"
        + "• „Află destinația”: o singură întrebare către serviciul de scurtare (bit.ly etc.), fără a deschide site-ul final.\n\n"
        + "• Filtrul web: numele site-urilor (DNS) merg la serverul DNS al rețelei tale, exact ca fără Kira; nu sunt salvate.\n\n"
        + "• Pachete de cunoștințe (.kpack): le importi tu dintr-un fișier; nu se descarcă nimic.\n\n"
        + "Mod offline (Setări): oprește TOATE conexiunile de mai sus. Fiecare conexiune făcută de Kira este notată local în "
        + "„Ce trimite Kira pe internet” (ora, site-ul, motivul și ce s-a trimis), ca să poți verifica.\n\n"
        + "Istoricul nu conține linkurile verificate și se poate șterge oricând (Acasă › Istoric).";

    /** Second opinion by fingerprint only; runs off the screen thread. */
    void virusTotalCheck(final Verdict v) {
        if (offlineBlocked()) return;
        final String key = Prefs.virusTotalKey(this);
        if (key.isEmpty()) { simpleDialog("VirusTotal", "Adaugă cheia ta gratuită VirusTotal în Setări › VirusTotal. Kira trimite doar amprenta SHA-256, nu fișierul."); return; }
        Toast.makeText(this, "Se întreabă VirusTotal (doar amprenta)…", Toast.LENGTH_SHORT).show();
        Workers.QUICK.execute(new Runnable() {
            @Override public void run() {
                String msg;
                try {
                    VirusTotal.Result r = VirusTotal.lookup(key, v.sha256);
                    msg = r.text();
                    History.add(MainActivity.this, History.ACTION, "VirusTotal: " + v.target, msg, "VirusTotal");
                } catch (SafeBrowsing.ApiException e) { msg = e.getMessage(); }
                catch (Throwable e) { msg = "Verificarea VirusTotal a eșuat."; }
                final String m = msg;
                ui(new Runnable() { @Override public void run() { simpleDialog("VirusTotal · " + v.target, m + "\n\nSHA-256: " + v.sha256); } });
            }
        });
    }

    /** Database statistics from the cache; computes them once in the background (a few hundred ms on big lists). */
    long[] stats() {
        long[] st = KiraDatabase.cachedStats(this);
        if (st == null && !statsLoading) {
            statsLoading = true;
            Workers.MISC.execute(new Runnable() {
                @Override public void run() {
                    try {
                        KiraDatabase db = KiraDatabase.get(MainActivity.this);
                        long[] v = db.stats();
                        KiraDatabase.storeStats(MainActivity.this, v);
                        String upd = db.meta("last_update"), built = db.meta("built_at_utc");
                        android.content.SharedPreferences.Editor e = Prefs.of(MainActivity.this).edit();
                        if (upd != null) e.putString("db_last_update", upd); else e.remove("db_last_update");
                        if (built != null) e.putString("db_built_at", built); else e.remove("db_built_at");
                        e.apply();
                    } catch (Throwable ignored) {}
                    ui(new Runnable() { @Override public void run() { statsLoading = false; if (on("sig", "lists", "about", "settings")) rerender(); } });
                }
            });
        }
        return st;
    }

    /** Starts the USB check, asking for the stick in the system picker when Kira has no direct access. */
    void usbStart(String uuid) {
        UsbGuard.Medium m = UsbGuard.find(this, uuid == null || uuid.isEmpty() ? null : uuid);
        if (m == null) { Toast.makeText(this, "Stickul / cardul nu mai este conectat.", Toast.LENGTH_SHORT).show(); return; }
        if (UsbGuard.start(this, m)) { openScan(ScanEngine.USB); return; }
        pendingUsbUuid = m.uuid;
        Toast.makeText(this, "Alege stickul în fereastra Android, apoi „Folosește acest folder”. Kira îl ține minte pentru data viitoare.", Toast.LENGTH_LONG).show();
        try { startActivityForResult(UsbGuard.pickerIntent(m), REQ_USB); }
        catch (Exception e) { startActivityForResult(new Intent(Intent.ACTION_OPEN_DOCUMENT_TREE), REQ_USB); }
    }

    boolean hasAllFilesAccess() {
        if (Build.VERSION.SDK_INT >= 30) return Environment.isExternalStorageManager();
        return checkSelfPermission(Manifest.permission.READ_EXTERNAL_STORAGE) == PackageManager.PERMISSION_GRANTED;
    }

    /** 3.0.1: says what the access is for before Android asks. */
    void requestAllFiles() {
        ask("Acces la toate fișierele",
            "Kira citește fișierele din memoria telefonului, inclusiv poze, documente și descărcări, ca să caute viruși. "
            + "Dacă pornești „Fișiere noi”, le verifică și când aplicația este închisă.\n\n"
            + "• Fișierele sunt citite doar pe telefon și nu sunt trimise nicăieri.\n"
            + "• Poți opri accesul oricând din setările Android.", "Accept", this::openAllFilesSetting);
    }

    private void openAllFilesSetting() {
        if (Build.VERSION.SDK_INT >= 30) {
            try { startActivity(new Intent(Settings.ACTION_MANAGE_APP_ALL_FILES_ACCESS_PERMISSION, Uri.parse("package:" + getPackageName()))); }
            catch (Exception e) { startActivity(new Intent(Settings.ACTION_MANAGE_ALL_FILES_ACCESS_PERMISSION)); }
        } else requestPermissions(new String[]{Manifest.permission.READ_EXTERNAL_STORAGE, Manifest.permission.WRITE_EXTERNAL_STORAGE}, REQ_PERMS);
    }

    @Override public void onRequestPermissionsResult(int code, String[] p, int[] r) { rerender(); }

    /** The one-file scan at work, so that it can be stopped too (3.0.0). */
    volatile FileScanner singleScanner;

    void stopSingle() { FileScanner f = singleScanner; if (f != null) f.cancelled = true; toast("Se oprește…"); }

    void scanSingleFile(final Uri uri) { scanSingleFile(uri, false); }

    /** @param deep "Scanare completă": the content rules read the whole file, not a sample */
    void scanSingleFile(final Uri uri, final boolean deep) {
        if (singleBusy) { toast("Se verifică deja un fișier."); return; }
        singleBusy = true;
        rerender();
        Workers.QUICK.execute(new Runnable() {
            @Override public void run() {
                Verdict v0 = null;
                FileScanner fs = new FileScanner(MainActivity.this);
                fs.deep = deep;
                singleScanner = fs;
                String err = null, viaDisk = null;
                try { v0 = fs.scanDocument(uri, null, -1); err = fs.lastError; }
                catch (Throwable t) { err = "internal:" + t.getClass().getSimpleName(); }
                if (v0 == null && !"too_big".equals(err) && !"cancelled".equals(err) && FileWatcher.canRead(MainActivity.this)) {
                    // the picker's link failed: read the same file directly from the storage
                    java.io.File f = fs.resolveFile(uri);
                    if (f != null && !uriAllowed(Uri.fromFile(f))) f = null;
                    if (f != null) {
                        try { v0 = fs.scanDocument(Uri.fromFile(f), f.getName(), f.length()); if (v0 == null) err = fs.lastError; else viaDisk = f.getPath(); }
                        catch (Throwable t) { err = "internal:" + t.getClass().getSimpleName(); }
                    }
                }
                singleScanner = null;
                if ("cancelled".equals(err) && v0 == null) {
                    ui(() -> { singleBusy = false; toast("Verificarea a fost oprită. Fișierul NU a fost verificat."); rerender(); });
                    return;
                }
                final boolean more = v0 != null && fs.sampledOnly;
                final Verdict v;
                if (v0 == null) {
                    v = new Verdict(); v.target = fs.displayName(uri); v.level = Verdict.Level.ERROR;
                    v.reasons.add(FileScanner.errorText(err));
                } else {
                    v = v0;
                    if (viaDisk != null) v.reasons.add("Citit direct de pe disc: " + viaDisk);
                }
                if (v.isThreat()) History.add(MainActivity.this, History.DETECTION, v.levelText() + ": " + v.target, ScanEngine.firstReason(v), ScanEngine.sourcesOf(v));
                if (v.level != Verdict.Level.CLEAN && v.level != Verdict.Level.ERROR) {
                    v.kind = "file"; v.uri = uri.toString();
                    // 2.6.0: confirmed malware → quarantine at once
                    if (AutoQuarantine.fileFound(MainActivity.this, v, uri, false) != AutoQuarantine.ISOLATED) FindingsStore.addFile(MainActivity.this, v);
                }
                ui(new Runnable() { @Override public void run() {
                    singleBusy = false;
                    boolean moved = v.uri == null && v.autoIsolate() && v.level != Verdict.Level.CLEAN;     // already isolated: nothing left to move
                    Target t = new Target(v, null, moved ? null : uri);
                    t.canDeep = more && !moved;
                    if (deep && on("verdict")) stack.remove(stack.size() - 1);      // the same file, now read completely
                    open("verdict", t);
                } });
            }
        });
    }

    void isolate(final Verdict v, final Uri uri) {
        toast("Se mută în carantină…");
        Workers.QUICK.execute(() -> {
            String msg;
            boolean moved = false;
            try {
                moved = new Quarantine(MainActivity.this).isolate(uri, v);
                msg = moved ? "Fișierul a fost mutat în carantină."
                    : "Kira are o copie în carantină, dar originalul nu a putut fi șters. Șterge-l tu din aplicația Fișiere; până atunci rămâne în listă.";
                History.add(MainActivity.this, History.ACTION, "Carantină: " + v.target, msg, ScanEngine.sourcesOf(v));
            } catch (Exception e) { msg = "Carantina a eșuat: " + e.getMessage() + ". Fișierul este tot la locul lui, nu-l deschide."; }
            // 3.0.0: the threat leaves the lists only when the file really left the phone
            if (moved) FindingsStore.fileGone(MainActivity.this, uri.toString());
            final String m = msg; final boolean done = moved;
            ui(() -> { toast(m); if (done && on("verdict")) back(); else rerender(); });
        });
    }

    void resolveShort(final Verdict v) {
        if (offlineBlocked()) return;
        new AlertDialog.Builder(this, android.R.style.Theme_DeviceDefault_Dialog_Alert)
            .setTitle("Află destinația")
            .setMessage("Kira va întreba DOAR serviciile de scurtare (" + v.detail + " și, dacă e cazul, următoarele, cel mult " + LinkAnalyzer.MAX_HOPS
                + ") unde duce linkul, fără să deschidă site-ul final. Fiecare pas din lanț este verificat. "
                + "Serviciul vede că linkul a fost verificat de la adresa ta IP. Continui?")
            .setNegativeButton("Nu", null)
            .setPositiveButton("Da", new DialogInterface.OnClickListener() {
                @Override public void onClick(DialogInterface d, int w) {
                    linkBusy = true; Toast.makeText(MainActivity.this, "Se caută destinația…", Toast.LENGTH_SHORT).show();
                    Workers.QUICK.execute(new Runnable() {
                        @Override public void run() {
                            Verdict r;
                            try {
                                final LinkAnalyzer a = new LinkAnalyzer(MainActivity.this);
                                java.util.concurrent.Future<LinkAnalyzer.Resolution> f = Workers.NET.submit(new java.util.concurrent.Callable<LinkAnalyzer.Resolution>() {
                                    @Override public LinkAnalyzer.Resolution call() { return a.resolveRedirects(v.target); }
                                });
                                LinkAnalyzer.Resolution res0 = f.get(25, java.util.concurrent.TimeUnit.SECONDS);
                                r = a.analyzeResolution(v.target, res0, true);
                            } catch (java.util.concurrent.TimeoutException e) {
                                r = new Verdict(); r.target = v.target; r.level = Verdict.Level.ERROR;
                                r.reasons.add("Serviciul de scurtare n-a răspuns la timp. Încearcă din nou.");
                            } catch (Throwable e) {
                                r = new Verdict(); r.target = v.target; r.level = Verdict.Level.ERROR;
                                r.reasons.add("Nu am putut afla destinația (fără internet sau serviciul a refuzat).");
                            }
                            final Verdict res = r;
                            ui(new Runnable() { @Override public void run() {
                                linkBusy = false;
                                int i = linkResults.indexOf(v);
                                linkResults.add(i < 0 ? linkResults.size() : i + 1, res);
                                open("verdict", new Target(res, null, null));
                            } });
                        }
                    });
                }
            }).show();
    }

    void checkLinks(final String text) {
        final List<String> urls = LinkAnalyzer.extractUrls(text);
        linkResults.clear();
        if (urls.isEmpty()) {
            // 2.4.0: the text is ALWAYS analysed and shown, also when it has no link and nothing suspicious
            if (text == null || text.trim().isEmpty()) { Toast.makeText(this, "Lipește întâi un mesaj sau un link.", Toast.LENGTH_SHORT).show(); return; }
            linkBusy = true; rerender();
            Workers.QUICK.execute(new Runnable() {
                @Override public void run() {
                    Verdict msg;
                    try { msg = new LinkAnalyzer(MainActivity.this).analyzeMessage(text, 0); }
                    catch (Throwable t) {
                        msg = new Verdict(); msg.target = "Analiza textului mesajului"; msg.level = Verdict.Level.ERROR;
                        msg.reasons.add("Textul nu a putut fi analizat. Încearcă din nou.");
                    }
                    final Verdict m = msg;
                    ui(new Runnable() { @Override public void run() {
                        linkBusy = false;
                        linkResults.add(m); showLinkResults();
                    } });
                }
            });
            return;
        }
        linkBusy = true; rerender();
        // Own queue: a link check must not wait behind a long phone or file scan.
        Workers.QUICK.execute(new Runnable() {
            @Override public void run() {
                final List<Verdict> out = new ArrayList<Verdict>();
                try {
                    LinkAnalyzer a = new LinkAnalyzer(MainActivity.this);
                    Verdict msg = a.analyzeMessage(text, urls.size());
                    if (msg != null && text.trim().length() > urls.get(0).length() + 5) out.add(msg);
                    for (String u : urls) {
                        try {
                            Verdict lv = a.analyze(u, true);
                            String blocked = AutoQuarantine.linkFound(MainActivity.this, lv);   // 2.6.0
                            if (blocked != null) lv.notes.add(new Verdict.Item("🚫", blocked, "", null, 2, false));
                            out.add(lv);
                        }
                        catch (Throwable t) {
                            Verdict e = new Verdict(); e.target = u; e.level = Verdict.Level.ERROR;
                            e.reasons.add("Linkul nu a putut fi analizat complet."); out.add(e);
                        }
                    }
                } catch (Throwable t) {
                    Verdict e = new Verdict(); e.target = "Verificare întreruptă"; e.level = Verdict.Level.ERROR;
                    e.reasons.add("A apărut o eroare la verificare. Încearcă din nou."); out.add(e);
                }
                ui(new Runnable() { @Override public void run() {
                    linkBusy = false;
                    linkResults.addAll(out); showLinkResults();
                } });
            }
        });
    }

    // ------------------------------------------------------------------ 3.0.0: QR codes from a picture

    void pickQr() {
        try { startActivityForResult(new Intent(Intent.ACTION_OPEN_DOCUMENT).addCategory(Intent.CATEGORY_OPENABLE).setType("image/*"), REQ_QR); }
        catch (ActivityNotFoundException e) { toast("Telefonul nu are o aplicație din care să alegi poza."); }
    }

    /**
     * Reads the code from a picture the user chose or shared. Everything happens in memory: the picture, the text and the link are not saved
     * anywhere, and nothing from the code is opened or downloaded; it is only shown and checked.
     * @param orScan shared picture without a code: it is checked as a file, like before
     */
    void checkQr(final Uri uri, final boolean orScan) {
        if (linkBusy) { toast("Se verifică deja ceva."); return; }
        linkBusy = true; linkResults.clear(); rerender();
        Workers.QUICK.execute(() -> {
            final List<Verdict> out = new ArrayList<Verdict>();
            String error = null;
            List<String> codes = null;
            try { codes = QrPicture.read(MainActivity.this, uri); }
            catch (Throwable t) { error = t instanceof OutOfMemoryError ? "Poza e prea mare pentru telefonul tău. Decupează doar codul și încearcă din nou." : "Poza nu a putut fi citită."; }
            if (codes != null && !codes.isEmpty()) try {
                LinkAnalyzer a = new LinkAnalyzer(MainActivity.this);
                for (String text : codes) {
                    Verdict what = QrContent.explain(text);
                    if (what != null) out.add(what);
                    List<String> urls = LinkAnalyzer.extractUrls(text);
                    for (String u : urls) out.add(a.analyze(u, true));
                    if (what == null && (urls.size() != 1 || !text.trim().matches("[^\\s\\p{Z}]+"))) {       // a text, not only a link
                        Verdict m = a.analyzeMessage(text, urls.size());
                        if (m != null && m.level != Verdict.Level.CLEAN) out.add(m);
                    }
                    if (what == null && urls.isEmpty()) out.add(QrContent.plainText(text));
                }
                QrContent.sort(out);
            } catch (Throwable t) { error = "Codul a fost citit, dar nu a putut fi verificat. Nu-l deschide."; }
            final String err = error; final boolean none = codes != null && codes.isEmpty();
            ui(() -> {
                linkBusy = false;
                if (!out.isEmpty()) { linkResults.addAll(out); showLinkResults(); return; }
                rerender();
                if (none && orScan) { toast("Nu am găsit un cod QR în poză. O verific ca fișier."); show("files"); scanSingleFile(uri); }
                else simpleDialog("Cod QR", err != null ? err : "Nu am găsit un cod QR în poză.\n\nÎncearcă o poză mai clară, făcută din față, sau decupează doar codul, cu puțin alb în jur.");
            });
        });
    }

    void packAction(final boolean rollback) {
        Workers.UPDATE.execute(new Runnable() {
            @Override public void run() {
                final String r = rollback ? KnowledgePacks.rollback(MainActivity.this) : KnowledgePacks.removeAll(MainActivity.this);
                ui(new Runnable() { @Override public void run() { simpleDialog("Pachete de cunoștințe", r); if (on("pack")) rerender(); } });
            }
        });
    }

    void installPack(final Uri uri) {
        Toast.makeText(this, "Se verifică pachetul…", Toast.LENGTH_SHORT).show();
        Workers.UPDATE.execute(new Runnable() {
            @Override public void run() {
                final KnowledgePacks.Result r = KnowledgePacks.install(MainActivity.this, uri);
                ui(new Runnable() {
                    @Override public void run() {
                        if (on("pack")) rerender();
                        if (r.unknownKey == null) { simpleDialog(r.ok ? "Pachet instalat" : "Pachetul NU a fost instalat", r.message); return; }
                        new AlertDialog.Builder(MainActivity.this, android.R.style.Theme_DeviceDefault_Dialog_Alert)
                            .setTitle("Cheie necunoscută")
                            .setMessage(r.message + "\n\nAvem încredere în această cheie DOAR dacă amprenta de mai sus este exact cea primită de la "
                                + "autorul pachetului, pe altă cale (de ex. scrisă de tine când ai creat cheia). Dacă nu ești sigur, alege „Nu”.")
                            .setPositiveButton("Am verificat amprenta, am încredere", new android.content.DialogInterface.OnClickListener() {
                                @Override public void onClick(android.content.DialogInterface d, int w) {
                                    KnowledgePacks.trustKey(MainActivity.this, r.unknownKey);
                                    installPack(uri);
                                }
                            })
                            .setNegativeButton("Nu", null).show();
                    }
                });
            }
        });
    }

    void runUpdate() {
        if (updating || offlineBlocked()) return;
        updating = true;
        updateStep = "Se descarcă listele…"; updateRan = true;
        rerender();
        Workers.UPDATE.execute(new Runnable() {
            @Override public void run() {
                String result;
                try {
                    result = new SignatureUpdater(MainActivity.this).updateAll(new SignatureUpdater.Progress() {
                        @Override public void step(final String t) { ui(new Runnable() { @Override public void run() { updateStep = t; if (status != null && on("sig")) status.setText(t); } }); }
                    });
                } catch (Throwable e) { result = "Actualizarea a eșuat:\n" + e.getMessage(); }
                Prefs.of(MainActivity.this).edit().putString("update_status", result).apply();
                ui(new Runnable() { @Override public void run() { updating = false; if (on("sig", "settings", "lists", "home")) rerender(); } });
            }
        });
    }

    @Override protected void onActivityResult(int req, int res, Intent data) {
        super.onActivityResult(req, res, data);
        if (req == REQ_VPN) {
            if (res == RESULT_OK) {
                try { WebFilterVpn.start(this, true); } catch (RuntimeException e) { WebFilterVpn.problem = "Android nu a pornit filtrul. Încearcă din nou."; }
                if (on("filter")) rerender();
                scroll.postDelayed(new Runnable() { @Override public void run() {      // the start is checked first: wait for the result
                    if (WebFilterVpn.isStarting()) { scroll.postDelayed(this, 500); return; }
                    if (on("filter")) rerender();
                } }, 500);
            }
            return;
        }
        if (res != RESULT_OK || data == null || data.getData() == null) return;
        final Uri uri = data.getData();
        if (req == REQ_EXPORT) {
            final String text = pendingExport; final boolean pdf = pendingExportPdf;
            pendingExport = null;
            if (text == null) return;
            Workers.QUICK.execute(new Runnable() {
                @Override public void run() {
                    String msg;
                    try (java.io.OutputStream o = getContentResolver().openOutputStream(uri)) {
                        if (o == null) throw new IllegalStateException();
                        if (pdf) ProReport.writePdf(o, text); else ProReport.writeText(o, text);
                        msg = "Raport salvat.";
                    } catch (Throwable t) { msg = "Raportul nu a putut fi salvat."; }
                    final String m = msg;
                    ui(new Runnable() { @Override public void run() { Toast.makeText(MainActivity.this, m, Toast.LENGTH_LONG).show(); } });
                }
            });
            return;
        }
        if (req == REQ_TREE) { ScanEngine.startFiles(this, uri); openScan(ScanEngine.FILES); }
        else if (req == REQ_FILE) scanSingleFile(uri);
        else if (req == REQ_QR) checkQr(uri, false);
        else if (req == REQ_PACK) installPack(uri);
        else if (req == REQ_USB) {
            UsbGuard.saveTree(this, pendingUsbUuid, uri);
            UsbGuard.Medium m = UsbGuard.find(this, pendingUsbUuid);
            ScanEngine.startUsb(this, null, uri, m == null ? null : m.label, m == null || m.dir == null ? pendingUsbUuid : m.dir.getPath());
            pendingUsbUuid = null;
            openScan(ScanEngine.USB);
        }
        else if (req == REQ_RESTORE && pendingRestore != null) {
            final Quarantine.Item it = pendingRestore;
            pendingRestore = null;
            Workers.MISC.execute(() -> {                      // a big file takes a while to decrypt: never on the screen's thread
                String error = null;
                boolean checked = true;
                try {
                    checked = new Quarantine(this).restoreTo(it, uri);
                    History.add(this, History.ACTION, "Restaurat din carantină: " + it.name, null, null);
                    FindingsStore.fileBack(this, it, uri);
                } catch (Exception e) { error = String.valueOf(e.getMessage()); }
                final String ok = checked ? "Restaurat. Apare din nou în lista de fișiere." : "Restaurat, dar locul ales nu m-a lăsat să verific fișierul. Copia rămâne și în carantină.";
                final String shown = error;
                ui(() -> {
                    Toast.makeText(this, shown == null ? ok : "Restaurarea a eșuat: " + shown, Toast.LENGTH_LONG).show();
                    if (on("quarfile")) back(); else rerender();
                });
            });
        } else if (req == REQ_IMPORT) {
            updating = true; updateRan = true; updateStep = "Se importă…"; rerender();
            Workers.UPDATE.execute(new Runnable() {
                @Override public void run() {
                    String r;
                    try (InputStream in = getContentResolver().openInputStream(uri)) {
                        r = new SignatureUpdater(MainActivity.this).importFile(in, new FileScanner(MainActivity.this).displayName(uri));
                    } catch (Throwable e) { r = "Importul a eșuat: " + e.getMessage(); }
                    Prefs.of(MainActivity.this).edit().putString("update_status", r).apply();
                    ui(new Runnable() { @Override public void run() { updating = false; if (on("sig", "settings", "lists")) rerender(); } });
                }
            });
        }
    }

    void ui(Runnable r) { runOnUiThread(() -> { if (!isDestroyed()) r.run(); }); }
}
