package com.kira.mobile;

import android.Manifest;
import android.app.Activity;
import android.app.AlertDialog;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.DialogInterface;
import android.content.Intent;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;
import android.graphics.Typeface;
import android.net.Uri;
import android.os.Build;
import android.os.Bundle;
import android.os.Environment;
import android.provider.Settings;
import android.text.format.DateFormat;
import android.view.Gravity;
import android.view.View;
import android.view.ViewGroup;
import android.widget.Button;
import android.widget.CompoundButton;
import android.widget.EditText;
import android.widget.FrameLayout;
import android.widget.ImageView;
import android.widget.LinearLayout;
import android.widget.ProgressBar;
import android.widget.ScrollView;
import android.widget.Switch;
import android.widget.TextView;
import android.widget.Toast;

import java.io.File;
import java.io.InputStream;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.List;

public final class MainActivity extends Activity {
    static final String EXTRA_TAB = "tab";
    private static final int REQ_TREE = 1, REQ_FILE = 2, REQ_IMPORT = 3, REQ_RESTORE = 4, REQ_PERMS = 5, REQ_VPN = 6, REQ_PACK = 7, REQ_USB = 8, REQ_EXPORT = 9;
    private String pendingUsbUuid;

    private Ui ui;
    private ResultUi resultUi;
    /** 2.6.0 Pro report waiting for the user to pick where to save it. */
    private String pendingExport;
    private boolean pendingExportPdf;
    private LinearLayout content;
    private ScrollView scroll;
    private final List<LinearLayout> navButtons = new ArrayList<LinearLayout>();
    private PrivacyAudit.Result privacy;
    private String tab = "home";
    private boolean ready;

    // state kept across tab switches (scans themselves live in ScanEngine, outside the screen)
    private final List<Verdict> linkResults = new ArrayList<Verdict>();
    private String pendingLinkText;
    private volatile boolean updating, singleBusy, statsLoading, privacyLoading;
    private String singleStatus = "";
    private String pendingRestoreId;
    private String renderedSig = "";
    private long lastRerender;
    private boolean rerenderQueued;
    private final ScanEngine.Listener scanListener = new ScanEngine.Listener() {
        @Override public void onScanChanged() { onScanStateChanged(); }
    };

    // live views of the current page
    private ProgressBar progress;
    private TextView status;

    @Override protected void onCreate(Bundle b) {
        super.onCreate(b);
        ui = new Ui(this);
        resultUi = new ResultUi(this, ui);
        getWindow().setStatusBarColor(Ui.BG);
        getWindow().setNavigationBarColor(Ui.BG);
        buildShell();
        if (Build.VERSION.SDK_INT >= 33 && checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED)
            requestPermissions(new String[]{Manifest.permission.POST_NOTIFICATIONS}, REQ_PERMS);
        Notifier.ensureChannels(this);
        showLoading();
        Workers.MISC.execute(new Runnable() {
            @Override public void run() {
                KiraDatabase.get(MainActivity.this);       // installs bundled signatures on first run / after an update
                ContentRules.get(MainActivity.this);
                KiraJobService.schedule(MainActivity.this);
                runOnUiThread(new Runnable() {
                    @Override public void run() {
                        ready = true;                      // the screen is usable right away; the checks below run in their own rooms
                        if (GuardService.guardWanted(MainActivity.this)) GuardService.start(MainActivity.this);
                        handleIntent(getIntent());
                    }
                });
                if (!ScanEngine.APPS.running) Workers.APPS.execute(new Runnable() {
                    @Override public void run() {
                        final List<Verdict> newThreats = KiraJobService.scanChangedApps(MainActivity.this, false);
                        if (newThreats.isEmpty()) return;
                        Prefs.of(MainActivity.this).edit().putInt("last_threats", newThreats.size()).apply();
                        ui(new Runnable() { @Override public void run() { if ("home".equals(tab)) rerender(); } });
                    }
                });
            }
        });
    }

    /** Re-draws the current tab without jumping back to the top. */
    private void rerender() {
        final int y = scroll.getScrollY();
        show(tab);
        scroll.post(new Runnable() { @Override public void run() { scroll.scrollTo(0, y); } });
    }

    private String scanSig() {
        ScanEngine.Job j = "files".equals(tab) ? ScanEngine.FILES : ScanEngine.APPS;
        return tab + "|" + j.running + "|" + j.snapshot().size() + "|" + j.summary;
    }

    /** Called (on the screen thread, throttled) whenever a background scan makes progress. */
    private void onScanStateChanged() {
        if (!ready) return;
        if ("apps".equals(tab) || "files".equals(tab)) {
            String sig = scanSig();
            if (!sig.equals(renderedSig)) {
                // at most ~1 redraw a second while a scan finds things; the screen stays responsive
                long now = android.os.SystemClock.uptimeMillis();
                if (now - lastRerender >= 900) { lastRerender = now; rerender(); }
                else if (!rerenderQueued) {
                    rerenderQueued = true;
                    scroll.postDelayed(new Runnable() { @Override public void run() {
                        rerenderQueued = false; lastRerender = android.os.SystemClock.uptimeMillis();
                        if (!scanSig().equals(renderedSig)) rerender();
                    } }, 900 - (now - lastRerender));
                }
                return;
            }
            ScanEngine.Job j = "files".equals(tab) ? ScanEngine.FILES : ScanEngine.APPS;
            if (j.running && status != null) { status.setText(j.progress); if (progress != null) progress.setVisibility(View.VISIBLE); }
        }
    }

    @Override public void onTrimMemory(int level) {
        super.onTrimMemory(level);
        if (level >= TRIM_MEMORY_RUNNING_LOW) { privacy = null; if (linkResults.size() > 20) linkResults.clear(); }
    }

    @Override protected void onNewIntent(Intent intent) { super.onNewIntent(intent); setIntent(intent); if (ready) handleIntent(intent); }

    @Override protected void onResume() { super.onResume(); ScanEngine.addListener(scanListener); if (ready) rerender(); }

    @Override protected void onPause() { ScanEngine.removeListener(scanListener); super.onPause(); }

    // Scans are NOT stopped here: they belong to ScanEngine and continue in the background.
    @Override protected void onDestroy() { ScanEngine.removeListener(scanListener); super.onDestroy(); }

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
            show("files");
            if (uuid != null) usbStart(uuid);
            return;
        }
        if (i != null && Intent.ACTION_PROCESS_TEXT.equals(i.getAction())) {
            pendingLinkText = IntentGuard.text(i.getCharSequenceExtra(Intent.EXTRA_PROCESS_TEXT));
            setIntent(new Intent());
            show("links");
            return;
        }
        if (i != null && Intent.ACTION_SEND.equals(i.getAction())) {
            String type = i.getType() == null ? "" : i.getType();
            Uri stream = i.getParcelableExtra(Intent.EXTRA_STREAM);
            if (type.startsWith("text/") && stream == null) {
                pendingLinkText = IntentGuard.text(i.getCharSequenceExtra(Intent.EXTRA_TEXT));
                target = "links";
            } else if (stream != null) {
                setIntent(new Intent());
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
        show(target == null ? tab : target);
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
        root.setFitsSystemWindows(true);

        LinearLayout header = ui.row();
        header.setPadding(ui.dp(18), ui.dp(14), ui.dp(18), ui.dp(6));
        ImageView logo = new ImageView(this);
        logo.setImageResource(R.mipmap.ic_launcher);
        header.addView(logo, new LinearLayout.LayoutParams(ui.dp(40), ui.dp(40)));
        LinearLayout names = ui.column();
        names.setPadding(ui.dp(12), 0, 0, 0);
        names.addView(ui.title("Kira"));
        names.addView(ui.muted("Antivirus offline · datele rămân pe telefon"));
        header.addView(names);
        root.addView(header);

        scroll = new ScrollView(this);
        content = ui.column();
        content.setPadding(ui.dp(16), ui.dp(8), ui.dp(16), ui.dp(24));
        scroll.addView(content);
        root.addView(scroll, new LinearLayout.LayoutParams(-1, 0, 1f));

        LinearLayout nav = ui.row();
        nav.setBackgroundColor(Ui.CARD);
        nav.setPadding(ui.dp(4), ui.dp(4), ui.dp(4), ui.dp(4));
        String[][] tabs = {{"home", "Acasă"}, {"apps", "Aplicații"}, {"files", "Fișiere"}, {"links", "Linkuri"}, {"settings", "Setări"}};
        int[] icons = {R.drawable.ic_nav_home, R.drawable.ic_nav_apps, R.drawable.ic_nav_files, R.drawable.ic_nav_links, R.drawable.ic_nav_settings};
        for (int k = 0; k < tabs.length; k++) {
            final String[] t = tabs[k];
            LinearLayout item = ui.column();
            item.setGravity(Gravity.CENTER);
            item.setPadding(0, ui.dp(6), 0, ui.dp(6));
            item.setTag(t[0]);
            ImageView icon = new ImageView(this);
            icon.setImageResource(icons[k]);
            item.addView(icon, new LinearLayout.LayoutParams(ui.dp(24), ui.dp(24)));
            TextView label = ui.text(t[1], 12, Ui.MUTED);
            label.setGravity(Gravity.CENTER);
            item.addView(label);
            item.setOnClickListener(new View.OnClickListener() { @Override public void onClick(View v) { if (ready) show(t[0]); } });
            nav.addView(item, new LinearLayout.LayoutParams(0, -2, 1f));
            navButtons.add(item);
        }
        root.addView(nav);
        setContentView(root);
    }

    private void showLoading() {
        content.removeAllViews();
        LinearLayout c = ui.card();
        c.addView(ui.heading("Se pregătește baza de semnături…"));
        ProgressBar p = ui.progress(); p.setVisibility(View.VISIBLE);
        c.addView(p);
        content.addView(c);
    }

    private void show(String t) {
        tab = t;
        for (LinearLayout b : navButtons) {
            boolean on = t.equals(b.getTag());
            ((ImageView) b.getChildAt(0)).setColorFilter(on ? Ui.ACCENT : Ui.MUTED);
            TextView l = (TextView) b.getChildAt(1);
            l.setTextColor(on ? Ui.ACCENT : Ui.MUTED);
            l.setTypeface(on ? Typeface.DEFAULT_BOLD : Typeface.DEFAULT);
        }
        content.removeAllViews();
        progress = null; status = null;
        if ("apps".equals(t)) pageApps();
        else if ("files".equals(t)) pageFiles();
        else if ("links".equals(t)) pageLinks();
        else if ("settings".equals(t)) pageSettings();
        else pageHome();
        renderedSig = scanSig();
        scroll.scrollTo(0, 0);
    }

    // ------------------------------------------------------------------ home

    private void pageHome() {
        final List<Verdict> threats = FindingsStore.threats(this);
        int warn = FindingsStore.warnings(this);
        long last = Prefs.of(this).getLong("last_scan", 0);

        LinearLayout hero = ui.card();
        String head = last == 0 ? "Fă prima scanare" : threats.isEmpty() ? "Telefonul tău este protejat" : "Atenție: " + threats.size() + (threats.size() == 1 ? " amenințare" : " amenințări");
        TextView h = ui.text(head, 22, last == 0 ? Ui.TEXT : threats.isEmpty() ? Ui.GREEN : Ui.RED);
        h.setTypeface(Typeface.DEFAULT_BOLD);
        hero.addView(h);
        hero.addView(ui.muted(last == 0 ? "Nicio scanare completă încă." : "Ultima scanare: " + DateFormat.format("dd.MM.yyyy HH:mm", last)));
        if (!threats.isEmpty())
            hero.addView(ui.chip("Vezi amenințările (" + threats.size() + ")  ›", Ui.RED, new View.OnClickListener() {
                @Override public void onClick(View v) { findingsDialog(threats, "Amenințări găsite"); }
            }));
        if (warn > 0)
            hero.addView(ui.chip(warn + " de urmărit  ›", Ui.AMBER, new View.OnClickListener() {
                @Override public void onClick(View v) {
                    List<Verdict> w = new ArrayList<Verdict>();
                    for (Verdict x : FindingsStore.all(MainActivity.this)) if (x.level == Verdict.Level.INFO) w.add(x);
                    findingsDialog(w, "De urmărit");
                }
            }));
        hero.addView(ui.button("Scanează telefonul", true, new View.OnClickListener() {
            @Override public void onClick(View v) { ScanEngine.startApps(MainActivity.this, Prefs.of(MainActivity.this).getBoolean("scan_system", false)); show("apps"); }
        }));
        LinearLayout quick = ui.row();
        Button f = ui.button("Fișiere", false, new View.OnClickListener() { @Override public void onClick(View v) { show("files"); } });
        Button l = ui.button("Verifică link", false, new View.OnClickListener() { @Override public void onClick(View v) { show("links"); } });
        LinearLayout.LayoutParams half = new LinearLayout.LayoutParams(0, -2, 1f);
        half.setMargins(0, ui.dp(6), ui.dp(4), 0);
        LinearLayout.LayoutParams half2 = new LinearLayout.LayoutParams(0, -2, 1f);
        half2.setMargins(ui.dp(4), ui.dp(6), 0, 0);
        quick.addView(f, half); quick.addView(l, half2);
        hero.addView(quick);
        content.addView(hero);

        // ---- scores
        final HealthScore hs = HealthScore.compute(this);
        LinearLayout scores = ui.row();
        LinearLayout healthTile = ui.scoreTile("Sănătate", hs.score, "atinge pentru detalii", false, new View.OnClickListener() {
            @Override public void onClick(View v) { simpleDialog("Scor de sănătate: " + hs.score + "/100", join(hs.lines, "\n")); }
        });
        final int pScore = privacy == null ? -1 : privacy.score;
        LinearLayout privTile = ui.scoreTile("Confidențialitate", pScore < 0 ? 0 : pScore,
            privacy == null ? "se calculează…" : privacy.heavy.size() + " aplicații cu acces larg", privacy == null, new View.OnClickListener() {
                @Override public void onClick(View v) { if (privacy != null) privacyDialog(); }
            });
        // 2.1.1: baseline alignment (the LinearLayout default) pushed one tile above the row and clipped its top border.
        scores.setBaselineAligned(false);
        scores.setGravity(Gravity.TOP);
        scores.setPadding(0, ui.dp(2), 0, 0);
        scores.setClipToPadding(false);
        scores.setClipChildren(false);
        LinearLayout.LayoutParams lp1 = new LinearLayout.LayoutParams(0, -1, 1f); lp1.setMargins(0, 0, ui.dp(6), ui.dp(12));
        LinearLayout.LayoutParams lp2 = new LinearLayout.LayoutParams(0, -1, 1f); lp2.setMargins(ui.dp(6), 0, 0, ui.dp(12));
        scores.addView(healthTile, lp1); scores.addView(privTile, lp2);
        content.addView(scores);
        if (privacy == null && !privacyLoading) {
            privacyLoading = true;
            Workers.MISC.execute(new Runnable() {
                @Override public void run() {
                    PrivacyAudit.Result r0 = null;
                    try { r0 = PrivacyAudit.run(MainActivity.this); } catch (Throwable ignored) {}
                    final PrivacyAudit.Result r = r0;
                    ui(new Runnable() { @Override public void run() { privacyLoading = false; privacy = r; if (r != null && "home".equals(tab)) rerender(); } });
                }
            });
        }

        // ---- collapsible info
        LinearLayout prot = ui.column();
        prot.addView(ui.body("✓ Aplicațiile noi și actualizările sunt verificate automat, offline" + (GuardService.installWanted(this) ? ", imediat după instalare." : ", în cel mult 15 minute.")));
        prot.addView(ui.body((GuardService.watchWanted(this) ? "✓ " : "✗ ") + "Fișiere noi (descărcări, WhatsApp, Telegram, Bluetooth): "
            + (GuardService.watchWanted(this) ? "verificate automat" : "verificare automată oprită — se pornește din Setări")));
        prot.addView(ui.body((Prefs.dailyScan(this) ? "✓ " : "✗ ") + "Scanare completă automată la 24 de ore: " + (Prefs.dailyScan(this) ? "activă" : "oprită")));
        prot.addView(ui.body("✓ Linkuri din mesaje: selectează textul în orice aplicație și alege „Verifică cu Kira”, sau „Distribuie › Kira”."));
        prot.addView(ui.body((WebFilterVpn.isRunning() ? "✓ " : "✗ ") + "Filtru web (blocare site-uri): " + (WebFilterVpn.isRunning() ? "activ" : "oprit — se pornește din Setări")));
        content.addView(ui.collapsible("Protecție automată", WebFilterVpn.isRunning() ? "Scanare automată + filtru web activ" : "Scanare automată activă · filtru web oprit", prot, false));

        LinearLayout dbBox = ui.column();
        long[] st = stats();
        if (st == null) dbBox.addView(ui.muted("Se numără semnăturile…"));
        else {
            dbBox.addView(ui.body(st[0] + " semnături de fișiere malware\n"
                + st[1] + " site-uri malware / phishing\n"
                + st[2] + " site-uri de înșelătorie\n"
                + st[3] + " site-uri pentru adulți · " + st[4] + " de jocuri de noroc\n"
                + ContentRules.get(this).size() + " reguli de comportament"));
            String upd = Prefs.of(this).getString("db_last_update", null), built = Prefs.of(this).getString("db_built_at", null);
            dbBox.addView(ui.muted(upd != null ? "Actualizată pe telefon: " + upd : built != null ? "Inclusă în aplicație: " + built : ""));
        }
        content.addView(ui.collapsible("Baza de semnături", st == null ? "se calculează…" : (st[1] + st[2]) + " site-uri periculoase cunoscute", dbBox, false));

        List<History.Entry> hist = History.list(this, 8);
        LinearLayout hb = ui.column();
        if (hist.isEmpty()) hb.addView(ui.muted("Încă nimic. Aici apar scanările, detecțiile, fișierele verificate automat și acțiunile tale (carantină, restaurare)."));
        for (History.Entry e : hist) hb.addView(historyRow(e));
        if (!hist.isEmpty()) hb.addView(ui.button("Vezi tot istoricul", false, new View.OnClickListener() {
            @Override public void onClick(View v) { historyDialog(); }
        }));
        content.addView(ui.collapsible("Istoric", hist.isEmpty() ? "nimic încă" : "ultima: " + DateFormat.format("dd.MM HH:mm", hist.get(0).time) + " · " + abbreviate(hist.get(0).title, 34), hb, false));

        LinearLayout priv = ui.column();
        priv.addView(ui.muted("Scanarea aplicațiilor, fișierelor și linkurilor se face integral pe telefon. Kira nu are cont, nu are statistici "
            + "și nu trimite lista de aplicații, fișierele sau mesajele tale nicăieri. Internetul e folosit doar dacă ceri tu: "
            + "descărcarea de liste întregi de semnături, „Află destinația” pentru linkuri scurtate și, opțional, verificarea anonimă a linkurilor (doar 4 octeți de hash)."));
        priv.addView(ui.button("Ce pleacă din telefon (detaliat)", false, new View.OnClickListener() {
            @Override public void onClick(View v) { simpleDialog("Ce pleacă din telefon", PRIVACY_TEXT); }
        }));
        content.addView(ui.collapsible("Cum îți protejăm datele", "Totul rămâne pe telefon", priv, false));
    }

    private static String abbreviate(String s, int n) { return s == null ? "" : s.length() <= n ? s : s.substring(0, n) + "…"; }

    private TextView historyRow(History.Entry e) {
        int color = History.DETECTION.equals(e.type) ? Ui.RED : History.VANISHED.equals(e.type) ? Ui.AMBER
            : e.title != null && (e.title.toLowerCase(java.util.Locale.ROOT).contains("malware") || e.title.contains("Suspect")) ? Ui.RED : Ui.TEXT;
        TextView t = ui.text(DateFormat.format("dd.MM HH:mm", e.time) + "  " + e.title, 13, color);
        t.setPadding(0, ui.dp(4), 0, ui.dp(4));
        return t;
    }

    private void historyDialog() {
        final List<History.Entry> all = History.list(this, 300);
        StringBuilder b = new StringBuilder();
        for (History.Entry e : all) {
            b.append(DateFormat.format("dd.MM.yyyy HH:mm", e.time)).append("\n").append(e.title);
            if (e.detail != null && !e.detail.isEmpty()) b.append("\nMotiv: ").append(e.detail);
            if (e.source != null && !e.source.isEmpty()) b.append("\nSursa: ").append(e.source);
            b.append("\n\n");
        }
        new AlertDialog.Builder(this, android.R.style.Theme_DeviceDefault_Dialog_Alert)
            .setTitle("Istoric (" + all.size() + ")").setMessage(all.isEmpty() ? "Nimic încă." : b.toString().trim())
            .setPositiveButton("Închide", null)
            .setNeutralButton("Șterge istoricul", new DialogInterface.OnClickListener() {
                @Override public void onClick(DialogInterface d, int w) {
                    Workers.MISC.execute(new Runnable() { @Override public void run() {
                        History.clear(MainActivity.this);
                        ui(new Runnable() { @Override public void run() { rerender(); } });
                    } });
                }
            }).show();
    }

    /** Mod offline: explains why nothing happens instead of failing with a network error. */
    private boolean offlineBlocked() {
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
    private void virusTotalCheck(final Verdict v) {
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
    private long[] stats() {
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
                    ui(new Runnable() { @Override public void run() { statsLoading = false; if ("home".equals(tab) || "settings".equals(tab)) rerender(); } });
                }
            });
        }
        return st;
    }

    private void findingsDialog(final List<Verdict> list, String title) {
        if (list.isEmpty()) { simpleDialog(title, "Nimic de afișat."); return; }
        String[] items = new String[list.size()];
        for (int i = 0; i < list.size(); i++) {
            Verdict v = list.get(i);
            items[i] = v.levelText() + " · " + v.target + ("file".equals(v.kind) ? " (fișier)" : "") + "\n" + (v.reasons.isEmpty() ? "" : v.reasons.get(0));
        }
        new AlertDialog.Builder(this, android.R.style.Theme_DeviceDefault_Dialog_Alert).setTitle(title)
            .setItems(items, new DialogInterface.OnClickListener() {
                @Override public void onClick(DialogInterface d, int w) {
                    Verdict v = list.get(w);
                    if ("system".equals(v.kind)) {
                        if (v.detail == null || v.detail.isEmpty()) resultDialog(v); else systemAppDialog(v, null);
                    } else if ("file".equals(v.kind)) fileDialog(v, v.uri == null ? null : Uri.parse(v.uri));
                    else if ("app".equals(v.kind) || v.kind == null || v.kind.isEmpty()) appDialog(v);
                    else resultDialog(v);
                }
            }).setNegativeButton("Închide", null).show();
    }

    private void privacyDialog() {
        final List<PrivacyAudit.AppData> list = privacy.heavy.isEmpty() ? privacy.all : privacy.heavy;
        if (list.isEmpty()) { simpleDialog("Confidențialitate: " + privacy.score + "/100", "Nicio aplicație instalată de tine nu are acces la date personale sensibile."); return; }
        String[] items = new String[list.size()];
        for (int i = 0; i < list.size(); i++) items[i] = list.get(i).label + "\n" + join(list.get(i).data, ", ");
        new AlertDialog.Builder(this, android.R.style.Theme_DeviceDefault_Dialog_Alert)
            .setTitle(privacy.heavy.isEmpty() ? "Aplicații cu acces la date personale" : "Acces larg la date: " + privacy.heavy.size() + " (nu înseamnă periculos)")
            .setItems(items, new DialogInterface.OnClickListener() {
                @Override public void onClick(DialogInterface d, int w) {
                    startActivity(new Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS, Uri.parse("package:" + list.get(w).pkg)));
                    Toast.makeText(MainActivity.this, "Intră la „Permisiuni” și retrage ce nu e necesar.", Toast.LENGTH_LONG).show();
                }
            })
            .setNegativeButton("Închide", null).show();
    }

    private void simpleDialog(String title, String msg) {
        new AlertDialog.Builder(this, android.R.style.Theme_DeviceDefault_Dialog_Alert).setTitle(title).setMessage(msg).setPositiveButton("OK", null).show();
    }

    private static String join(List<String> parts, String sep) {
        StringBuilder b = new StringBuilder();
        for (String x : parts) { if (b.length() > 0) b.append(sep); b.append(x); }
        return b.toString();
    }

    // ------------------------------------------------------------------ apps

    private void pageApps() {
        final ScanEngine.Job job = ScanEngine.APPS;
        List<Verdict> findings;
        String summary;
        if (job.running || job.summary != null) { findings = job.snapshot(); summary = job.running ? job.progress : job.summary; }
        else {
            findings = FindingsStore.load(this, "app");
            long last = Prefs.of(this).getLong("last_scan", 0);
            summary = last == 0 ? "" : ScanEngine.summaryText(Prefs.of(this).getInt("last_scan_count", findings.size()), findings, "aplicații")
                + "\nUltima scanare: " + DateFormat.format("dd.MM.yyyy HH:mm", last);
        }
        LinearLayout c = ui.card();
        c.addView(ui.heading("Scanare aplicații"));
        c.addView(ui.muted("Verifică fiecare aplicație instalată: semnături malware (hash, certificat, nume pachet), cod periculos și combinații de permisiuni tipice troienilor bancari, aplicațiilor spion și ransomware."));
        final Switch sys = ui.toggle("Include aplicațiile de sistem (mai lent)", Prefs.of(this).getBoolean("scan_system", false));
        c.addView(sys);
        c.addView(ui.button(job.running ? "Oprește scanarea" : "Scanează acum", !job.running, new View.OnClickListener() {
            @Override public void onClick(View v) {
                if (job.running) { ScanEngine.cancel(job); return; }
                Prefs.of(MainActivity.this).edit().putBoolean("scan_system", sys.isChecked()).apply();
                ScanEngine.startApps(MainActivity.this, sys.isChecked());
            }
        }));
        progress = ui.progress(); c.addView(progress);
        if (job.running) progress.setVisibility(View.VISIBLE);
        status = ui.muted(summary); c.addView(status);
        if (job.running) c.addView(ui.muted("Scanarea continuă și dacă schimbi tab-ul sau ieși din aplicație (vezi notificarea)."));
        c.addView(ui.button("Analizează o aplicație anume", false, new View.OnClickListener() {
            @Override public void onClick(View v) { pickAppToAnalyze(); }
        }));
        content.addView(c);
        LinearLayout pc = ui.card();
        pc.addView(ui.heading("Cine îmi urmărește datele?"));
        pc.addView(ui.muted("Kira citește codul fiecărei aplicații și găsește firmele de reclame și analiză din el, plus permisiunile neobișnuite pentru tipul ei. "
            + (NetworkUsage.hasAccess(this) ? "Arată și câte date a trimis fiecare." : "Cu „Acces la datele de utilizare” (Setări › Kira Pro) arată și câte date trimite fiecare.")));
        pc.addView(ui.button("Raport de confidențialitate (toate aplicațiile)", false, new View.OnClickListener() {
            @Override public void onClick(View v) { privacyOverview(); }
        }));
        content.addView(pc);
        // 2.7.0: firmware / system backdoors
        LinearLayout sc = ui.card();
        sc.addView(ui.heading("Sistemul telefonului"));
        long sysAt = Prefs.of(this).getLong("system_check_at", 0);
        int sysBad = 0;
        for (Verdict x : FindingsStore.load(this, "system")) if (x.isThreat()) sysBad++;
        sc.addView(ui.muted("Caută backdoor-uri puse din fabrică în firmware (Keenadu, Triada și altele): aplicațiile preinstalate, bibliotecile de sistem, "
            + "serverele lor de comandă, plus starea telefonului (bootloader, actualizări, root). Nu are nevoie de root."
            + (sysAt == 0 ? "" : "\nUltima verificare: " + DateFormat.format("dd.MM.yyyy HH:mm", sysAt) + " · scor dispozitiv "
               + Prefs.of(this).getInt("device_score", 100) + "/100" + (sysBad > 0 ? " · " + sysBad + " probleme" : ""))));
        sc.addView(ui.button("Verifică sistemul", sysBad > 0, new View.OnClickListener() {
            @Override public void onClick(View v) { runSystemCheck(); }
        }));
        content.addView(sc);
        renderAppFindings(findings, !job.running && (job.summary != null || Prefs.of(this).getLong("last_scan", 0) > 0));
    }

    private void renderAppFindings(List<Verdict> findings, boolean finished) {
        List<Verdict> sorted = new ArrayList<Verdict>(findings);
        Collections.sort(sorted, new Comparator<Verdict>() {
            @Override public int compare(Verdict a, Verdict b) {
                int l = b.level.ordinal() - a.level.ordinal();
                return l != 0 ? l : b.riskScore - a.riskScore;
            }
        });
        for (final Verdict v : sorted) content.addView(ui.verdictRow(v, new View.OnClickListener() {
            @Override public void onClick(View x) { appDialog(v); }
        }));
        if (finished && sorted.isEmpty()) {
            LinearLayout ok = ui.card();
            ok.addView(ui.text("✓ Nicio problemă găsită", 17, Ui.GREEN));
            ok.addView(ui.muted("Nicio aplicație nu se potrivește cu semnături malware sau comportamente periculoase cunoscute."));
            content.addView(ok);
        }
    }

    /** 2.7.0: system / firmware check with a progress dialog, then the simple result. */
    private void runSystemCheck() {
        final TextView msg = ui.muted("Pornesc…");
        msg.setPadding(ui.dp(24), ui.dp(16), ui.dp(24), ui.dp(8));
        final boolean[] stop = new boolean[1];
        final AlertDialog wait = new AlertDialog.Builder(this, android.R.style.Theme_DeviceDefault_Dialog_Alert)
            .setTitle("Verific sistemul").setView(msg).setCancelable(false)
            .setNegativeButton("Oprește", new DialogInterface.OnClickListener() { @Override public void onClick(DialogInterface d, int w) { stop[0] = true; } })
            .show();
        Workers.MISC.execute(new Runnable() {
            @Override public void run() {
                SystemCheck.Result r0 = null;
                try {
                    r0 = SystemCheck.run(MainActivity.this, new SystemCheck.Progress() {
                        @Override public void update(final String text) { ui(new Runnable() { @Override public void run() { msg.setText(text); } }); }
                        @Override public boolean cancelled() { return stop[0]; }
                    });
                } catch (Throwable ignored) {}
                final SystemCheck.Result r = r0;
                ui(new Runnable() {
                    @Override public void run() {
                        try { wait.dismiss(); } catch (Exception ignored) {}
                        if (stop[0]) return;
                        if (r == null) { simpleDialog("Verificarea sistemului", "Verificarea nu a putut fi făcută pe acest telefon."); return; }
                        History.add(MainActivity.this, History.SCAN, "Verificare sistem: " + r.device.levelText(), r.checkedApps + " aplicații preinstalate, " + r.checkedLibs + " fișiere de sistem", null);
                        showSystemResult(r.device, r.apps);
                        if ("apps".equals(tab)) rerender();
                    }
                });
            }
        });
    }

    private void showSystemResult(final Verdict device, final List<Verdict> apps) {
        LinearLayout btns = ui.column();
        btns.setPadding(ui.dp(20), ui.dp(4), ui.dp(20), 0);
        for (final Verdict a : apps) btns.addView(ui.verdictRow(a, new View.OnClickListener() {
            @Override public void onClick(View x) { systemAppDialog(a, new Runnable() { @Override public void run() { showSystemResult(device, apps); } }); }
        }));
        if (apps.isEmpty()) btns.addView(ui.muted("✓ Nicio aplicație preinstalată nu se potrivește cu backdoor-uri cunoscute."));
        new AlertDialog.Builder(this, android.R.style.Theme_DeviceDefault_Dialog_Alert)
            .setView(resultUi.dialogView(device, Prefs.pro(this), btns))
            .setNegativeButton("Închide", null).show();
    }

    /** One system app from the system check: Kira cannot uninstall it, so: disable in Settings, ADB command, plain steps. */
    private void systemAppDialog(final Verdict v, final Runnable onBack) {
        final String pkg = v.detail == null ? "" : v.detail.split(" ")[0];
        LinearLayout btns = ui.column();
        btns.setPadding(ui.dp(20), ui.dp(4), ui.dp(20), 0);
        btns.addView(ui.button("Deschide în Setări (Dezactivează)", true, new View.OnClickListener() {
            @Override public void onClick(View x) {
                startActivity(new Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS, Uri.parse("package:" + pkg)));
                Toast.makeText(MainActivity.this, "Apasă „Dezactivează” (sau „Oprire forțată” și retrage permisiunile).", Toast.LENGTH_LONG).show();
            }
        }));
        btns.addView(ui.button("Copiază comanda (pentru calculator)", false, new View.OnClickListener() {
            @Override public void onClick(View x) {
                android.content.ClipboardManager cm = (android.content.ClipboardManager) getSystemService(CLIPBOARD_SERVICE);
                if (cm != null) cm.setPrimaryClip(android.content.ClipData.newPlainText("adb", "adb shell pm disable-user --user 0 " + pkg));
                Toast.makeText(MainActivity.this, "Comanda a fost copiată.", Toast.LENGTH_SHORT).show();
            }
        }));
        btns.addView(ui.button("Ce fac acum? (pași)", false, new View.OnClickListener() {
            @Override public void onClick(View x) { simpleDialog("Pașii următori", v.capabilities == null ? SystemDefense.disableSteps(v.target, pkg, null) : v.capabilities); }
        }));
        new AlertDialog.Builder(this, android.R.style.Theme_DeviceDefault_Dialog_Alert)
            .setView(resultUi.dialogView(v, Prefs.pro(this), btns))
            .setNegativeButton(onBack == null ? "Închide" : "Înapoi", new DialogInterface.OnClickListener() {
                @Override public void onClick(DialogInterface d, int w) { if (onBack != null) onBack.run(); }
            })
            .setOnCancelListener(new DialogInterface.OnCancelListener() {
                @Override public void onCancel(DialogInterface d) { if (onBack != null) onBack.run(); }
            }).show();
    }

    /** Section 5: choose one installed app and see its full report (permissions explained, granted or not). */
    private void pickAppToAnalyze() {
        Toast.makeText(this, "Se încarcă lista de aplicații…", Toast.LENGTH_SHORT).show();
        Workers.QUICK.execute(new Runnable() {
            @Override public void run() {
                final AppScanner sc = new AppScanner(MainActivity.this);
                sc.withTrackers = true;   // 2.6.0: one app → also its trackers
                final List<PackageInfo> apps = sc.installedApps(false);
                final android.content.pm.PackageManager pm = getPackageManager();
                final String[] names = new String[apps.size()];
                for (int i = 0; i < apps.size(); i++) {
                    CharSequence l = apps.get(i).applicationInfo == null ? null : apps.get(i).applicationInfo.loadLabel(pm);
                    names[i] = (l == null ? apps.get(i).packageName : l.toString());
                }
                // sort by name, keeping the PackageInfo with it
                final Integer[] idx = new Integer[names.length];
                for (int i = 0; i < idx.length; i++) idx[i] = i;
                java.util.Arrays.sort(idx, new java.util.Comparator<Integer>() {
                    @Override public int compare(Integer a, Integer b) { return names[a].compareToIgnoreCase(names[b]); }
                });
                final String[] sorted = new String[idx.length];
                for (int i = 0; i < idx.length; i++) sorted[i] = names[idx[i]];
                final Runnable[] chooser = new Runnable[1];
                chooser[0] = new Runnable() {
                    @Override public void run() {
                        new AlertDialog.Builder(MainActivity.this, android.R.style.Theme_DeviceDefault_Dialog_Alert)
                            .setTitle("Alege aplicația (" + sorted.length + ")")
                            .setItems(sorted, new DialogInterface.OnClickListener() {
                                @Override public void onClick(DialogInterface d, final int w) {
                                    final PackageInfo p = apps.get(idx[w]);
                                    Toast.makeText(MainActivity.this, "Se analizează " + sorted[w] + "…", Toast.LENGTH_SHORT).show();
                                    Workers.QUICK.execute(new Runnable() {
                                        @Override public void run() {
                                            Verdict r;
                                            try { r = sc.scanInstalled(p); } catch (Throwable t) { r = null; }
                                            final Verdict res = r;
                                            ui(new Runnable() { @Override public void run() {
                                                if (res == null) simpleDialog("Analiză aplicație", "Aplicația nu a putut fi analizată.");
                                                else showAppResult(res, p.packageName, chooser[0]);   // 2.6.1: Back returns to the list
                                            } });
                                        }
                                    });
                                }
                            }).setNegativeButton("Închide", null).show();
                    }
                };
                ui(chooser[0]);
            }
        });
    }

    /** App result from a list: analysed again (live permissions, trackers), then shown in the simple view. */
    private void appDialog(final Verdict v) {
        final String pkg = v.detail == null ? "" : v.detail.split(" ")[0];
        Toast.makeText(this, "Se pregătește rezultatul…", Toast.LENGTH_SHORT).show();
        Workers.QUICK.execute(new Runnable() {
            @Override public void run() {
                Verdict r = v;
                try {
                    AppScanner sc = new AppScanner(MainActivity.this);
                    sc.withTrackers = true;
                    PackageInfo p = sc.installed(pkg);
                    if (p != null) r = sc.scanInstalled(p);
                } catch (Throwable ignored) {}
                final Verdict res = r;
                ui(new Runnable() { @Override public void run() { showAppResult(res, pkg); } });
            }
        });
    }

    /** 2.6.0 simple view of one app: plain verdict, privacy lines, compact permission list; Raport Pro one tap away. */
    private void showAppResult(final Verdict v, final String pkg) { showAppResult(v, pkg, null); }

    /** @param onBack 2.6.1: what Back / "Închide" returns to (the list the app was opened from); null = nothing. */
    private void showAppResult(final Verdict v, final String pkg, final Runnable onBack) {
        final AlertDialog[] dlg = new AlertDialog[1];
        LinearLayout btns = ui.column();
        btns.setPadding(ui.dp(20), ui.dp(4), ui.dp(20), 0);
        btns.addView(ui.button("Raport Pro (complet)", false, new View.OnClickListener() {
            @Override public void onClick(View x) { proReport(v, pkg); }
        }));
        if (v.level != Verdict.Level.CLEAN) btns.addView(ui.button("Dezinstalează", true, new View.OnClickListener() {
            @Override public void onClick(View x) {
                try { startActivity(new Intent(Intent.ACTION_DELETE, Uri.parse("package:" + pkg))); }
                catch (Exception e) { startActivity(new Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS, Uri.parse("package:" + pkg))); }
                Toast.makeText(MainActivity.this, "Dacă dezinstalarea e blocată, scoate întâi aplicația din Setări › Securitate › Administratori dispozitiv.", Toast.LENGTH_LONG).show();
                if (dlg[0] != null) dlg[0].dismiss();
            }
        }));
        btns.addView(ui.button("Permisiuni în Setări Android", false, new View.OnClickListener() {
            @Override public void onClick(View x) { startActivity(new Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS, Uri.parse("package:" + pkg))); }
        }));
        if (v.sha256 != null) btns.addView(ui.button("Verifică amprenta pe VirusTotal", false, new View.OnClickListener() {
            @Override public void onClick(View x) { virusTotalCheck(v); }
        }));
        if (v.level != Verdict.Level.CLEAN) btns.addView(ui.button("Am încredere în ea", false, new View.OnClickListener() {
            @Override public void onClick(View x) {
                new AppScanner(MainActivity.this).trust(pkg);
                History.add(MainActivity.this, History.ACTION, "Marcată de încredere: " + v.target, null, null);
                ScanEngine.APPS.removeTarget(v);
                v.kind = "app"; FindingsStore.remove(MainActivity.this, v);
                Toast.makeText(MainActivity.this, "Kira va ignora această aplicație cât timp semnătura ei rămâne aceeași.", Toast.LENGTH_LONG).show();
                if (dlg[0] != null) dlg[0].dismiss();
                show("apps");
            }
        }));
        dlg[0] = new AlertDialog.Builder(this, android.R.style.Theme_DeviceDefault_Dialog_Alert)
            .setView(resultUi.dialogView(v, Prefs.pro(this), btns))
            .setNegativeButton(onBack == null ? "Închide" : "Înapoi la listă", new DialogInterface.OnClickListener() {
                @Override public void onClick(DialogInterface d, int w) { if (onBack != null) onBack.run(); }
            })
            .setOnCancelListener(new DialogInterface.OnCancelListener() {
                @Override public void onCancel(DialogInterface d) { if (onBack != null) onBack.run(); }   // Back button of the phone
            })
            .show();
    }

    /** Generic simple view (links, messages, findings without actions). */
    private void resultDialog(final Verdict v, View... extra) {
        new AlertDialog.Builder(this, android.R.style.Theme_DeviceDefault_Dialog_Alert)
            .setView(resultUi.dialogView(v, Prefs.pro(this), extra))
            .setNegativeButton("Închide", null).show();
    }

    /** 2.6.0 Kira Pro (free): the complete report of one app, built on the phone, exportable. */
    private void proReport(final Verdict v, final String pkg) {
        Toast.makeText(this, "Se construiește raportul Pro…", Toast.LENGTH_SHORT).show();
        Workers.QUICK.execute(new Runnable() {
            @Override public void run() {
                String text;
                try {
                    PackageInfo p = pkg == null || pkg.isEmpty() ? null : new AppScanner(MainActivity.this).installed(pkg);
                    text = ProReport.build(MainActivity.this, v, p);
                } catch (Throwable t) { text = "Raportul nu a putut fi construit (" + t.getClass().getSimpleName() + ")."; }
                final String rep = text;
                ui(new Runnable() { @Override public void run() { showProReport(v.target, rep); } });
            }
        });
    }

    private void showProReport(final String name, final String text) {
        ScrollView sv = new ScrollView(this);
        LinearLayout col = ui.column();
        col.addView(ProReport.view(this, ui, text));
        LinearLayout btns = ui.column();
        btns.setPadding(ui.dp(16), 0, ui.dp(16), 0);
        btns.addView(ui.button("Salvează ca PDF", false, new View.OnClickListener() {
            @Override public void onClick(View x) { exportReport(name, text, true); }
        }));
        btns.addView(ui.button("Salvează ca text", false, new View.OnClickListener() {
            @Override public void onClick(View x) { exportReport(name, text, false); }
        }));
        col.addView(btns);
        sv.addView(col);
        new AlertDialog.Builder(this, android.R.style.Theme_DeviceDefault_Dialog_Alert)
            .setTitle("Raport Pro").setView(sv).setNegativeButton("Închide", null).show();
    }

    private void exportReport(String name, String text, boolean pdf) {
        pendingExport = text; pendingExportPdf = pdf;
        String safe = name == null ? "aplicatie" : name.replaceAll("[^A-Za-z0-9._-]+", "_");
        Intent i = new Intent(Intent.ACTION_CREATE_DOCUMENT).addCategory(Intent.CATEGORY_OPENABLE)
            .setType(pdf ? "application/pdf" : "text/plain")
            .putExtra(Intent.EXTRA_TITLE, "Kira-raport-" + safe + (pdf ? ".pdf" : ".txt"));
        startActivityForResult(i, REQ_EXPORT);
    }

    // ------------------------------------------------------------------ files

    private void pageFiles() {
        final ScanEngine.Job job = ScanEngine.FILES;
        LinearLayout c = ui.card();
        c.addView(ui.heading("Scanare fișiere"));
        boolean all = hasAllFilesAccess();
        if (all) {
            c.addView(ui.muted("Scanează toată memoria internă: descărcări, WhatsApp, documente, APK-uri."));
            c.addView(ui.button(job.running ? "Oprește scanarea" : "Scanează toată memoria", !job.running, new View.OnClickListener() {
                @Override public void onClick(View v) {
                    if (job.running) { ScanEngine.cancel(job); }
                    else ScanEngine.startFiles(MainActivity.this, null);
                }
            }));
        } else {
            c.addView(ui.muted("Alege un folder (ex. WhatsApp, Documente) sau un fișier. Pentru Download și toată memoria, Android cere „Acces la toate fișierele”; fișierele sunt citite doar local."));
            c.addView(ui.button("Permite scanarea întregii memorii", true, new View.OnClickListener() {
                @Override public void onClick(View v) { requestAllFiles(); }
            }));
        }
        c.addView(ui.button(job.running && !all ? "Oprește scanarea" : "Alege un folder", false, new View.OnClickListener() {
            @Override public void onClick(View v) {
                if (job.running) { if (!hasAllFilesAccess()) { ScanEngine.cancel(job); } else Toast.makeText(MainActivity.this, "O scanare rulează deja.", Toast.LENGTH_SHORT).show(); return; }
                startActivityForResult(new Intent(Intent.ACTION_OPEN_DOCUMENT_TREE), REQ_TREE);
            }
        }));
        c.addView(ui.button(singleBusy ? "Se scanează fișierul…" : "Scanează un fișier (ex. un APK primit)", false, new View.OnClickListener() {
            @Override public void onClick(View v) {
                if (singleBusy) return;
                Intent i = new Intent(Intent.ACTION_OPEN_DOCUMENT).addCategory(Intent.CATEGORY_OPENABLE).setType("*/*");
                startActivityForResult(i, REQ_FILE);
            }
        }));
        progress = ui.progress(); c.addView(progress);
        String text = job.running ? job.progress : job.summary != null ? job.summary : "";
        if (!singleStatus.isEmpty()) text = text.isEmpty() ? singleStatus : text + "\n" + singleStatus;
        status = ui.muted(text); c.addView(status);
        if (job.running || singleBusy) progress.setVisibility(View.VISIBLE);
        if (job.running) c.addView(ui.muted("Scanarea continuă și dacă schimbi tab-ul sau ieși din aplicație (vezi notificarea)."));
        boolean watching = GuardService.watchWanted(this);
        c.addView(ui.text((watching ? "● " : "○ ") + "Verificare automată a fișierelor noi: " + (watching ? "activă" : "oprită (Setări)")
            + (watching && Prefs.of(this).getInt("watch_count", 0) > 0 ? " · " + Prefs.of(this).getInt("watch_count", 0) + " verificate" : ""),
            13, watching ? Ui.GREEN : Ui.MUTED));
        content.addView(c);
        content.addView(usbCard());

        List<Verdict> findings = job.running ? job.snapshot() : FindingsStore.load(this, "file");
        for (final Verdict v : findings) {
            content.addView(ui.verdictRow(v, new View.OnClickListener() {
                @Override public void onClick(View x) { fileDialog(v, v.uri == null ? null : Uri.parse(v.uri)); }
            }));
        }

        final Quarantine q = new Quarantine(this);
        List<Quarantine.Item> items = q.list();
        if (!items.isEmpty()) {
            LinearLayout qc = ui.card();
            qc.addView(ui.heading("Carantină (" + items.size() + ")"));
            qc.addView(ui.muted("Fișiere izolate în spațiul privat al aplicației. Nu pot fi deschise sau instalate."));
            for (final Quarantine.Item it : items) {
                TextView t = ui.body("• " + it.name + "  —  " + it.reason);
                t.setPadding(0, ui.dp(8), 0, ui.dp(8));
                t.setOnClickListener(new View.OnClickListener() {
                    @Override public void onClick(View v) { quarantineDialog(q, it); }
                });
                qc.addView(t);
            }
            content.addView(qc);
        }
    }

    // ------------------------------------------------------------------ USB Guard (2.3.0)

    private LinearLayout usbCard() {
        final ScanEngine.Job job = ScanEngine.USB;
        LinearLayout c = ui.card();
        c.addView(ui.heading("Stick USB / card SD"));
        List<UsbGuard.Medium> media = UsbGuard.mounted(this);
        if (media.isEmpty() && !job.running)
            c.addView(ui.muted("Niciun stick sau card conectat acum. Când conectezi unul, Kira te anunță și îl verifică (doar citire)."));
        for (final UsbGuard.Medium m : media) {
            c.addView(ui.button(job.running ? "Oprește verificarea" : "Verifică „" + (m.label == null ? "mediul extern" : m.label) + "”", !job.running, new View.OnClickListener() {
                @Override public void onClick(View v) {
                    if (job.running) ScanEngine.cancel(job); else usbStart(m.uuid);
                }
            }));
        }
        String text = job.running ? job.progress : job.summary != null ? job.summary : Prefs.of(this).getString("usb_summary", "");
        if (!text.isEmpty()) c.addView(ui.muted(text));
        if (job.running) { ProgressBar pb = ui.progress(); pb.setVisibility(View.VISIBLE); c.addView(pb); }
        c.addView(ui.muted("Limite: Kira citește doar, nu modifică nimic pe stick. Nu poate împiedica alte aplicații să deschidă fișierele înainte de final. "
            + "Stickurile NTFS de obicei nu sunt citite deloc de Android. Dacă scoți stickul în timpul verificării, raportul spune „analiză parțială”."));
        List<Verdict> findings = job.running ? job.snapshot() : FindingsStore.load(this, "usb");
        LinearLayout list = new LinearLayout(this); list.setOrientation(LinearLayout.VERTICAL);
        for (final Verdict v : findings) {
            list.addView(ui.verdictRow(v, new View.OnClickListener() {
                @Override public void onClick(View x) { fileDialog(v, v.uri == null || v.uri.isEmpty() || "null".equals(v.uri) ? null : Uri.parse(v.uri)); }
            }));
        }
        c.addView(list);
        return c;
    }

    /** Starts the USB check, asking for the stick in the system picker when Kira has no direct access. */
    private void usbStart(String uuid) {
        UsbGuard.Medium m = UsbGuard.find(this, uuid == null || uuid.isEmpty() ? null : uuid);
        if (m == null) { Toast.makeText(this, "Stickul / cardul nu mai este conectat.", Toast.LENGTH_SHORT).show(); return; }
        if (UsbGuard.start(this, m)) { show("files"); return; }
        pendingUsbUuid = m.uuid;
        Toast.makeText(this, "Alege stickul în fereastra Android, apoi „Folosește acest folder”. Kira îl ține minte pentru data viitoare.", Toast.LENGTH_LONG).show();
        try { startActivityForResult(UsbGuard.pickerIntent(m), REQ_USB); }
        catch (Exception e) { startActivityForResult(new Intent(Intent.ACTION_OPEN_DOCUMENT_TREE), REQ_USB); }
    }

    private boolean hasAllFilesAccess() {
        if (Build.VERSION.SDK_INT >= 30) return Environment.isExternalStorageManager();
        return checkSelfPermission(Manifest.permission.READ_EXTERNAL_STORAGE) == PackageManager.PERMISSION_GRANTED;
    }

    private void requestAllFiles() {
        if (Build.VERSION.SDK_INT >= 30) {
            try { startActivity(new Intent(Settings.ACTION_MANAGE_APP_ALL_FILES_ACCESS_PERMISSION, Uri.parse("package:" + getPackageName()))); }
            catch (Exception e) { startActivity(new Intent(Settings.ACTION_MANAGE_ALL_FILES_ACCESS_PERMISSION)); }
        } else requestPermissions(new String[]{Manifest.permission.READ_EXTERNAL_STORAGE, Manifest.permission.WRITE_EXTERNAL_STORAGE}, REQ_PERMS);
    }

    @Override public void onRequestPermissionsResult(int code, String[] p, int[] r) { if (ready) show(tab); }

    private void scanSingleFile(final Uri uri) {
        singleBusy = true;
        singleStatus = "";
        setProgress("Scanez fișierul…");
        Workers.QUICK.execute(new Runnable() {
            @Override public void run() {
                Verdict v0 = null;
                FileScanner fs = new FileScanner(MainActivity.this);
                String err = null, viaDisk = null;
                try { v0 = fs.scanDocument(uri, null, -1); err = fs.lastError; }
                catch (Throwable t) { err = "internal:" + t.getClass().getSimpleName(); }
                if (v0 == null && !"too_big".equals(err) && FileWatcher.canRead(MainActivity.this)) {
                    // the picker's link failed: read the same file directly from the storage
                    java.io.File f = fs.resolveFile(uri);
                    if (f != null && !uriAllowed(Uri.fromFile(f))) f = null;
                    if (f != null) {
                        try { v0 = fs.scanDocument(Uri.fromFile(f), f.getName(), f.length()); if (v0 == null) err = fs.lastError; else viaDisk = f.getPath(); }
                        catch (Throwable t) { err = "internal:" + t.getClass().getSimpleName(); }
                    }
                }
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
                    AutoQuarantine.fileFound(MainActivity.this, v, uri, false);   // 2.6.0: confirmed malware → quarantine at once
                    FindingsStore.addFile(MainActivity.this, v);
                }
                ui(new Runnable() { @Override public void run() {
                    singleBusy = false;
                    singleStatus = "Ultimul fișier: " + v.target + " — " + v.levelText();
                    if ("files".equals(tab)) rerender();
                    fileDialog(v, v.uri == null && v.autoIsolate() ? null : uri);   // already isolated: nothing left to move
                } });
            }
        });
    }

    private void fileDialog(final Verdict v, final Uri uri) {
        final AlertDialog[] dlg = new AlertDialog[1];
        LinearLayout btns = ui.column();
        btns.setPadding(ui.dp(20), ui.dp(4), ui.dp(20), 0);
        if (v.level != Verdict.Level.CLEAN && v.level != Verdict.Level.ERROR && uri != null)
            btns.addView(ui.button("Mută în carantină", true, new View.OnClickListener() {
                @Override public void onClick(View x) { if (dlg[0] != null) dlg[0].dismiss(); isolate(v, uri); }
            }));
        if (v.pro != null) btns.addView(ui.button("Raport Pro (complet)", false, new View.OnClickListener() {
            @Override public void onClick(View x) { proReport(v, null); }
        }));
        if (v.sha256 != null) btns.addView(ui.button("Verifică amprenta pe VirusTotal", false, new View.OnClickListener() {
            @Override public void onClick(View x) { virusTotalCheck(v); }
        }));
        dlg[0] = new AlertDialog.Builder(this, android.R.style.Theme_DeviceDefault_Dialog_Alert)
            .setView(resultUi.dialogView(v, Prefs.pro(this), btns))
            .setNegativeButton("Închide", null).show();
    }

    private void isolate(final Verdict v, final Uri uri) {
        Workers.QUICK.execute(new Runnable() {
            @Override public void run() {
                String msg;
                try {
                    boolean deleted = new Quarantine(MainActivity.this).isolate(uri, v.target, v.sha256,
                        v.reasons.isEmpty() ? v.levelText() : v.reasons.get(0));
                    msg = deleted ? "Fișierul a fost mutat în carantină." : "Copiat în carantină, dar originalul nu a putut fi șters. Șterge-l manual.";
                    History.add(MainActivity.this, History.ACTION, "Carantină: " + v.target, msg, ScanEngine.sourcesOf(v));
                } catch (Exception e) { msg = "Carantina a eșuat: " + e.getMessage(); }
                final String m = msg;
                ui(new Runnable() { @Override public void run() {
                    ScanEngine.FILES.removeTarget(v);
                    v.kind = "file"; FindingsStore.remove(MainActivity.this, v);
                    Toast.makeText(MainActivity.this, m, Toast.LENGTH_LONG).show();
                    show("files");
                } });
            }
        });
    }

    private void quarantineDialog(final Quarantine q, final Quarantine.Item it) {
        new AlertDialog.Builder(this, android.R.style.Theme_DeviceDefault_Dialog_Alert)
            .setTitle(it.name)
            .setMessage(it.reason + "\n\nSHA-256: " + it.sha256 + "\nIzolat: " + DateFormat.format("dd.MM.yyyy HH:mm", it.time))
            .setPositiveButton("Șterge definitiv", new DialogInterface.OnClickListener() {
                @Override public void onClick(DialogInterface d, int w) {
                    q.delete(it.id);
                    Workers.MISC.execute(new Runnable() { @Override public void run() { History.add(MainActivity.this, History.ACTION, "Șters definitiv din carantină: " + it.name, null, null); } });
                    show("files");
                }
            })
            .setNeutralButton("Restaurează", new DialogInterface.OnClickListener() {
                @Override public void onClick(DialogInterface d, int w) {
                    pendingRestoreId = it.id;
                    Intent i = new Intent(Intent.ACTION_CREATE_DOCUMENT).addCategory(Intent.CATEGORY_OPENABLE)
                        .setType("application/octet-stream").putExtra(Intent.EXTRA_TITLE, it.name);
                    startActivityForResult(i, REQ_RESTORE);
                }
            })
            .setNegativeButton("Închide", null).show();
    }

    // ------------------------------------------------------------------ links

    private void pageLinks() {
        LinearLayout c = ui.card();
        c.addView(ui.heading("Verifică un link sau un mesaj întreg"));
        c.addView(ui.muted("Lipește un link sau tot mesajul primit (SMS, WhatsApp, e-mail). Kira găsește toate linkurile și le verifică local. Mesajul nu este salvat."));
        final EditText in = ui.input("Ex: Coletul tău e reținut, plătește taxa aici: …", true, false);
        if (pendingLinkText != null) { in.setText(pendingLinkText); }
        c.addView(in);
        c.addView(ui.button("Verifică", true, new View.OnClickListener() {
            @Override public void onClick(View v) { checkLinks(in.getText().toString()); }
        }));
        c.addView(ui.button("Lipește din clipboard și verifică", false, new View.OnClickListener() {
            @Override public void onClick(View v) {
                ClipboardManager cm = getSystemService(ClipboardManager.class);
                ClipData clip = cm == null ? null : cm.getPrimaryClip();
                if (clip != null && clip.getItemCount() > 0) {
                    CharSequence t = clip.getItemAt(0).coerceToText(MainActivity.this);
                    in.setText(t); checkLinks(String.valueOf(t));
                } else Toast.makeText(MainActivity.this, "Clipboard gol", Toast.LENGTH_SHORT).show();
            }
        }));
        progress = ui.progress(); c.addView(progress);
        boolean online = Prefs.onlineLinkCheck(this);
        c.addView(ui.muted(online ? "Verificare online anonimă: activă (Safe Browsing, doar prefixe de hash)." : "Mod: 100% offline. Verificarea online anonimă se poate activa din Setări."));
        content.addView(c);
        for (final Verdict v : linkResults) {
            LinearLayout row = ui.verdictRow(v, new View.OnClickListener() {
                @Override public void onClick(View x) { linkDialog(v); }
            });
            if (v.redirectTo != null) row.addView(ui.text("↪ Te trimite către: " + v.redirectTo, 14, Ui.AMBER));
            if (v.shortened) row.addView(ui.button("Află destinația", false, new View.OnClickListener() {
                @Override public void onClick(View x) { resolveShort(v); }
            }));
            content.addView(row);
        }
        if (pendingLinkText != null) { String t = pendingLinkText; pendingLinkText = null; checkLinks(t); }
    }

    private void linkDialog(final Verdict v) {
        View block = null;
        if (v.blockHost != null && !AutoQuarantine.isBlocked(AutoQuarantine.blocked(this), v.blockHost))
            block = ui.button("Blochează " + v.blockHost + " în filtrul web", false, new View.OnClickListener() {
                @Override public void onClick(View x) {
                    AutoQuarantine.blockSite(MainActivity.this, v.blockHost);
                    Toast.makeText(MainActivity.this, WebFilterVpn.isRunning() ? "Blocat pe tot telefonul." : "Adăugat. Se blochează când pornești filtrul web din Setări.", Toast.LENGTH_LONG).show();
                    x.setEnabled(false);
                }
            });
        if (block != null) { LinearLayout w = ui.column(); w.setPadding(ui.dp(20), 0, ui.dp(20), 0); w.addView(block); block = w; }
        resultDialog(v, block);
    }

    // ------------------------------------------------------------------ 2.6.0 automatic protection + Kira Pro

    private LinearLayout protectionCard() {
        LinearLayout k = ui.card();
        k.addView(ui.heading("Protecție automată"));
        k.addView(ui.muted("Când Kira găsește malware CONFIRMAT (semnătură exactă a unui virus cunoscut, nu doar o bănuială):\n"
            + "• fișiere (descărcări, poze, arhive, APK-uri): le mută singură în carantină, unde nu mai pot fi deschise sau instalate; le poți restaura din Fișiere › Carantină;\n"
            + "• aplicații instalate: îți cere imediat dezinstalarea (Android nu permite nici unei aplicații să șteargă singură alta, trebuie să confirmi tu);\n"
            + "• site-uri periculoase: le adaugă pe lista filtrului web, care le blochează când e pornit.\n"
            + "Fișierele doar „Suspecte” nu sunt mutate singure: acolo decizi tu, pentru că o bănuială poate fi greșită."));
        final Switch sw = ui.toggle("Izolează automat malware-ul confirmat", AutoQuarantine.enabled(this));
        sw.setOnCheckedChangeListener(new CompoundButton.OnCheckedChangeListener() {
            @Override public void onCheckedChanged(CompoundButton b, boolean on) { Prefs.of(MainActivity.this).edit().putBoolean("auto_quarantine", on).apply(); }
        });
        k.addView(sw);
        int nb = AutoQuarantine.blocked(this).size();
        if (nb > 0) {
            k.addView(ui.muted(nb + " site-uri blocate de Kira: " + join(new ArrayList<String>(AutoQuarantine.blocked(this)), ", ")));
            k.addView(ui.button("Golește lista de site-uri blocate", false, new View.OnClickListener() {
                @Override public void onClick(View v) { AutoQuarantine.unblockAll(MainActivity.this); show("settings"); }
            }));
        }
        return k;
    }

    private LinearLayout proCard() {
        LinearLayout k = ui.card();
        k.addView(ui.heading("Kira Pro (gratuit)"));
        k.addView(ui.muted("Pentru cine vrea toate detaliile. Kira rămâne simplă; Pro adaugă rapoarte complete: toate permisiunile comparate cu tipul aplicației, "
            + "urmăritorii din cod, rețeaua (cât trimite fiecare aplicație și unde), scorul modelului AI, amprente, certificat și export PDF. Totul rămâne pe telefon."));
        final Switch sw = ui.toggle("Mod Pro: detaliile tehnice deschise peste tot", Prefs.pro(this));
        sw.setOnCheckedChangeListener(new CompoundButton.OnCheckedChangeListener() {
            @Override public void onCheckedChanged(CompoundButton b, boolean on) { Prefs.of(MainActivity.this).edit().putBoolean("pro_mode", on).apply(); show("settings"); }
        });
        k.addView(sw);
        boolean usage = NetworkUsage.hasAccess(this);
        k.addView(ui.text((usage ? "✓ " : "○ ") + "Date trimise de fiecare aplicație (statisticile Android)", 14, usage ? Ui.GREEN : Ui.TEXT));
        k.addView(ui.muted("Kira citește doar numerele pe care Android le ține oricum (octeți trimiși/primiți pe Wi-Fi și date mobile, în fundal, noaptea). "
            + "Merge și cu NordVPN pornit. Trebuie să permiți „Acces la datele de utilizare”."));
        if (!usage) k.addView(ui.button("Permite accesul la datele de utilizare", false, new View.OnClickListener() {
            @Override public void onClick(View v) {
                try { startActivity(NetworkUsage.settingsIntent(MainActivity.this)); }
                catch (Exception e) { startActivity(new Intent(Settings.ACTION_USAGE_ACCESS_SETTINGS)); }
                Toast.makeText(MainActivity.this, "Caută Kira în listă și activează accesul.", Toast.LENGTH_LONG).show();
            }
        }));
        final Switch dns = ui.toggle("Jurnal domenii per aplicație (cu filtrul web Kira)", Prefs.dnsPerApp(this));
        dns.setOnCheckedChangeListener(new CompoundButton.OnCheckedChangeListener() {
            @Override public void onCheckedChanged(final CompoundButton b, boolean on) {
                if (!on) { Prefs.of(MainActivity.this).edit().putBoolean("dns_per_app", false).apply(); WebFilterVpn.settingsChanged(MainActivity.this); return; }
                new AlertDialog.Builder(MainActivity.this, android.R.style.Theme_DeviceDefault_Dialog_Alert)
                    .setTitle("Jurnal domenii per aplicație")
                    .setMessage("Cât timp filtrul web Kira e pornit, Kira notează ce domenii caută fiecare aplicație (de ex. „Findmykids → 12 domenii, 4 de reclame”).\n\n"
                        + "• Se păstrează DOAR pe telefon, 7 zile, și le poți șterge oricând.\n"
                        + "• Se salvează doar numele site-urilor și de câte ori, nu ce trimite aplicația.\n"
                        + "• Merge doar cu filtrul Kira pornit: Android permite un singur VPN, deci nu în același timp cu NordVPN. Pornește-l când vrei să verifici o aplicație.\n"
                        + "• Necesită Android 10 sau mai nou.\n\nPornești jurnalul?")
                    .setNegativeButton("Nu", new DialogInterface.OnClickListener() { @Override public void onClick(DialogInterface d, int w) { b.setChecked(false); } })
                    .setPositiveButton("Da", new DialogInterface.OnClickListener() {
                        @Override public void onClick(DialogInterface d, int w) {
                            Prefs.of(MainActivity.this).edit().putBoolean("dns_per_app", true).apply();
                            WebFilterVpn.settingsChanged(MainActivity.this);
                        }
                    })
                    .setOnCancelListener(new DialogInterface.OnCancelListener() { @Override public void onCancel(DialogInterface d) { b.setChecked(false); } })
                    .show();
            }
        });
        k.addView(dns);
        k.addView(ui.muted(Prefs.dnsPerApp(this) ? (WebFilterVpn.isRunning() ? "Jurnalul rulează (filtrul web e pornit)." : "Pornit, dar filtrul web e oprit: pornește-l mai jos ca să se umple jurnalul.") : "Oprit."));
        if (Prefs.dnsPerApp(this) || !DnsLog.get(this).isEmpty()) k.addView(ui.button("Șterge jurnalul de domenii", false, new View.OnClickListener() {
            @Override public void onClick(View v) { DnsLog.get(MainActivity.this).clear(); Toast.makeText(MainActivity.this, "Jurnal șters.", Toast.LENGTH_SHORT).show(); }
        }));
        return k;
    }

    /** Kira Pro: privacy overview of all apps (trackers, unusual permissions, data sent), most worrying first. */
    private void privacyOverview() {
        if (ScanEngine.APPS.running) { Toast.makeText(this, "Așteaptă să se termine scanarea aplicațiilor.", Toast.LENGTH_SHORT).show(); return; }
        final android.app.ProgressDialog pd = new android.app.ProgressDialog(this, android.R.style.Theme_DeviceDefault_Dialog_Alert);
        pd.setMessage("Citesc codul aplicațiilor (urmăritori)… prima dată durează câteva minute; apoi e rapid.");
        pd.setCancelable(false);
        pd.show();
        Workers.APPS.execute(new Runnable() {
            @Override public void run() {
                final List<Verdict> out = new ArrayList<Verdict>();
                final List<String> pkgs = new ArrayList<String>();
                try {
                    AppScanner sc = new AppScanner(MainActivity.this);
                    sc.withTrackers = true;
                    java.util.Map<Integer, NetworkUsage.Stats> net = NetworkUsage.perApp(MainActivity.this, ProReport.DAYS);
                    List<PackageInfo> apps = sc.installedApps(false);
                    int i = 0;
                    for (PackageInfo p : apps) {
                        final int n = ++i, tot = apps.size();
                        final String name = p.packageName;
                        ui(new Runnable() { @Override public void run() { pd.setMessage("Citesc codul aplicațiilor (urmăritori)… " + n + " / " + tot + "\n" + name); } });
                        Verdict v;
                        try { v = sc.scanInstalled(p); } catch (Throwable t) { continue; }
                        NetworkUsage.Stats st = p.applicationInfo == null ? null : net.get(p.applicationInfo.uid);
                        if (st != null && st.total() > 0) v.notes.add(new Verdict.Item("📶", "Ultimele " + ProReport.DAYS + " zile: a trimis " + NetworkUsage.size(st.tx())
                            + " (în fundal " + NetworkUsage.size(st.bgTx) + ").", "", null, 1, false));
                        out.add(v); pkgs.add(p.packageName);
                    }
                    ScanCache.get(MainActivity.this).flush();
                } catch (Throwable ignored) {}
                ui(new Runnable() { @Override public void run() { try { pd.dismiss(); } catch (Exception ignored) {} showPrivacyOverview(out, pkgs); } });
            }
        });
    }

    private void showPrivacyOverview(final List<Verdict> list, final List<String> pkgs) {
        final Integer[] idx = new Integer[list.size()];
        final int[] weight = new int[list.size()];
        for (int i = 0; i < idx.length; i++) {
            idx[i] = i;
            Verdict v = list.get(i);
            int w = 0;
            for (String t : v.trackers) w += TrackerDetector.adLike(t.substring(t.indexOf('|') + 1)) ? 10 : 2;
            for (Verdict.Item n : v.notes) if (n.tone >= 2) w += 15;
            weight[i] = w;
        }
        java.util.Arrays.sort(idx, new Comparator<Integer>() { @Override public int compare(Integer a, Integer b) { return weight[b] - weight[a]; } });
        String[] items = new String[idx.length];
        int withAds = 0;
        for (int k = 0; k < idx.length; k++) {
            Verdict v = list.get(idx[k]);
            int ads = 0, other = 0;
            for (String t : v.trackers) { if (TrackerDetector.adLike(t.substring(t.indexOf('|') + 1))) ads++; else other++; }
            if (ads > 0) withAds++;
            String unusual = "";
            for (Verdict.Item n : v.notes) if (n.icon.equals("⚠")) unusual = " · ⚠ permisiuni neobișnuite";
            items[k] = v.target + "\n" + (ads + other == 0 ? "✓ fără urmăritori cunoscuți" : "🎯 " + ads + " reclame/profilare · 📈 " + other + " statistici") + unusual;
        }
        new AlertDialog.Builder(this, android.R.style.Theme_DeviceDefault_Dialog_Alert)
            .setTitle("Confidențialitate: " + withAds + " din " + list.size() + " aplicații trimit date la reclame")
            .setItems(items, new DialogInterface.OnClickListener() {
                @Override public void onClick(DialogInterface d, int w) {
                    showAppResult(list.get(idx[w]), pkgs.get(idx[w]), new Runnable() {
                        @Override public void run() { showPrivacyOverview(list, pkgs); }   // 2.6.1: Back returns to the report
                    });
                }
            })
            .setNegativeButton("Închide", null).show();
    }

    private void resolveShort(final Verdict v) {
        if (offlineBlocked()) return;
        new AlertDialog.Builder(this, android.R.style.Theme_DeviceDefault_Dialog_Alert)
            .setTitle("Află destinația")
            .setMessage("Kira va întreba DOAR serviciile de scurtare (" + v.detail + " și, dacă e cazul, următoarele, cel mult " + LinkAnalyzer.MAX_HOPS
                + ") unde duce linkul, fără să deschidă site-ul final. Fiecare pas din lanț este verificat. "
                + "Serviciul vede că linkul a fost verificat de la adresa ta IP. Continui?")
            .setNegativeButton("Nu", null)
            .setPositiveButton("Da", new DialogInterface.OnClickListener() {
                @Override public void onClick(DialogInterface d, int w) {
                    if (progress != null) progress.setVisibility(View.VISIBLE);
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
                                if (progress != null) progress.setVisibility(View.GONE);
                                int i = linkResults.indexOf(v);
                                linkResults.add(i < 0 ? linkResults.size() : i + 1, res);
                                show("links");
                            } });
                        }
                    });
                }
            }).show();
    }

    private void checkLinks(final String text) {
        final List<String> urls = LinkAnalyzer.extractUrls(text);
        linkResults.clear();
        if (urls.isEmpty()) {
            // 2.4.0: the text is ALWAYS analysed and shown, also when it has no link and nothing suspicious
            if (text == null || text.trim().isEmpty()) { Toast.makeText(this, "Lipește întâi un mesaj sau un link.", Toast.LENGTH_SHORT).show(); return; }
            if (progress != null) progress.setVisibility(View.VISIBLE);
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
                        if (progress != null) progress.setVisibility(View.GONE);
                        linkResults.add(m); show("links");
                    } });
                }
            });
            return;
        }
        if (progress != null) progress.setVisibility(View.VISIBLE);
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
                    if (progress != null) progress.setVisibility(View.GONE);
                    linkResults.addAll(out); show("links");
                } });
            }
        });
    }

    // ------------------------------------------------------------------ knowledge packs

    private LinearLayout packCard() {
        LinearLayout k = ui.card();
        k.addView(ui.heading("Pachete de cunoștințe"));
        k.addView(ui.muted("Un pachet (.kpack) adaugă reguli și liste noi fără o versiune nouă a aplicației. Kira îl instalează DOAR dacă "
            + "semnătura digitală e validă și fiecare fișier se potrivește cu manifestul. Versiunea anterioară rămâne ca rezervă."));
        KnowledgePack a = KnowledgePacks.active(this), prev = KnowledgePacks.previous(this);
        if (a == null) k.addView(ui.muted("Niciun pachet instalat: Kira folosește doar regulile incluse în aplicație."));
        else {
            k.addView(ui.muted("Activ: „" + a.id + "” versiunea " + a.version + (a.created.isEmpty() ? "" : " (" + a.created + ")")
                + (a.description.isEmpty() ? "" : "\n" + a.description)));
            String sum = KnowledgePacks.summary(this);
            if (!sum.isEmpty()) k.addView(ui.muted(sum));
        }
        if (prev != null) k.addView(ui.muted("Rezervă: „" + prev.id + "” versiunea " + prev.version));
        k.addView(ui.button("Importă un pachet (.kpack)", false, new View.OnClickListener() {
            @Override public void onClick(View v) {
                startActivityForResult(new Intent(Intent.ACTION_OPEN_DOCUMENT).addCategory(Intent.CATEGORY_OPENABLE).setType("*/*"), REQ_PACK);
            }
        }));
        if (prev != null) k.addView(ui.button("Revino la pachetul anterior", false, new View.OnClickListener() {
            @Override public void onClick(View v) { packAction(true); }
        }));
        if (a != null) k.addView(ui.button("Elimină pachetul", false, new View.OnClickListener() {
            @Override public void onClick(View v) {
                new AlertDialog.Builder(MainActivity.this, android.R.style.Theme_DeviceDefault_Dialog_Alert)
                    .setTitle("Elimini pachetul?").setMessage("Kira va folosi doar regulile incluse în aplicație. Poți importa din nou pachetul oricând.")
                    .setPositiveButton("Elimină", new android.content.DialogInterface.OnClickListener() {
                        @Override public void onClick(android.content.DialogInterface d, int w) { packAction(false); }
                    }).setNegativeButton("Anulează", null).show();
            }
        }));
        final List<String> fps = KnowledgePacks.trustedFingerprints(this);
        StringBuilder keys = new StringBuilder("Chei de încredere: ");
        if (fps.isEmpty()) keys.append("niciuna (fără cheie, niciun pachet nu poate fi instalat).");
        else for (int i = 0; i < fps.size(); i++) keys.append(i == 0 ? "" : ", ").append(KnowledgePacks.shortFp(fps.get(i)));
        k.addView(ui.muted(keys.toString()));
        if (Prefs.of(this).contains("pack_keys")) k.addView(ui.button("Uită cheile adăugate de mine", false, new View.OnClickListener() {
            @Override public void onClick(View v) {
                KnowledgePacks.forgetUserKeys(MainActivity.this);
                Toast.makeText(MainActivity.this, "Cheile adăugate de tine au fost șterse.", Toast.LENGTH_SHORT).show();
                rerender();
            }
        }));
        return k;
    }

    private void packAction(final boolean rollback) {
        Workers.UPDATE.execute(new Runnable() {
            @Override public void run() {
                final String r = rollback ? KnowledgePacks.rollback(MainActivity.this) : KnowledgePacks.removeAll(MainActivity.this);
                ui(new Runnable() { @Override public void run() { simpleDialog("Pachete de cunoștințe", r); if ("settings".equals(tab)) rerender(); } });
            }
        });
    }

    private void installPack(final Uri uri) {
        Toast.makeText(this, "Se verifică pachetul…", Toast.LENGTH_SHORT).show();
        Workers.UPDATE.execute(new Runnable() {
            @Override public void run() {
                final KnowledgePacks.Result r = KnowledgePacks.install(MainActivity.this, uri);
                ui(new Runnable() {
                    @Override public void run() {
                        if ("settings".equals(tab)) rerender();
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

    // ------------------------------------------------------------------ settings

    private void pageSettings() {

        LinearLayout u = ui.card();
        u.addView(ui.heading("Actualizare semnături"));
        u.addView(ui.muted("Descarcă liste ÎNTREGI pe telefon (site-uri periculoase și, cu cheie MalwareBazaar, semnături noi de malware). "
            + "Nu se trimite nimic despre tine sau telefonul tău. Fără actualizare, Kira funcționează cu baza inclusă."));
        final Switch auto = ui.toggle("Actualizare automată zilnică (doar pe Wi-Fi)", Prefs.autoUpdate(this));
        auto.setOnCheckedChangeListener(new CompoundButton.OnCheckedChangeListener() {
            @Override public void onCheckedChanged(CompoundButton b, boolean on) {
                Prefs.of(MainActivity.this).edit().putBoolean("auto_update", on).apply();
                KiraJobService.schedule(MainActivity.this);
            }
        });
        u.addView(auto);
        final EditText mb = ui.input("Auth-Key abuse.ch (opțional, gratuit pe auth.abuse.ch): MalwareBazaar, URLhaus, ThreatFox", false, true);
        mb.setText(Prefs.bazaarKey(this));
        u.addView(mb);
        u.addView(ui.button(updating ? "Se lucrează…" : "Actualizează acum", true, new View.OnClickListener() {
            @Override public void onClick(View v) {
                Prefs.of(MainActivity.this).edit().putString("mb_key", mb.getText().toString().trim()).apply();
                runUpdate();
            }
        }));
        u.addView(ui.button("Importă semnături dintr-un fișier (offline)", false, new View.OnClickListener() {
            @Override public void onClick(View v) {
                startActivityForResult(new Intent(Intent.ACTION_OPEN_DOCUMENT).addCategory(Intent.CATEGORY_OPENABLE).setType("*/*"), REQ_IMPORT);
            }
        }));
        u.addView(ui.muted("Fișier text: un SHA-256 sau un domeniu pe fiecare linie (poate fi .gz)."));
        progress = ui.progress(); u.addView(progress);
        if (updating) progress.setVisibility(View.VISIBLE);
        status = ui.muted(Prefs.of(this).getString("update_status", ""));
        u.addView(status);
        content.addView(u);

        content.addView(packCard());

        LinearLayout o = ui.card();
        o.addView(ui.heading("Verificare online anonimă a linkurilor"));
        o.addView(ui.muted("Opțional. Folosește Google Safe Browsing v5: linkul NU este trimis. Kira trimite doar primii 4 octeți din hash-ul SHA-256 "
            + "al adresei, comuni pentru mii de site-uri, și compară răspunsul pe telefon. Google vede doar adresa IP. Necesită o cheie API proprie (gratuită, Google Cloud)."));
        final Switch on = ui.toggle("Activează verificarea online", Prefs.of(this).getBoolean("online_sb", false));
        o.addView(on);
        final EditText key = ui.input("Cheie API Safe Browsing", false, true);
        key.setText(Prefs.safeBrowsingKey(this));
        o.addView(key);
        o.addView(ui.button("Salvează", false, new View.OnClickListener() {
            @Override public void onClick(View v) {
                final String k = key.getText().toString().trim();
                Prefs.of(MainActivity.this).edit().putBoolean("online_sb", on.isChecked()).putString("sb_key", k).apply();
                if (!on.isChecked() || k.isEmpty()) {
                    Toast.makeText(MainActivity.this, on.isChecked() ? "Adaugă cheia API pentru a activa verificarea." : "Salvat", Toast.LENGTH_SHORT).show();
                    return;
                }
                Toast.makeText(MainActivity.this, "Salvat. Se verifică cheia…", Toast.LENGTH_SHORT).show();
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
        }));
        content.addView(o);

        LinearLayout g = ui.card();
        g.addView(ui.heading("Protecție automată"));
        g.addView(ui.muted("Fiecare lucru rulează separat, în fundal, cu prioritate mică: ecranul și celelalte aplicații rămân fluide. "
            + "Nimic nu părăsește telefonul."));
        final boolean canRead = FileWatcher.canRead(this);
        final Switch watch = ui.toggle("Verifică automat fișierele noi (descărcări, WhatsApp, Telegram, Bluetooth, Documente) și aplicațiile instalate", Prefs.watchFiles(this) && canRead);
        watch.setOnCheckedChangeListener(new CompoundButton.OnCheckedChangeListener() {
            @Override public void onCheckedChanged(CompoundButton b, boolean on) {
                if (on && !FileWatcher.canRead(MainActivity.this)) {
                    b.setChecked(false);
                    Toast.makeText(MainActivity.this, "Permite întâi „Acces la toate fișierele” pentru Kira, apoi pornește din nou.", Toast.LENGTH_LONG).show();
                    requestAllFiles();
                    return;
                }
                Prefs.of(MainActivity.this).edit().putBoolean("watch_files", on).apply();
                GuardService.start(MainActivity.this);
            }
        });
        g.addView(watch);
        final Switch inst = ui.toggle("Verifică imediat fiecare aplicație instalată sau actualizată", Prefs.installGuard(this));
        inst.setOnCheckedChangeListener(new CompoundButton.OnCheckedChangeListener() {
            @Override public void onCheckedChanged(CompoundButton b, boolean on) {
                Prefs.of(MainActivity.this).edit().putBoolean("install_guard", on).apply();
                GuardService.start(MainActivity.this);
            }
        });
        g.addView(inst);
        g.addView(ui.muted(canRead
            ? "Când e pornită, Kira afișează o notificare mică permanentă: Android cere asta pentru orice aplicație care lucrează în fundal."
            : "Necesită „Acces la toate fișierele” (fișierele sunt citite doar local)."));
        String last = Prefs.of(this).getString("watch_last", null);
        if (last != null) g.addView(ui.muted("Ultimul fișier verificat automat: " + last));
        final Switch daily = ui.toggle("Scanare completă automată la 24 de ore (aplicații + fișierele noi)", Prefs.dailyScan(this));
        daily.setOnCheckedChangeListener(new CompoundButton.OnCheckedChangeListener() {
            @Override public void onCheckedChanged(CompoundButton b, boolean on) {
                Prefs.of(MainActivity.this).edit().putBoolean("daily_scan", on).apply();
                KiraJobService.schedule(MainActivity.this);
            }
        });
        g.addView(daily);
        final Switch usb = ui.toggle("USB Guard: verifică stickurile USB și cardurile SD când sunt conectate", UsbGuard.enabled(this));
        usb.setOnCheckedChangeListener(new CompoundButton.OnCheckedChangeListener() {
            @Override public void onCheckedChanged(CompoundButton b, boolean on) { Prefs.of(MainActivity.this).edit().putBoolean("usb_guard", on).apply(); }
        });
        g.addView(usb);
        g.addView(ui.muted("Verificarea pornește singură dacă protecția automată de mai sus e activă; altfel apare o notificare pe care o atingi. Doar citire."));
        long dailyAt = Prefs.of(this).getLong("daily_scan_at", 0);
        g.addView(ui.muted(dailyAt == 0 ? "Rulează când telefonul nu are bateria descărcată." : "Ultima scanare zilnică: " + DateFormat.format("dd.MM.yyyy HH:mm", dailyAt)));
        content.addView(g);

        LinearLayout vt = ui.card();
        vt.addView(ui.heading("VirusTotal (a doua opinie, opțional)"));
        vt.addView(ui.muted("Cu butonul „VirusTotal” din detaliile unui fișier sau ale unei aplicații, Kira întreabă VirusTotal (peste 70 de antivirusuri) "
            + "despre amprenta SHA-256. Se trimite DOAR amprenta, niciodată fișierul. Cheia gratuită se obține pe virustotal.com (cont gratuit)."));
        final EditText vtKey = ui.input("Cheie API VirusTotal", false, true);
        vtKey.setText(Prefs.virusTotalKey(this));
        vt.addView(vtKey);
        vt.addView(ui.button("Salvează", false, new View.OnClickListener() {
            @Override public void onClick(View v) {
                Prefs.of(MainActivity.this).edit().putString("vt_key", vtKey.getText().toString().trim()).apply();
                Toast.makeText(MainActivity.this, "Salvat", Toast.LENGTH_SHORT).show();
            }
        }));
        content.addView(vt);

        LinearLayout pv = ui.card();
        pv.addView(ui.heading("Confidențialitate și internet"));
        final Switch off = ui.toggle("Mod offline: Kira nu se conectează deloc la internet", Prefs.offline(this));
        off.setOnCheckedChangeListener(new CompoundButton.OnCheckedChangeListener() {
            @Override public void onCheckedChanged(CompoundButton b, boolean on) {
                Prefs.of(MainActivity.this).edit().putBoolean("offline_mode", on).apply();
                KiraJobService.schedule(MainActivity.this);
                Toast.makeText(MainActivity.this, on ? "Mod offline pornit: fără actualizări, Safe Browsing, VirusTotal sau „Află destinația”." : "Mod offline oprit.", Toast.LENGTH_LONG).show();
            }
        });
        pv.addView(off);
        pv.addView(ui.muted("Scanarea aplicațiilor, fișierelor, mesajelor, stickurilor USB și pachetele de cunoștințe merg la fel de bine offline. "
            + "Filtrul web (DNS) nu e afectat: el doar răspunde local la întrebările DNS ale telefonului."));
        pv.addView(ui.button("Ce trimite Kira pe internet (jurnal local)", false, new View.OnClickListener() {
            @Override public void onClick(View v) {
                new AlertDialog.Builder(MainActivity.this, android.R.style.Theme_DeviceDefault_Dialog_Alert)
                    .setTitle("Conexiunile făcute de Kira").setMessage(NetLog.text(MainActivity.this))
                    .setPositiveButton("Închide", null)
                    .setNeutralButton("Șterge jurnalul", new DialogInterface.OnClickListener() {
                        @Override public void onClick(DialogInterface d, int w) { NetLog.clear(MainActivity.this); }
                    }).show();
            }
        }));
        LinearLayout pvBody = ui.column();
        pvBody.addView(ui.muted(PRIVACY_TEXT));
        pv.addView(ui.collapsible("Pe scurt: nimic, dacă nu ceri tu", "Atinge pentru lista completă", pvBody, false));
        pv.addView(ui.button("Istoricul scanărilor și detecțiilor", false, new View.OnClickListener() {
            @Override public void onClick(View v) { historyDialog(); }
        }));
        content.addView(pv);

        LinearLayout m = ui.card();
        m.addView(ui.heading("Linkuri din mesaje"));
        m.addView(ui.muted("1. Ține apăsat pe mesaj și selectează textul.\n2. Din meniul care apare alege „Verifică cu Kira” (uneori sub ⋮).\n"
            + "Alternativ: „Distribuie” › Kira, sau copiază mesajul și apasă „Lipește din clipboard” în tab-ul Linkuri.\n\n"
            + "Kira nu citește automat SMS-urile sau notificările: aceste permisiuni fac Play Protect să blocheze instalarea aplicațiilor din afara magazinului."));
        content.addView(m);

        LinearLayout f = ui.card();
        f.addView(ui.heading("Filtru web – blocare site-uri"));
        f.addView(ui.muted("Blochează site-urile periculoase și, dacă vrei, cele pentru adulți și de jocuri de noroc, în toate aplicațiile și browserele. "
            + "Funcționează ca un „VPN” local: doar întrebările DNS (numele site-urilor) trec prin Kira, sunt verificate în listele de pe telefon, "
            + "iar cele permise merg la serverul DNS normal al rețelei tale. Nimic nu e salvat sau trimis altundeva."));
        final boolean vpnOn = WebFilterVpn.isRunning();
        f.addView(ui.text(vpnOn ? "● Activ · " + Prefs.of(this).getLong("filter_blocked", 0) + " cereri blocate" : "○ Oprit", 15, vpnOn ? Ui.GREEN : Ui.MUTED));
        f.addView(ui.button(vpnOn ? "Oprește filtrul" : "Pornește filtrul", !vpnOn, new View.OnClickListener() {
            @Override public void onClick(View v) {
                if (WebFilterVpn.isRunning()) { WebFilterVpn.stop(MainActivity.this); scroll.postDelayed(new Runnable() { @Override public void run() { show("settings"); } }, 600); return; }
                Intent prep = android.net.VpnService.prepare(MainActivity.this);
                if (prep != null) startActivityForResult(prep, REQ_VPN); else onActivityResult(REQ_VPN, RESULT_OK, new Intent());
            }
        }));
        final Switch threatsSw = ui.toggle("Site-uri periculoase (malware, phishing, înșelătorii)", Prefs.of(this).getBoolean("filter_threats", true));
        final Switch adult = ui.toggle("Site-uri pentru adulți", Prefs.filterAdult(this));
        final Switch gamb = ui.toggle("Jocuri de noroc / pariuri", Prefs.filterGambling(this));
        CompoundButton.OnCheckedChangeListener save = new CompoundButton.OnCheckedChangeListener() {
            @Override public void onCheckedChanged(CompoundButton b, boolean v) {
                Prefs.of(MainActivity.this).edit().putBoolean("filter_threats", threatsSw.isChecked())
                    .putBoolean("filter_adult", adult.isChecked()).putBoolean("filter_gambling", gamb.isChecked()).apply();
                WebFilterVpn.settingsChanged(MainActivity.this);
            }
        };
        threatsSw.setOnCheckedChangeListener(save); adult.setOnCheckedChangeListener(save); gamb.setOnCheckedChangeListener(save);
        f.addView(threatsSw); f.addView(adult); f.addView(gamb);
        LinearLayout lim = ui.column();
        lim.addView(ui.muted("• Android permite un singur VPN activ: dacă folosești Proton, NordVPN etc., filtrul Kira îl oprește (și invers).\n"
            + "• Setări › Rețea › DNS privat trebuie să fie „Oprit” sau „Automat”. Cu un furnizor DNS privat setat, filtrul e ocolit.\n"
            + "• Browserele cu „DNS securizat” setat manual (ex. Chrome › Securitate › Folosește DNS securizat cu un furnizor ales) ocolesc filtrul.\n"
            + "• Site-urile deja deschise pot rămâne în memoria browserului câteva minute."));
        f.addView(ui.collapsible("Limitări", "Citește înainte de a-l porni", lim, false));
        content.addView(f);

        content.addView(protectionCard());
        content.addView(proCard());

        LinearLayout t = ui.card();
        t.addView(ui.heading("Aplicații de încredere"));
        int nTrusted = Prefs.of(this).getStringSet("trusted_apps", new java.util.HashSet<String>()).size();
        t.addView(ui.muted(nTrusted + " aplicații marcate de tine ca de încredere (ignorate la scanare)."));
        if (nTrusted > 0) t.addView(ui.button("Resetează lista", false, new View.OnClickListener() {
            @Override public void onClick(View v) { AppScanner.clearTrusted(MainActivity.this); show("settings"); }
        }));
        content.addView(t);

        LinearLayout a = ui.card();
        a.addView(ui.heading("Despre"));
        long[] st = stats();
        a.addView(ui.muted("Kira " + BuildInfo.versionName(this) + "\nSemnături: " + (st == null ? "se numără…" : st[0] + " fișiere · " + st[5] + " domenii · ")
            + ContentRules.get(this).size() + " reguli"
            + "\nModel AI offline pentru mesaje (română și engleză), rulează doar pe telefon"
            + "\n\nNiciun antivirus nu poate garanta 100%. „Curat” înseamnă că nu s-a găsit nimic cunoscut sau suspect; la mesaje Kira spune „Nu am găsit semne clare”, pentru că un text nu poate fi dovedit sigur."));
        content.addView(a);
    }

    private void runUpdate() {
        if (updating || offlineBlocked()) return;
        updating = true;
        if (progress != null) progress.setVisibility(View.VISIBLE);
        Workers.UPDATE.execute(new Runnable() {
            @Override public void run() {
                String result;
                try {
                    result = new SignatureUpdater(MainActivity.this).updateAll(new SignatureUpdater.Progress() {
                        @Override public void step(final String t) { ui(new Runnable() { @Override public void run() { setProgress(t); } }); }
                    });
                } catch (Throwable e) { result = "Actualizarea a eșuat:\n" + e.getMessage(); }
                Prefs.of(MainActivity.this).edit().putString("update_status", result).apply();
                ui(new Runnable() { @Override public void run() { updating = false; if ("settings".equals(tab)) rerender(); } });
            }
        });
    }

    // ------------------------------------------------------------------ results / helpers

    @Override protected void onActivityResult(int req, int res, Intent data) {
        super.onActivityResult(req, res, data);
        if (req == REQ_VPN) {
            if (res == RESULT_OK) {
                WebFilterVpn.start(this);
                Toast.makeText(this, "Filtrul web pornește…", Toast.LENGTH_SHORT).show();
                scroll.postDelayed(new Runnable() { @Override public void run() { if ("settings".equals(tab)) show("settings"); } }, 800);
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
        if (req == REQ_TREE) { ScanEngine.startFiles(this, uri); show("files"); }
        else if (req == REQ_FILE) scanSingleFile(uri);
        else if (req == REQ_PACK) installPack(uri);
        else if (req == REQ_USB) {
            UsbGuard.saveTree(this, pendingUsbUuid, uri);
            UsbGuard.Medium m = UsbGuard.find(this, pendingUsbUuid);
            ScanEngine.startUsb(this, null, uri, m == null ? null : m.label, m == null || m.dir == null ? pendingUsbUuid : m.dir.getPath());
            pendingUsbUuid = null;
            show("files");
        }
        else if (req == REQ_RESTORE && pendingRestoreId != null) {
            try {
                new Quarantine(this).restoreTo(pendingRestoreId, uri);
                Toast.makeText(this, "Restaurat", Toast.LENGTH_SHORT).show();
                final String rid = pendingRestoreId;
                Workers.MISC.execute(new Runnable() { @Override public void run() { History.add(MainActivity.this, History.ACTION, "Restaurat din carantină", rid, null); } });
            }
            catch (Exception e) { Toast.makeText(this, "Restaurarea a eșuat: " + e.getMessage(), Toast.LENGTH_LONG).show(); }
            pendingRestoreId = null;
            show("files");
        } else if (req == REQ_IMPORT) {
            updating = true;
            Workers.UPDATE.execute(new Runnable() {
                @Override public void run() {
                    String r;
                    try (InputStream in = getContentResolver().openInputStream(uri)) {
                        r = new SignatureUpdater(MainActivity.this).importFile(in, new FileScanner(MainActivity.this).displayName(uri));
                    } catch (Throwable e) { r = "Importul a eșuat: " + e.getMessage(); }
                    Prefs.of(MainActivity.this).edit().putString("update_status", r).apply();
                    ui(new Runnable() { @Override public void run() { updating = false; if ("settings".equals(tab)) rerender(); } });
                }
            });
        }
    }

    private void setProgress(String text) {
        if (progress != null) progress.setVisibility(View.VISIBLE);
        if (status != null) status.setText(text);
    }

    private void ui(Runnable r) { runOnUiThread(r); }

    private static boolean containsTarget(List<Verdict> list, Verdict v) {
        for (Verdict x : list) if (x.detail.equals(v.detail)) return true;
        return false;
    }
}
