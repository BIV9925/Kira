package com.kira.mobile;

import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * 2.3.0 USB Guard: checks only the NAMES at the root of a USB stick / SD card for the classic tricks of USB worms
 * (the real folders are hidden and replaced by shortcuts or programs with the same name). Pure Java, tested offline.
 * The content of every file is checked separately by the normal file scanner.
 */
final class UsbHeuristics {
    private UsbHeuristics() {}

    private static final Pattern RUNNABLE = Pattern.compile("(?i)\\.(exe|scr|com|pif|bat|cmd|vbs|vbe|js|jse|wsf|hta|ps1)$");
    /** Names that look empty or blank: a folder named with only spaces / invisible characters is a known hiding trick. */
    private static final Pattern BLANK = Pattern.compile("^[\\s\\u00a0\\u2000-\\u200f\\u2028\\u2029\\u202f\\u205f\\u3000\\ufeff_]*$");

    /** dirs and files = names directly at the root of the medium. Returns null when nothing looks wrong. */
    static Verdict rootCheck(List<String> dirs, List<String> files) {
        Verdict v = new Verdict();
        v.target = "Rădăcina mediului extern"; v.detail = "nume de foldere și fișiere"; v.kind = "file";
        v.category = "USB – trucuri de ascundere";
        Set<String> dirNames = new HashSet<String>();
        for (String d : dirs) {
            String n = d.toLowerCase(Locale.ROOT);
            dirNames.add(n);
            if (n.startsWith(".")) dirNames.add(n.substring(1));
        }
        int lnk = 0, twins = 0;
        for (String f : files) {
            String n = f.toLowerCase(Locale.ROOT);
            if (n.endsWith(".lnk")) lnk++;
            String base = n.contains(".") ? n.substring(0, n.lastIndexOf('.')) : n;
            if ((n.endsWith(".lnk") || RUNNABLE.matcher(n).find()) && dirNames.contains(base)) {
                twins++;
                if (twins <= 5) v.add(Verdict.Level.SUSPICIOUS, 70, "„" + f + "” are același nume ca folderul „" + base + "”: truc tipic al viermilor de stick USB "
                    + "(folderul real e ascuns, iar scurtătura/programul pornește malware și abia apoi deschide folderul). Nu îl deschide pe un calculator Windows.");
            }
        }
        if (lnk >= 3 && dirs.size() <= 1)
            v.add(Verdict.Level.SUSPICIOUS, 50, lnk + " scurtături (.lnk) în rădăcină și aproape niciun folder vizibil: posibil ca folderele reale să fi fost ascunse de un vierme USB.");
        for (String d : dirs) if (BLANK.matcher(d).matches())
            { v.add(Verdict.Level.SUSPICIOUS, 40, "Un folder are numele gol sau invizibil: metodă folosită ca să ascundă fișierele reale de pe stick."); break; }
        // 2.8.0: on a system install card (Fedora, Ubuntu, Windows…) autorun.inf only sets the name and icon; its content is still checked
        if (!installMedium(dirs, files)) for (String f : files) if (f.equalsIgnoreCase("autorun.inf"))
            v.add(Verdict.Level.INFO, 15, "autorun.inf în rădăcină: Windows modern nu mai pornește automat programe de pe stickuri, dar fișierul e un semn vechi de vierme. Conținutul lui e verificat separat.");
        return v.reasons.isEmpty() ? null : v;
    }

    private static final Set<String> BOOT = new HashSet<String>(java.util.Arrays.asList("efi", "boot", "isolinux", "syslinux", "bootmgr", "bootmgr.efi"));
    private static final Set<String> SYSTEM = new HashSet<String>(java.util.Arrays.asList("liveos", "casper", "live", "isolinux", "images", ".disk", ".treeinfo", "arch", "dists", "pool", "install", "sources", "antix", "nix-store.squashfs"));

    /** 2.8.0: the root looks like a card made to install or start an operating system: a boot folder plus the folder of the system. */
    static boolean installMedium(List<String> dirs, List<String> files) {
        boolean boot = false, system = false;
        List<String> all = new java.util.ArrayList<String>(dirs); all.addAll(files);
        for (String x : all) {
            String n = x.toLowerCase(Locale.ROOT);
            if (BOOT.contains(n)) boot = true;
            if (SYSTEM.contains(n)) system = true;
        }
        return boot && system;
    }

    /** Boot modules are only in these folders; the same kind of file anywhere else on the card stays a finding. */
    private static final Set<String> MODULES = new HashSet<String>(java.util.Arrays.asList("efi", "boot", "isolinux", "syslinux"));

    /** First folder of a path relative to the medium ("boot/grub2/a.mod" -> "boot"), "" for a file directly in the root. */
    static String topFolder(String path) {
        String p = path == null ? "" : path;
        while (p.startsWith("/")) p = p.substring(1);
        int i = p.indexOf('/');
        return i < 0 ? "" : p.substring(0, i).toLowerCase(Locale.ROOT);
    }

    /** The same stick/card, known by its folder ("/storage/1234-ABCD") or only by its id ("1234-ABCD"). Unknown is never the same. */
    static boolean sameMedium(String a, String b) {
        if (a == null || b == null || a.isEmpty() || b.isEmpty()) return false;
        return a.equals(b) || a.startsWith(b + "/") || b.startsWith(a + "/")
            || a.indexOf('/') < 0 && b.equals("/storage/" + a) || b.indexOf('/') < 0 && a.equals("/storage/" + b);
    }

    static final String ELF_ONLY = "Program executabil Linux/Android (ELF)";

    /** The only thing Kira noticed is "this is a Linux program", which every install card is full of (boot modules). Anything else stays a finding. */
    static boolean normalSystemFile(Verdict v, String path) {
        return MODULES.contains(topFolder(path)) && v.level == Verdict.Level.INFO && v.riskScore <= 10 && !v.limited && v.status == Verdict.Status.FULL
            && v.reasons.size() == 1 && v.reasons.get(0).startsWith(ELF_ONLY);
    }
}
