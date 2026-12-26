package com.kira.mobile;

import android.content.Context;

import java.io.BufferedReader;
import java.io.ByteArrayOutputStream;
import java.io.InputStreamReader;
import java.net.IDN;
import java.nio.charset.StandardCharsets;
import java.text.Normalizer;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * URL intelligence + phishing engine. Everything here is local; the message text is never stored or sent.
 * The optional Safe Browsing check (see {@link SafeBrowsing}) only sends 4-byte hash prefixes.
 */
public final class LinkAnalyzer {
    private static final Pattern URL_FINDER = Pattern.compile(
        "(?i)\\b((?:https?://|www\\.)[^\\s<>\"'`]+|(?:[a-z0-9\\u00a1-\\uffff](?:[a-z0-9\\u00a1-\\uffff-]{0,61}[a-z0-9\\u00a1-\\uffff])?\\.)+(?:[a-z]{2,24}|xn--[a-z0-9-]{2,59})(?:/[^\\s<>\"'`]*)?)");
    private static final Set<String> FILE_SUFFIXES = set("jpg", "jpeg", "png", "gif", "pdf", "doc", "docx", "txt", "mp3", "mp4", "zip", "html", "js", "json", "xml", "csv", "webp", "heic",
        "apk", "xapk", "apks", "exe", "msi", "xls", "xlsx", "ppt", "pptx", "rar", "7z", "iso", "dmg", "epub", "kpack");
    /** Account pages of a site where other pages belong to anyone (used only for the text of a message). */
    private static final Pattern ACCOUNT_PAGE = Pattern.compile("^https://(?:github|gitlab)\\.com/(?:settings|login|notifications|-/profile|-/user_settings)(?:[/?#].*)?$", Pattern.CASE_INSENSITIVE);
    private static final Set<String> RISKY_TLDS = set("zip", "mov", "top", "xyz", "click", "icu", "cfd", "sbs", "rest", "monster", "buzz", "cyou",
        "quest", "bond", "lol", "tk", "ml", "ga", "cf", "gq", "shop", "online", "site", "live", "support", "help", "loan", "win", "vip", "work", "fit",
        "cc", "beauty", "hair", "skin", "makeup", "autos", "boats", "bid", "men");
    /** Public suffixes with two parts, plus free hosting platforms where anyone can create a subdomain. */
    private static final Set<String> MULTI_SUFFIX = set("co.uk", "org.uk", "ac.uk", "gov.uk", "com.au", "net.au", "co.nz", "co.jp", "com.br",
        "com.tr", "com.cn", "co.in", "co.za", "com.mx", "com.ar", "com.ro", "org.ro", "info.ro", "co.il", "com.ua", "com.pl", "co.kr",
        "ro.com", "eu.com", "uk.com", "us.com", "de.com", "ru.com", "co.com", "gb.net", "in.net", "or.jp", "ne.jp", "go.jp", "gob.mx", "gob.es", "gouv.fr",
        "github.io", "gitlab.io", "blogspot.com", "firebaseapp.com", "web.app", "netlify.app", "vercel.app", "pages.dev", "workers.dev",
        "herokuapp.com", "glitch.me", "repl.co", "weebly.com", "wixsite.com", "000webhostapp.com", "azurewebsites.net", "appspot.com",
        "ngrok.io", "ngrok-free.app", "trycloudflare.com", "duckdns.org", "r2.dev", "sites.google.com", "s3.amazonaws.com", "translate.goog");
    private static final Set<String> FREE_HOSTING = set("github.io", "gitlab.io", "blogspot.com", "firebaseapp.com", "web.app", "netlify.app",
        "vercel.app", "pages.dev", "workers.dev", "herokuapp.com", "glitch.me", "repl.co", "weebly.com", "wixsite.com", "000webhostapp.com",
        "azurewebsites.net", "appspot.com", "ngrok.io", "ngrok-free.app", "trycloudflare.com", "duckdns.org", "r2.dev",
        "gitbook.io", "wasmer.app", "framer.app", "framer.website", "edgeone.dev", "edgeone.app", "godaddysites.com", "lovable.app", "replit.app", "craftum.io", "onrender.com", "surge.sh",
        "webflow.io", "canva.site", "carrd.co", "square.site", "strikingly.com", "jimdosite.com", "yolasite.com", "gamma.site", "tilda.ws", "webador.com", "webador.ro", "mystrikingly.com", "wixstudio.com");
    /**
     * 2.5.0: cloud storage / hosting that belongs to a big company, but where ANYONE can upload a page in minutes
     * (storage.googleapis.com, Firebase, Amazon S3, Azure Blob, IPFS…). The address is genuinely Google's or Amazon's,
     * the page is not: never "official", and never "fake Google" either. Value = name shown to the user.
     */
    private static final String[][] USER_CONTENT = {
        {"storage.googleapis.com", "Google Cloud Storage"}, {"storage.cloud.google.com", "Google Cloud Storage"},
        {"firebasestorage.googleapis.com", "Firebase Storage (Google)"}, {"firebasestorage.app", "Firebase Storage (Google)"},
        {"sites.google.com", "Google Sites"}, {"script.google.com", "Google Apps Script"}, {"script.googleusercontent.com", "Google Apps Script"},
        {"googleusercontent.com", "Google (conținut urcat de utilizatori)"},
        {"s3.amazonaws.com", "Amazon S3"}, {"amazonaws.com", "Amazon Web Services"}, {"cloudfront.net", "Amazon CloudFront"},
        {"blob.core.windows.net", "Azure Blob Storage (Microsoft)"}, {"web.core.windows.net", "Azure Storage (Microsoft)"},
        {"azurewebsites.net", "Azure App Service (Microsoft)"}, {"azureedge.net", "Azure CDN (Microsoft)"},
        {"digitaloceanspaces.com", "DigitalOcean Spaces"}, {"backblazeb2.com", "Backblaze B2"}, {"r2.dev", "Cloudflare R2"},
        {"pages.dev", "Cloudflare Pages"}, {"workers.dev", "Cloudflare Workers"}, {"objectstorage.oraclecloud.com", "Oracle Cloud Storage"},
        {"storage.yandexcloud.net", "Yandex Cloud Storage"}, {"myqcloud.com", "Tencent Cloud"}, {"aliyuncs.com", "Alibaba Cloud"},
        {"ipfs.io", "IPFS"}, {"dweb.link", "IPFS"}, {"w3s.link", "IPFS"}, {"ipfs.dweb.link", "IPFS"}, {"cf-ipfs.com", "IPFS"}, {"fleek.co", "IPFS (Fleek)"},
        {"raw.githubusercontent.com", "GitHub (fișiere urcate de utilizatori)"}, {"gist.githubusercontent.com", "GitHub Gist"},
        {"firebaseapp.com", "Firebase Hosting (Google)"}, {"web.app", "Firebase Hosting (Google)"}, {"appspot.com", "Google App Engine"},
        {"1drv.ms", "OneDrive (link de partajare)"}, {"dropboxusercontent.com", "Dropbox (fișier partajat)"},
    };

    /** Name of the cloud service when the host is user-uploaded content, else null. */
    static String cloudHost(String host) {
        if (host == null) return null;
        String h = host.toLowerCase(Locale.ROOT);
        for (String[] c : USER_CONTENT) if (h.equals(c[0]) || h.endsWith("." + c[0])) return c[1];
        if (h.matches("(?:[a-z0-9.-]+\\.)?s3[.-][a-z0-9-]+\\.amazonaws\\.com")) return "Amazon S3";
        if (h.contains(".ipfs.")) return "IPFS";
        return null;
    }

    /** A path part that looks machine-generated ("kqzpmxvbt", "x7Hq2mK9", "tqwhrzlp.html"), as in throw-away spam pages. */
    static boolean randomLooking(String seg) {
        String s = seg.replaceAll("(?i)\\.(html?|php|aspx?)$", "");
        if (s.length() < 6 || s.length() > 64 || !s.matches("[A-Za-z0-9_-]+")) return false;
        String l = s.toLowerCase(Locale.ROOT);
        int vowels = 0, letters = 0, digits = 0, run = 0, maxRun = 0, caseSwitch = 0;
        for (int i = 0; i < s.length(); i++) {
            char c = l.charAt(i);
            if (c >= 'a' && c <= 'z') {
                letters++;
                boolean v = "aeiouy".indexOf(c) >= 0;
                if (v) { vowels++; run = 0; } else { run++; maxRun = Math.max(maxRun, run); }
            } else { run = 0; if (c >= '0' && c <= '9') digits++; }
            if (i > 0 && Character.isUpperCase(s.charAt(i)) != Character.isUpperCase(s.charAt(i - 1)) && Character.isLetter(s.charAt(i))) caseSwitch++;
        }
        if (letters >= 6 && vowels * 5 < letters) return true;                       // almost no vowels
        if (maxRun >= 5) return true;                                                // 5+ consonants in a row
        if (digits >= 2 && letters >= 3 && s.length() >= 8 && caseSwitch >= 3) return true;  // x7Hq2mK9-style token
        return false;
    }

    /**
     * 2.5.0: parameters hidden after '#' that a page script reads to send you elsewhere: redirect words, or long
     * encoded values (base64 / hex / percent-encoded). Returns a short description, or null.
     */
    static String hiddenFragmentParams(String fragment) {
        if (fragment == null || fragment.length() < 8) return null;
        String f = fragment.toLowerCase(Locale.ROOT);
        boolean redirectWord = f.matches(".*(redirect|redir|goto|forward|target|dest|destination|landing|offer|track|click|out\\b|lander).*");
        int encoded = 0;
        for (String pair : fragment.split("[&;?/]")) {
            int eq = pair.indexOf('=');
            String val = eq >= 0 ? pair.substring(eq + 1) : pair;
            if (val.length() >= 12 && val.matches("[A-Za-z0-9+/_%-]+={0,2}") && val.matches(".*[0-9].*") && val.matches(".*[A-Za-z].*")) encoded++;
        }
        if (redirectWord && encoded > 0) return "o redirecționare cu parametri codificați";
        if (redirectWord && f.contains("=")) return "o redirecționare";
        if (encoded > 0) return encoded == 1 ? "un parametru codificat" : encoded + " parametri codificați";
        return null;
    }

    private static final String[] CREDENTIAL_WORDS = {"login", "logon", "signin", "sign-in", "verify", "verificare", "validare", "update", "actualizare",
        "secure", "security", "securitate", "account", "confirm", "confirmare", "unlock", "deblocare", "suspend", "suspendat", "invoice", "factura",
        "wallet", "password", "parola", "auth", "plata", "payment", "pay", "colet", "livrare", "awb", "refund", "rambursare", "taxa", "vamal", "card", "otp", "pin", "anulare", "cont"};
    /** 2.9.0: bait words that, next to a known name in the SITE NAME, show an imitation ("netflix-membership", "hidroelectrica-investitii"). */
    private static final String[] LURES = {"reactivare", "reactivate", "restore", "recovery", "recover", "membership", "airdrop", "giveaway", "bonus", "voucher",
        "premiu", "premii", "castiga", "cadou", "gift", "nitro", "claim", "reward", "puncte", "investitii", "invest", "profit", "actiuni", "dividende", "ajutor",
        "amenda", "amenzi", "tranzact", "transaction", "blocat", "blocked", "alert", "support", "suport", "helpdesk", "reset", "expir", "renew", "reinnoire",
        "tracking", "parcel", "pachet", "delivery", "vama", "customs", "client", "kyc", "validat", "verificat", "appeal", "find-", "unban", "seed", "wallet",
        "app-", "-app", "-web", "web-", "-live", "-online", "online-", "-id", "-net", "-card", "bank", "george"};
    /** Bait that needs no known name: two of them, or one on a throw-away extension. */
    private static final String[] MONEY_LURES = {"airdrop", "giveaway", "free-crypto", "crypto-free", "castiga", "actiuni", "investitii", "profit", "dividende", "doublebitcoin"};
    /** Words in the address of pages on free hosting that ask for accounts ("submit-appeal-form", "accounts-center"). */
    private static final Pattern PLAY_NAME = Pattern.compile("(?:^|[.-])(?:google-?play(?:-?store)?|play-?google|play-?store|gplay|playmarket)(?:[.-]|$)");
    private static final String[] HOSTED_LURES = {"appeal", "verification", "accounts-center", "account-center", "privacy_center", "privacy-center", "webmail", "docusign",
        "airdrop", "giveaway", "claim-", "-claim", "kyc", "reactivare", "reactivate", "recovery", "restore-", "copyright-", "helpdesk", "unlock", "validat", "office365", "sharepoint"};

    private static final Set<String> REDIRECT_KEYS = set("url", "u", "redirect", "redirect_uri", "redirect_url", "redir", "next", "target", "dest",
        "destination", "link", "goto", "go", "to", "out", "r", "continue", "return", "returnurl", "return_url", "q", "site", "forward", "ref");

    /** brand alias -> official registrable domains. Aliases of 2-3 letters only match whole tokens. */
    private static final Map<String, String[]> BRANDS = new LinkedHashMap<String, String[]>();
    /** Brands that are also ordinary words or initials ("bolt", "booking", "digi"). */
    private static final Map<String, String[]> WEAK = new LinkedHashMap<String, String[]>();
    static {
        brand("paypal", "paypal.com", "paypal.me");
        brand("revolut", "revolut.com", "revolut.me");
        brand("ing", "ing.ro", "ing.com", "ing.de", "ing.nl", "ing.be");
        brand("homebank", "ing.ro", "homebank.ro");
        brand("bt,bancatransilvania,btpay,bt24", "bancatransilvania.ro", "bt.ro", "btrl.ro", "starbt.ro", "bt24.ro", "btpay.ro");
        brand("bcr,mybcr,georgeapp,georgebcr", "bcr.ro");
        brand("brd,mybrd", "brd.ro");
        brand("saltbank", "salt.bank");
        brand("otpbank", "otpbank.ro", "otpbank.hu", "otpbank.sk", "otpgroup.info");
        brand("raiffeisen,smartmobile", "raiffeisen.ro", "raiffeisen.at", "rbinternational.com");
        brand("cec,cecbank", "cec.ro", "cecbank.ro");
        brand("unicredit", "unicredit.ro", "unicredit.it", "unicreditgroup.eu");
        brand("garanti,garantibbva", "garantibbva.ro");
        brand("librabank,librainternetbank", "librabank.ro", "libra.ro");
        brand("anaf", "anaf.ro");
        brand("ghiseul", "ghiseul.ro");
        brand("erovinieta,roviniete", "erovinieta.ro", "roviniete.ro", "cnadnr.ro", "cnair.ro");
        brand("politiaromana", "politiaromana.ro");
        brand("hidroelectrica", "hidroelectrica.ro");
        brand("romgaz", "romgaz.ro");
        brand("posta,postaromana", "posta-romana.ro", "postaromana.ro");
        brand("fancourier", "fancourier.ro", "fancourier.com");
        brand("sameday,easybox", "sameday.ro", "sameday.hu", "sameday.bg");
        brand("cargus", "cargus.ro");
        brand("emag", "emag.ro", "emag.bg", "emag.hu");
        brand("olx", "olx.ro", "olx.com", "olx.pl", "olx.bg", "olx.pt", "olx.ua");
        brand("orange", "orange.ro", "orange.com", "orange.fr", "oran.ge", "orange.pl", "orange.es", "orange.be", "orange.sk", "orange.md");
        brand("vodafone", "vodafone.ro", "vodafone.com", "vodafone.de", "vodafone.it", "vodafone.es", "vodafone.co.uk", "vodafone.pt", "vodafone.ie", "vodafone.cz", "vodafone.gr", "vodafone.hu");
        brand("digimobil,digionline", "digi.ro", "digimobil.ro", "digionline.ro", "digi24.ro", "digisport.ro", "rcs-rds.ro", "digimobil.es", "digimobil.it");
        brand("telekom", "telekom.ro", "telekom.com", "telekom.de");
        brand("google,gmail", "google.com", "google.ro", "gmail.com", "youtube.com", "goo.gl", "g.co", "googleusercontent.com", "googleapis.com",
            "gstatic.com", "withgoogle.com", "googlevideo.com", "ggpht.com", "google.nl", "google.de", "google.co.uk", "googleblog.com", "googlesource.com",
            "google-analytics.com", "googletagmanager.com", "googlesyndication.com", "googleadservices.com", "googletagservices.com", "googlemail.com", "googlezip.net", "googledomains.com",
            "googlecode.com", "googleoptimize.com", "googlehosted.com", "googlegroups.com");
        brand("apple,icloud,itunes", "apple.com", "icloud.com", "itunes.com", "cdn-apple.com", "apple-dns.net", "apple-cloudkit.com", "icloud-content.com", "icloud-content.com.cn", "applemediaservices.com", "apple-mapkit.com", "apple-studies.com", "apple-dns.cn", "applemusic.com", "apple.news");
        brand("microsoft,outlook,office365,hotmail", "microsoft.com", "outlook.com", "live.com", "office.com", "hotmail.com", "microsoftonline.com",
            "windows.net", "azure.com", "office.net", "onmicrosoft.com", "office365.us", "microsoftonline.us", "microsoftonline.cn", "microsoftrewards.com", "microsoftstream.com", "microsoftcasualgames.com", "microsoftazuread-sso.com", "microsoftapp.net", "microsoftonline-p.net", "sharepoint.com", "onedrive.live.com", "office365.com", "microsoft365.com", "outlook.office.com", "microsoftonline-p.com");
        brand("amazon", "amazon.com", "amazonaws.com", "cloudfront.net", "amazon.nl", "amazon.de", "amazon.co.uk", "amazon.fr", "amazon.it", "amazon.es", "amazon.jobs",
            "amazon.science", "aboutamazon.com", "amazon-adsystem.com", "media-amazon.com", "ssl-images-amazon.com", "amazonvideo.com", "amazontrust.com", "amazonpay.com", "amazonalexa.com", "amazon.dev", "amazoncognito.com", "amazonappstream.com", "payments-amazon.com", "amazon.work", "loginwithamazon.com", "amazonwebservices.com", "amazonworkspaces.com", "amazonmusic.com", "amazongames.com");
        brand("netflix", "netflix.com", "netflix.net", "netflixinvestor.com", "netflixstudios.com");
        brand("facebook", "facebook.com", "fb.com", "meta.com", "messenger.com", "facebook.net", "facebookmail.com", "fbcdn.net", "facebookcorewwwi.onion");
        brand("instagram", "instagram.com", "cdninstagram.com");
        brand("whatsapp", "whatsapp.com", "whatsapp.net", "wa.me");
        brand("dhl", "dhl.com", "dhl.ro", "dhl.de");
        brand("fedex", "fedex.com");
        brand("binance", "binance.com");
        brand("coinbase", "coinbase.com");
        brand("steamcommunity", "steampowered.com", "steamcommunity.com");
        brand("tiktok", "tiktok.com", "tiktokv.com", "tiktokcdn.com", "tiktokw.us", "tiktokv.us", "tiktokv.eu", "tiktokw.eu", "tiktokcdn-us.com", "tiktokcdn-eu.com", "tiktokglobalshop.com", "tiktokshop.com");
        brand("altex", "altex.ro");
        // 2.9.0: names used in the messages and links that Romanians receive now
        brand("glovo", "glovoapp.com", "glovo.com", "glovo.ro");
        brand("vinted", "vinted.ro", "vinted.com", "vinted.fr", "vinted.de", "vinted.it", "vinted.es", "vinted.pl", "vinted.hu", "vinted.co.uk", "vinted.net", "vinted.nl", "vinted.be", "vinted.lt", "vinted.cz", "vinted.pt", "vinted.at", "vinted.sk", "vinted.hr", "vinted.gr", "vinted.se", "vinted.dk", "vinted.fi");
        brand("metamask", "metamask.io", "metamask.zendesk.com");
        brand("trezor", "trezor.io", "trezor.com");
        brand("trustwallet", "trustwallet.com");
        brand("roblox", "roblox.com", "rbxcdn.com", "robloxlabs.com");
        brand("spotify", "spotify.com", "scdn.co", "spotifycdn.com", "spotify.link", "spotify.net", "spotifycdn.net", "pscdn.co", "byspotify.com", "atspotify.com", "spotify.design", "spotifyforbrands.com");
        brand("linkedin", "linkedin.com", "lnkd.in", "licdn.com", "linkedin.cn");
        brand("docusign", "docusign.com", "docusign.net", "docusign.net");
        brand("aliexpress", "aliexpress.com", "aliexpress.ru", "aliexpress.us", "aliexpress-media.com");
        brand("yahoo", "yahoo.com", "yahoo.co.jp", "yahoo.net", "yahoodns.net", "yahooapis.com", "yahooinc.com", "ymail.com", "yahooapis.jp", "yahoosandbox.com", "yahoodns.com");
        // everyday words or initials: a name alone means nothing ("hotel-booking.ro"), only together with bait or a throw-away extension
        weak("digi", "digi.ro"); weak("eon,eonenergie,eonromania", "eon.ro", "eon.com", "eon.de", "eon.hu", "eonenergy.com"); weak("ppc,ppcenergie", "ppcenergy.ro", "ppcgroup.com");
        weak("dpd,mydpd", "dpd.com", "dpd.ro", "dpd.de", "dpd.co.uk", "dpdgroup.com", "dpd.fr", "dpd.nl", "dpd.hu"); weak("gls", "gls-group.com", "gls-group.eu", "gls-romania.ro", "glsromania.ro", "gls-romania.com");
        weak("bolt", "bolt.eu", "bolt.com"); weak("salt", "salt.bank"); weak("libra", "libra.ro", "librabank.ro"); weak("booking", "booking.com"); weak("politia", "politiaromana.ro");
        weak("telegram", "telegram.org", "telegram.me", "t.me", "telegram.dog"); weak("ledger", "ledger.com", "ledgerwallet.com"); weak("discord", "discord.com", "discord.gg", "discordapp.com", "discord.gift", "discordstatus.com", "discordapp.net", "discord.media");
        weak("gov", "gov.ro"); weak("meta", "meta.com"); weak("fan", "fancourier.ro"); weak("steam", "steampowered.com", "steamcommunity.com"); weak("ubs", "ubs.com"); weak("ebay", "ebay.com", "ebay.de", "ebay.co.uk"); weak("dropbox", "dropbox.com");
    }

    private static void brand(String aliases, String... domains) { for (String a : aliases.split(",")) BRANDS.put(a, domains); }
    private static void weak(String aliases, String... domains) { for (String a : aliases.split(",")) WEAK.put(a, domains); }

    /** 2.9.0: companies that own their name in (nearly) every country: google.com.tw, amazon.ca, paypal.de are theirs. */
    private static final Set<String> WORLDWIDE = set("google", "amazon", "paypal", "yahoo", "ebay", "dhl", "fedex", "netflix", "microsoft", "apple", "spotify", "linkedin", "facebook", "instagram",
        "vodafone", "orange", "unicredit", "youtube", "tiktok", "aliexpress", "telekom", "olx");
    /** Country extensions where a foreign company rarely holds its own name, or where anyone registers for free. */
    private static final Set<String> NOT_WORLDWIDE = set("tk", "ml", "ga", "cf", "gq", "cc", "ws", "pw", "to", "su", "io", "co", "ai", "me", "tv", "im", "la", "st", "sh", "ac", "gg", "ly", "vc", "nu", "fm", "am");

    /** "google.com.tw", "amazon.ca": the bare name of a worldwide company on an ordinary country extension. */
    private static boolean ownCountrySite(String reg) {
        int dot = reg.indexOf('.');
        if (dot < 0 || !WORLDWIDE.contains(reg.substring(0, dot))) return false;
        String ext = reg.substring(dot + 1), cc = ext.substring(ext.lastIndexOf('.') + 1);
        return cc.length() == 2 && !NOT_WORLDWIDE.contains(cc) && (ext.length() == 2 || ext.matches("(?:com?|net|org)\\.[a-z]{2}"));
    }

    /** Extensions that belong to one company: nobody else can register a name there. */
    private static final Set<String> BRAND_TLDS = set("google", "goog", "youtube", "gmail", "apple", "microsoft", "azure", "office", "windows", "bing", "amazon", "aws", "globo", "sap", "netflix", "orange", "ing", "vodafone",
        "dhl", "ubs", "bnpparibas", "barclays", "hsbc", "citi", "gov", "edu", "mil");
    /** Names of services that companies put in front of their own site ("outlook.firma.ro"): alone they are only worth a look. */
    private static final Set<String> SERVICES = set("google", "gmail", "microsoft", "outlook", "office365", "hotmail", "apple", "icloud", "itunes", "amazon", "orange", "vodafone", "telekom", "spotify", "linkedin", "facebook",
        "instagram", "tiktok", "whatsapp", "yahoo", "roblox", "netflix", "docusign", "dhl", "fedex", "posta");

    /** Networks that deliver the sites of others and repeat the whole name of the client ("www.apple.com.edgekey.net"). */
    private static final Set<String> DELIVERY = set("edgekey.net", "edgesuite.net", "akadns.net", "akamaized.net", "akamai.net", "akamaiedge.net", "trafficmanager.net", "cloudflare.net", "fastly.net",
        "fastlylb.net", "cdngslb.com", "yahoodns.net", "aaplimg.com", "akamaihd.net", "footprint.net", "azurefd.net", "msedge.net", "a-msedge.net", "b-msedge.net", "l-msedge.net", "nsatc.net", "awsglobalaccelerator.com", "awsdns.com",
        "translate.goog", "spo-msedge.net", "spov-msedge.net", "s-msedge.net", "mcas.ms", "ebaycdn.net", "ttdns2.com", "akamaitech.net", "omtrdc.net", "azureedge.net", "gvt1.com", "gvt2.com", "2mdn.net");

    /** An official address used as a disguise at the start of another one: "booking.com-plata.info", "eon.ro.client-area.net". */
    private String disguisedAs(String host, String reg) {
        String h = host.startsWith("www.") ? host.substring(4) : host;
        if (reg.matches(".*(?:cdn|dns|slb|edge|kunlun).*")) return null;                    // delivery networks copy the client's name too
        for (int i = h.indexOf('.'); i > 0; i = h.indexOf('.', i + 1)) {
            String ext = h.substring(i + 1), first = ext.split("[.-]")[0];
            String d = h.substring(h.lastIndexOf('.', i - 1) + 1, i) + "." + first;
            if (reg.startsWith(d) || !trusted.contains(d) || d.matches(".*(?:cdn|api|static|usercontent|tiktok[a-z]).*") || i + 1 + first.length() >= h.length() || reg.equals(d)) continue;
            return d;
        }
        return null;
    }

    /** Short bank and company names glued to a helper word: "mybcr", "olxpay", "bcrlogin". */
    private static String glued(String tok) {
        for (String b : BRANDS.keySet()) {
            if (b.length() < 3 || b.length() > 6 || !tok.contains(b) || tok.length() == b.length()) continue;
            if (tok.equals("my" + b) || tok.equals("login" + b) || tok.equals("secure" + b)) return b;
            if (tok.startsWith(b) && tok.substring(b.length()).matches("login|pay|plata|app|bank|online|romania|secure|support|card|mobile|verificare|client")) return b;
        }
        return null;
    }

    private static String lure(String s) {
        String low = "-" + s.toLowerCase(Locale.ROOT) + "-";
        for (String w : LURES) if (low.contains(w)) return w.replace("-", "");
        return null;
    }
    private static String firstOf(String s, String[] words) { for (String w : words) if (s.contains(w)) return w; return null; }

    private static final Map<Character, Character> CONFUSABLE = new HashMap<Character, Character>();
    static {
        String from = "аеорсухіјӏԁѕɡοανρικтмвнℓıɩ";
        String to =   "aeopcyxijldsgoavpiktmbhlii";
        for (int i = 0; i < from.length(); i++) CONFUSABLE.put(from.charAt(i), to.charAt(i));
    }

    /** Hard limit for the optional online check, DNS lookup included (HttpURLConnection timeouts do not cover DNS). */
    static final long ONLINE_DEADLINE_MS = 8000;

    private final Context context;
    private final KiraDatabase db;
    /** 2.7.0: servers of known backdoors / Android malware (assets/lists/backdoor_iocs.txt). */
    private final SystemDefense defense;
    private final Set<String> trusted = new HashSet<String>();
    private final Set<String> shorteners = new HashSet<String>();

    public LinkAnalyzer(Context c) {
        context = c.getApplicationContext();
        db = KiraDatabase.get(context);
        defense = SystemDefense.get(context);
        load("lists/trusted_domains.txt", trusted);
        load("lists/shorteners.txt", shorteners);
        trustBrands();
    }

    private void trustBrands() {
        for (String[] ds : BRANDS.values()) trusted.addAll(Arrays.asList(ds));
        for (String[] ds : WEAK.values()) trusted.addAll(Arrays.asList(ds));
    }

    /** Test constructor: no Android context, no database. */
    LinkAnalyzer(java.io.File assetsDir) { this(assetsDir, true); }

    LinkAnalyzer(java.io.File assetsDir, boolean withModel) {
        context = null; db = null;
        SystemDefense d = new SystemDefense();
        try (java.io.InputStream in = new java.io.FileInputStream(new java.io.File(assetsDir, "lists/backdoor_iocs.txt"))) { d = new SystemDefense(in); } catch (Exception ignored) {}
        defense = d;
        loadFile(new java.io.File(assetsDir, "lists/trusted_domains.txt"), trusted);
        loadFile(new java.io.File(assetsDir, "lists/shorteners.txt"), shorteners);
        trustBrands();
        try (java.io.InputStream in = new java.io.FileInputStream(new java.io.File(assetsDir, "rules/message_rules.txt"))) {
            testEngine = new MessageEngine(in);
        } catch (Exception e) { testEngine = new MessageEngine(); }
        java.io.File mf = new java.io.File(assetsDir, "ml/kira_text.bin");
        if (withModel && mf.isFile()) try (java.io.InputStream in = new java.io.BufferedInputStream(new java.io.FileInputStream(mf))) { testEngine.withModel(new TextModel(in)); }
        catch (Exception e) { throw new IllegalStateException("modelul AI nu se încarcă: " + e.getMessage(), e); }
    }

    private static void loadFile(java.io.File f, Set<String> out) {
        try (BufferedReader r = new BufferedReader(new InputStreamReader(new java.io.FileInputStream(f), StandardCharsets.UTF_8))) {
            String line;
            while ((line = r.readLine()) != null) { line = line.trim().toLowerCase(Locale.ROOT); if (!line.isEmpty() && !line.startsWith("#")) out.add(line); }
        } catch (Exception ignored) {}
    }

    private void load(String asset, Set<String> out) {
        try (BufferedReader r = new BufferedReader(new InputStreamReader(context.getAssets().open(asset), StandardCharsets.UTF_8))) {
            String line;
            while ((line = r.readLine()) != null) {
                line = line.trim().toLowerCase(Locale.ROOT);
                if (!line.isEmpty() && !line.startsWith("#")) out.add(line);
            }
        } catch (Exception ignored) {}
    }

    // =================================================================== message analysis

    // 2.4.0: the message engine is separate (MessageEngine) and reads its rules from assets/rules/message_rules.txt
    // plus the installed Knowledge Pack. It always returns a result, also for messages without links.

    private static MessageEngine sharedEngine;
    private MessageEngine testEngine;

    /** The message rules in use (bundled + Knowledge Pack). Rebuilt after a pack is installed or rolled back. */
    static synchronized MessageEngine engine(Context c) {
        if (sharedEngine == null) {
            java.io.InputStream base = null, pack = null;
            try {
                base = c.getAssets().open("rules/message_rules.txt");
                java.io.File f = KnowledgePacks.activeFile(c, "rules/message_rules.txt");
                if (f != null) pack = new java.io.FileInputStream(f);
                sharedEngine = new MessageEngine(base, pack).withModel(textModel(c));
            } catch (Exception e) {
                sharedEngine = new MessageEngine();
            } finally {
                try { if (base != null) base.close(); } catch (Exception ignored) {}
                try { if (pack != null) pack.close(); } catch (Exception ignored) {}
            }
        }
        return sharedEngine;
    }

    static synchronized void reloadRules() { sharedEngine = null; }

    private static TextModel sharedModel;
    private static boolean modelTried;

    /** 2.5.0: the offline text model, loaded once (about 1-4 MB); null if the asset is missing or damaged. */
    static synchronized TextModel textModel(Context c) {
        if (!modelTried) {
            modelTried = true;
            try (java.io.InputStream in = new java.io.BufferedInputStream(c.getAssets().open("ml/kira_text.bin"), 1 << 16)) { sharedModel = new TextModel(in); }
            catch (Throwable e) { sharedModel = null; }
        }
        return sharedModel;
    }

    /** Local analysis of a pasted SMS / WhatsApp / e-mail text. Never null (2.4.0). */
    public Verdict analyzeMessage(String text, int linkCount) {
        MessageEngine e = testEngine != null ? testEngine : engine(context);
        // 2.5.0: links to official sites (bcr.ro, fancourier.ro…) are not counted as "pushed" links
        List<String> official = new ArrayList<String>();
        if (linkCount > 0) for (String raw : extractUrls(text)) {
            ParsedUrl u = ParsedUrl.parse(raw);
            if (u != null && u.ipv4 == null && !u.ipv6 && u.userinfo == null && !u.encodedHost && u.nestedUrls.isEmpty() && cloudHost(u.host) == null
                && (isTrusted(u.host) || ACCOUNT_PAGE.matcher(raw).matches()) && u.unicodeHost.equals(u.host)) official.add(raw);
        }
        return e.analyze(text, linkCount, official);
    }

    static String plain(String s) { return MessageEngine.plain(s); }

    /** Extracts every link from a message or pasted text. */
    public static List<String> extractUrls(CharSequence text) {
        Set<String> out = new LinkedHashSet<String>();
        if (text == null) return new ArrayList<String>();
        Matcher m = URL_FINDER.matcher(text);
        while (m.find()) {
            String u = m.group(1);
            while (!u.isEmpty() && ".,;:!?)]}>'\"".indexOf(u.charAt(u.length() - 1)) >= 0) u = u.substring(0, u.length() - 1);
            String low = u.toLowerCase(Locale.ROOT);
            if (!low.startsWith("http") && !low.startsWith("www.")) {
                String host = low.replaceAll("/.*$", "");
                String tld = host.substring(host.lastIndexOf('.') + 1);
                if (FILE_SUFFIXES.contains(tld) || tld.length() < 2 || host.matches("[0-9.]+")) continue;
            }
            out.add(u);
            if (out.size() >= 20) break;
        }
        return new ArrayList<String>(out);
    }

    // =================================================================== URL analysis

    public Verdict analyze(String raw, boolean allowOnline) { return analyze(raw, allowOnline, 0); }

    private Verdict analyze(String raw, boolean allowOnline, int depth) {
        Verdict v = new Verdict();
        v.combinedScore = true;
        v.target = raw == null ? "" : raw.trim();
        ParsedUrl u = ParsedUrl.parse(v.target);
        if (u == null) {
            v.add(Verdict.Level.INFO, 30, "Nu pare o adresă web validă.");
            return v;
        }
        v.detail = u.host;
        if (u.scheme.equals("data") || u.scheme.equals("javascript")) {
            v.add(Verdict.Level.SUSPICIOUS, 70, "Linkul conține direct cod sau o pagină ascunsă („" + u.scheme + ":”), metodă folosită pentru formulare false.");
            return v;
        }
        String host = u.host;
        String reg = registrable(host);
        String sub = host.length() > reg.length() ? host.substring(0, host.length() - reg.length() - 1) : "";
        boolean noDomain = u.ipv4 != null || u.ipv6 || u.localName;
        String cloud = noDomain ? null : cloudHost(host);
        boolean official = !noDomain && cloud == null && isTrusted(host);
        boolean confirmed = false, phish = false;

        // ---- 1. local threat database
        boolean packAllowed = !noDomain && KnowledgePacks.allowedDomain(context, host);
        Set<String> cats = noDomain || db == null || packAllowed ? new HashSet<String>() : db.domainCategories(host);
        if (packAllowed) v.add(Verdict.Level.CLEAN, 0, "Domeniul este marcat ca sigur în pachetul de cunoștințe instalat (excepție față de listele de blocare).");
        SystemDefense.Ioc c2 = noDomain || packAllowed ? null : defense.domain(host);
        if (c2 != null) { confirmed = true; v.add(Verdict.Level.MALWARE, 100, "Domeniul este un server de comandă al unui malware cunoscut: " + c2.family + "."); v.src(c2.source); }
        if (cats.contains("threat")) { confirmed = true; v.add(Verdict.Level.MALWARE, 100, "Domeniul este în baza locală de site-uri periculoase (malware / phishing)."); v.src(KiraDatabase.sourceName(db.domainSource(host, "threat"))); }
        if (cats.contains("scam")) { confirmed = true; v.add(Verdict.Level.MALWARE, 90, "Domeniul este în baza locală de magazine false / înșelătorii."); v.src(KiraDatabase.sourceName(db.domainSource(host, "scam"))); }
        if (cats.contains("adult") && Prefs.filterAdult(context)) v.src(KiraDatabase.sourceName("feed:adult"));
        if (cats.contains("gambling") && Prefs.filterGambling(context)) v.src(KiraDatabase.sourceName("feed:gambling"));
        if (cats.contains("adult") && Prefs.filterAdult(context)) v.add(Verdict.Level.SUSPICIOUS, 60, "Site pentru adulți (filtru activat de tine).");
        if (cats.contains("gambling") && Prefs.filterGambling(context)) v.add(Verdict.Level.SUSPICIOUS, 60, "Site de jocuri de noroc (filtru activat de tine).");

        // ---- 2. address tricks
        if (u.userinfo != null) {
            phish = true;
            v.add(Verdict.Level.SUSPICIOUS, 65, "Truc cu „@”: „" + u.userinfo + "” e doar decor; site-ul real este " + host + ".");
        }
        if (noDomain) addIpFindings(v, u);
        if (u.encodedHost) v.add(Verdict.Level.SUSPICIOUS, 50, "Numele site-ului este ascuns prin codificare (%xx)" + (u.doubleEncoded ? ", chiar de două ori" : "") + ".");
        if (u.doubleEncoded && !u.encodedHost)
            v.add(Verdict.Level.SUSPICIOUS, 40, "Codificare dublă (%25…): adresa este ascunsă de două ori, truc folosit ca să păcălească filtrele. Decodat: „"
                + abbreviate(u.decodedPath, 50) + "”.");
        else if (u.queryDoubleEncoded && u.nestedUrls.isEmpty())
            v.add(Verdict.Level.INFO, 10, "Parametrii adresei sunt codificați de două ori (%25…).");
        if (u.unicodeEscaped)
            v.add(Verdict.Level.SUSPICIOUS, 40, "Codificare „%u” nestandard: browserele n-o folosesc, apare aproape doar în încercări de a ascunde textul.");
        if (u.port > 0 && u.port != 80 && u.port != 443) v.add(Verdict.Level.INFO, 10, "Folosește un port neobișnuit (" + u.port + ").");

        // ---- 3. Unicode look-alikes (homographs)
        String unicodeHost = u.unicodeHost;
        if (!unicodeHost.equals(host) || host.contains("xn--")) {
            String skeleton = skeleton(unicodeHost);
            String imitated = null;
            for (String label : skeleton.split("[.-]")) if (label.length() >= 3 && BRANDS.containsKey(label)) { imitated = officialOf(label); break; }
            if (imitated == null) for (String t : trusted) if (skeleton.equals(t) || skeleton.endsWith("." + t)) { imitated = t; break; }
            if (imitated != null) phish = true;
            if (imitated != null)
                v.add(Verdict.Level.SUSPICIOUS, 80, "Litere false: „" + unicodeHost + "” imită „" + imitated + "” folosind caractere din alt alfabet.");
            else if (latinOnly(unicodeHost))
                v.add(Verdict.Level.CLEAN, 0, "Domeniu cu litere accentuate: " + unicodeHost + ".");
            else if (mixedScripts(unicodeHost))
                v.add(Verdict.Level.SUSPICIOUS, 55, "Domeniul amestecă litere din alfabete diferite (ex. latin + chirilic): „" + unicodeHost + "”.");
            else
                v.add(Verdict.Level.INFO, 10, "Domeniu cu caractere internaționale: " + unicodeHost + ".");
        }

        // ---- 4. brands: deceptive subdomains, look-alikes, brand in path, cheap hosting
        if (!official && !noDomain) {
            String regLabel = reg.contains(".") ? reg.substring(0, reg.indexOf('.')) : reg;
            List<String> credWords = credentialWords(host + " " + u.decodedPath + (u.nestedUrls.isEmpty() ? " " + u.decodedQuery : ""));
            String inSub = null, inReg = null, looksLike = null;
            // 2.5.0: on cloud storage the domain itself is genuine (storage.googleapis.com IS Google): judge the page, not the domain
            String suffix = suffixOf(host);
            boolean hosting = cloud != null || FREE_HOSTING.contains(suffix);
            // the part a stranger chose himself: the whole host, or on shared hosting only what stands before the provider's name
            String own = FREE_HOSTING.contains(suffix) ? host.substring(0, Math.max(0, host.length() - suffix.length() - 1)) : cloud == null ? host : "";
            boolean delivery = matchesSet(host, DELIVERY);
            String disguise = cloud == null && !delivery ? disguisedAs(host, reg) : null;
            if (disguise == null && cloud == null && !delivery) for (String tok : tokens(sub)) if (BRANDS.containsKey(tok) && (tok.length() > 3 || hosting || !credWords.isEmpty() || lure(host) != null)) { inSub = tok; break; }
            if (cloud == null || !own.isEmpty()) for (String tok : tokens(regLabel)) { if (BRANDS.containsKey(tok)) { inReg = tok; break; } String g = glued(tok); if (g != null) { inReg = g; break; } }
            if (inReg == null && (cloud == null || !own.isEmpty())) inReg = brandInside(regLabel.replace("-", ""));
            if (!own.isEmpty() && !delivery) for (String tok : tokens(own)) {
                if (tok.length() < 4 || BRANDS.containsKey(tok)) continue;
                String b = lookalike(tok, tokens(regLabel).contains(tok));
                if (b != null) { looksLike = b + "|" + tok; break; }
            }
            boolean cheap = RISKY_TLDS.contains(host.substring(host.lastIndexOf('.') + 1));
            String bait = !credWords.isEmpty() ? credWords.get(0) : lure(own);
            if (disguise != null) {
                phish = true; inSub = null;
                v.add(Verdict.Level.SUSPICIOUS, 70, "Adresă deghizată: începe cu „" + disguise + "”, ca site-ul oficial, dar domeniul real este " + reg + ".");
            }
            if (inReg != null && credWords.isEmpty() && (bait != null || hosting || cheap)) credWords = Arrays.asList(bait != null ? bait : hosting ? suffix : host.substring(host.lastIndexOf('.')));
            if (inSub == null && inReg == null && looksLike == null && disguise == null && !own.isEmpty() && (bait != null || cheap)) {
                String weak = weakName(own, regLabel, tokens(sub));
                if (weak != null) {
                    phish = true;
                    v.add(Verdict.Level.SUSPICIOUS, 50, "Folosește numele „" + weak + "” împreună cu " + (bait != null ? "„" + bait + "”" : "o extensie ieftină")
                        + ", dar domeniul (" + reg + ") nu este cel oficial (" + WEAK.get(weak)[0] + ").");
                }
            }
            boolean serviceOnly = inSub != null && SERVICES.contains(inSub) && bait == null && !cheap && !hosting;
            if (inSub != null && !serviceOnly || looksLike != null || (inReg != null && !credWords.isEmpty())) phish = true;
            if (inSub != null)
                v.add(serviceOnly ? Verdict.Level.INFO : Verdict.Level.SUSPICIOUS, serviceOnly ? 20 : 60, serviceOnly ? "Numele „" + inSub + "” apare în fața adresei, dar site-ul este al " + reg + ", nu al " + officialOf(inSub) + "."
                    : "Subdomeniu înșelător: „" + inSub + "” apare doar în față; domeniul real este " + reg + ", care NU aparține lui " + inSub + ".");
            if (looksLike != null) {
                String[] p = looksLike.split("\\|");
                v.add(Verdict.Level.SUSPICIOUS, 70, "Imitație: „" + p[1] + "” seamănă cu „" + p[0] + "”, dar nu este site-ul oficial (" + officialOf(p[0]) + ").");
            }
            if (inReg != null && inSub == null)
                v.add(credWords.isEmpty() ? Verdict.Level.INFO : Verdict.Level.SUSPICIOUS, credWords.isEmpty() ? 25 : 60,
                    "Folosește numele „" + inReg + "” pe un domeniu care nu este oficial (" + reg + "; oficial: " + officialOf(inReg) + ")"
                        + (credWords.isEmpty() ? "." : ", împreună cu „" + credWords.get(0) + "”."));
            if (inSub == null && inReg == null && looksLike == null && disguise == null) {
                String inPath = null;
                String where = u.nestedUrls.isEmpty() ? u.decodedPath + " " + u.decodedQuery : u.decodedPath;
                for (String tok : tokens(where)) if (tok.length() >= 3 && BRANDS.containsKey(tok)) { inPath = tok; break; }
                if (inPath != null && !credWords.isEmpty()) phish = true;
                if (inPath != null)
                    v.add(credWords.isEmpty() ? Verdict.Level.INFO : Verdict.Level.SUSPICIOUS, credWords.isEmpty() ? 20 : 55,
                        "Numele „" + inPath + "” apare în adresă („" + abbreviate(u.decodedPath, 40) + "”), dar site-ul este " + reg + ", nu " + officialOf(inPath) + ".");
            }
            // 3.0.0: copies of the Google Play page, used to hand out banking trojans (RemControl, 2026)
            boolean storeName = !own.isEmpty() && PLAY_NAME.matcher(own).find(), storePath = u.decodedPath.toLowerCase(Locale.ROOT).contains("/store/apps/details");
            if (storePath || storeName && (cheap || hosting || bait != null || u.decodedPath.toLowerCase(Locale.ROOT).matches(".*(?:\\.apk|/store|/apps?|download|instal).*"))) {
                phish = true;
                v.add(Verdict.Level.SUSPICIOUS, 70, "Imită pagina Google Play, dar magazinul adevărat este doar pe play.google.com. O aplicație instalată de aici poate fi un troian bancar.");
            } else if (storeName) v.add(Verdict.Level.INFO, 25, "Numele seamănă cu Google Play, dar magazinul adevărat este doar pe play.google.com.");
            if (u.encodedPathLetters && !u.doubleEncoded && !u.unicodeEscaped)
                v.add(Verdict.Level.INFO, 15, "Adresa ascunde text prin codificare. Decodat: „" + abbreviate(u.decodedPath, 50) + "”.");
            if (credWords.size() >= 2 && v.riskScore < 40)
                v.add(Verdict.Level.INFO, 15, "Adresa conține cuvinte folosite în phishing („" + credWords.get(0) + "”, „" + credWords.get(1) + "”).");
            boolean known = v.riskScore >= 40;
            if (FREE_HOSTING.contains(suffix)) { if (addHostingFindings(v, u, own, suffix, known)) phish = true; }
            if (cloud != null && !(FREE_HOSTING.contains(suffix) && u.fragment.isEmpty()) && addCloudFindings(v, u, cloud, credWords)) phish = true;
            String tld = host.substring(host.lastIndexOf('.') + 1), money = own.isEmpty() ? null : firstOf(own, MONEY_LURES);
            if (cheap) v.add(Verdict.Level.INFO, 15, "Extensia „." + tld + "” este ieftină și folosită des pentru site-uri de unică folosință.");
            if (money != null && (cheap || hosting)) v.add(Verdict.Level.SUSPICIOUS, 40, "Promite bani („" + money + "”) pe un site de unică folosință, tipic pentru înșelătorii cu investiții și premii.");
            if (host.split("\\.").length >= 5) v.add(Verdict.Level.INFO, 10, "Prea multe subdomenii (" + host.split("\\.").length + ").");
            if (countChar(unicodeHost.replace("xn--", ""), '-') >= 3) v.add(Verdict.Level.INFO, 8, "Multe cratime în numele site-ului.");
            if ("http".equals(u.scheme))
                v.add(Verdict.Level.INFO, 5, "Conexiune necriptată (http): nu e un semn de pericol în sine, dar nu introduce aici parole sau date de card.");
            if (u.decodedPath.toLowerCase(Locale.ROOT).matches(".*\\.(apk|xapk|apks)$"))
                v.add(Verdict.Level.SUSPICIOUS, 45, "Linkul descarcă direct o aplicație (APK) din afara magazinului.");
        } else if (noDomain) {
            for (String tok : tokens(u.decodedPath)) if (tok.length() >= 3 && BRANDS.containsKey(tok)) {
                phish = true;
                v.add(Verdict.Level.SUSPICIOUS, 20, "Numele „" + tok + "” apare pe un server fără nume de domeniu."); break;
            }
        }
        if (isShortener(host)) {
            v.shortened = true;
            v.add(Verdict.Level.INFO, 25, "Link scurtat: destinația reală e ascunsă. Apasă „Află destinația”.");
        }

        if (!noDomain && u.decodedPath.toLowerCase(Locale.ROOT).matches(".*\\.(exe|msi|scr|bat|cmd|vbs|hta|ps1|iso|lnk|dll)$")
            && (cloud != null || FREE_HOSTING.contains(suffixOf(host)) || RISKY_TLDS.contains(host.substring(host.lastIndexOf('.') + 1)) || matchesSet(host, FILE_DROPS)))
            v.add(Verdict.Level.SUSPICIOUS, 45, "Linkul descarcă direct un program de calculator urcat de cineva pe un spațiu de fișiere.");
        else if (!official && u.decodedPath.toLowerCase(Locale.ROOT).matches(".*\\.(exe|msi|msix|scr|pif|bat|cmd|vbs|vbe|wsf|hta|ps1|jar|lnk)$"))   // 3.0.2. Not ".com": it is also the end of site names
            v.add(Verdict.Level.INFO, 25, "Linkul descarcă direct un program de calculator. Deschide-l doar dacă l-ai căutat tu și cunoști site-ul.");
        addTestPage(v, noDomain ? "" : reg, u.decodedPath.toLowerCase(Locale.ROOT));

        // ---- 5. redirects hidden in parameters, in the path or after '#' (2.1.6: deeper, with the final destination)
        if (depth < 3) for (int i = 0; i < u.nestedUrls.size(); i++) {
            String nested = u.nestedUrls.get(i), where = u.nestedWhere.get(i);
            Verdict n = analyze(nested, false, depth + 1);
            String dest = n.detail == null || n.detail.isEmpty() ? nested : n.detail;
            String finalDest = n.redirectTo != null ? n.redirectTo : dest;
            if (v.redirectTo == null || n.isThreat()) v.redirectTo = finalDest;
            if ("malware".equals(n.tier)) confirmed = true;
            if (n.isThreat()) v.sources.addAll(n.sources);
            if ("phishing".equals(n.tier)) phish = true;
            String how = "fragment".equals(where) ? " (ascuns după „#”: browserul nu îl trimite, dar pagina îl poate folosi ca să te redirecționeze)"
                : "base64".equals(where) ? " (ascuns prin codare base64)" : "path".equals(where) ? " (lipit în calea adresei)" : "";
            boolean destTrusted = isTrusted(hostOf(finalDest));
            if (n.isThreat()) {
                v.add(n.level, Math.max(50, n.riskScore), "Te trimite către " + finalDest + how + ", care este " + (n.level == Verdict.Level.MALWARE ? "periculos" : "suspect")
                    + (n.reasons.isEmpty() ? "." : ": " + stripLabel(n.reasons.get(0))));
            } else if (official && (destTrusted || n.level == Verdict.Level.CLEAN && isWrapper(host))) {
                v.reasons.add("Te trimite către: " + finalDest + how + (destTrusted ? " (site oficial)." : "."));
            } else if (official) {
                // a well-known site used as a springboard ("open redirect"): the address looks trusted, the destination is not
                v.add(Verdict.Level.INFO, 20, "Linkul pare de la " + reg + ", dar te duce la " + finalDest + how + ". Judecă după destinație, nu după începutul linkului.");
            } else {
                v.add(Verdict.Level.INFO, "base64".equals(where) || "fragment".equals(where) ? 25 : 15,
                    "Te trimite către: " + finalDest + how + (destTrusted ? " (site oficial)." : "."));
            }
            if (depth == 0 && i == 0 && !registrable(hostOf(finalDest)).equals(reg))
                v.reasons.add("Domeniul afișat: " + reg + "  →  destinația finală: " + registrable(hostOf(finalDest)) + ".");
        }

        if (official && v.riskScore < 20) v.reasons.add(0, "Domeniu oficial: " + reg + ".");
        if (v.reasons.isEmpty()) v.reasons.add("Nu au fost găsite semne locale de pericol. Asta nu garantează că site-ul este sigur: verifică adresa înainte să introduci date.");

        // ---- 6. optional online prefix check (never for nested calls)
        if (depth == 0 && allowOnline && context != null && Prefs.onlineLinkCheck(context) && v.level != Verdict.Level.MALWARE) {
            try {
                SafeBrowsing.Result r = SafeBrowsing.checkWithDeadline(Prefs.safeBrowsingKey(context), u.normalized, ONLINE_DEADLINE_MS);
                if (r.listed) confirmed = true;
                if (r.listed) { v.add(Verdict.Level.MALWARE, 100, "Google Safe Browsing: site " + SafeBrowsing.threatText(r.threat) + "."); v.src("Google Safe Browsing"); }
                else v.reasons.add("Google Safe Browsing: nu este pe lista de site-uri periculoase" + (r.prefixesSent == 0 ? " (rezultat recent din memoria locală)"
                    : " (s-au trimis doar " + r.prefixesSent + " prefixe de hash, nu linkul)") + ". Atenție: lipsa de pe listă NU dovedește că site-ul e sigur; "
                    + "site-urile noi de phishing apar adesea înainte să fie listate.");
            } catch (java.util.concurrent.TimeoutException e) {
                v.reasons.add("Verificarea online n-a răspuns în " + (ONLINE_DEADLINE_MS / 1000) + " secunde. Rezultatul de mai sus este doar local.");
            } catch (SafeBrowsing.ApiException e) {
                v.reasons.add("Verificarea online nu a reușit: " + e.getMessage() + " Rezultatul de mai sus este doar local.");
            } catch (Exception e) {
                v.reasons.add("Verificarea online nu a reușit. Rezultatul de mai sus este doar local.");
            }
        }
        if (v.level == Verdict.Level.INFO && v.riskScore >= 50) v.level = Verdict.Level.SUSPICIOUS;

        if (v.level != Verdict.Level.CLEAN && !confirmed) v.src(Verdict.SRC_HEURISTIC);
        v.certainty = confirmed ? "confirmat de o listă de amenințări" : "estimare locală Kira (semne de risc, nu o dovadă)";

        // ---- 7. risk tier: confirmed malware > phishing > suspicious address > only unencrypted
        String label = null;
        if (confirmed && v.level == Verdict.Level.MALWARE) { v.tier = "malware"; label = "Amenințare confirmată"; }
        else if (phish && v.isThreat()) { v.tier = "phishing"; label = "Phishing probabil"; }
        else if (v.isThreat()) { v.tier = "suspect"; label = "Adresă suspectă"; }
        else if ("http".equals(u.scheme) && v.riskScore <= 5) v.tier = "http";
        if (label != null && depth == 0 && !v.reasons.isEmpty()) v.reasons.set(0, label + ". " + v.reasons.get(0));
        v.kind = "link";
        // 2.6.0: a dangerous or suspect site can be blocked in Kira's web filter. Never a shared host (Google Cloud, GitHub…),
        // an official domain, a link shortener or a bare IP: blocking those would break good sites too.
        if (!noDomain && cloud == null && !official && !isShortener(host)
            && v.isThreat()) v.blockHost = host;   // automatic only for MALWARE (AutoQuarantine.linkFound); "Suspect" gets a button
        return v;
    }

    /**
     * 2.5.0: page on cloud storage / free hosting (anyone can upload), with a random name and a destination hidden after '#'
     * (typical casino / dating / "you won" spam: storage.googleapis.com/kqzpmx/tqwhrz.html#/redirect.html?od=…).
     */
    private static final Set<String> FILE_DROPS = set("cdn.discordapp.com", "media.discordapp.net", "dropbox.com", "dropboxusercontent.com", "mediafire.com", "transfer.sh", "anonfiles.com", "gofile.io",
        "catbox.moe", "file.io", "sendspace.com", "4shared.com", "mega.nz", "drive.google.com", "bitbucket.org");

    /** 3.0.2: the pages people use to try out an antivirus. Harmless, but "Curat" without a word looked as if Kira had missed them. */
    private static void addTestPage(Verdict v, String reg, String path) {
        if (v.isThreat()) return;
        if (reg.equals("eicar.org") && path.matches(".*/eicar[^/]*\\.(com|zip|txt)$")) {
            v.headline = "Fișier de test pentru antivirus, inofensiv";
            v.add(Verdict.Level.INFO, 25, "Linkul descarcă fișierul de test EICAR. Nu este un virus: e făcut ca să vezi dacă antivirusul reacționează. După descărcare, Kira trebuie să-l găsească la scanare.");
        } else if (reg.equals("amtso.org") && path.contains("check")) {
            v.headline = "Pagină de test pentru antivirus, inofensivă";
            v.add(Verdict.Level.INFO, 10, "Pagina AMTSO verifică dacă antivirusul reacționează la un fișier de test. Site-ul nu este periculos.");
        }
    }

    /** Mail and chat services that rewrite every link they receive: what counts is the destination. */
    private static boolean isWrapper(String host) {
        return host.endsWith("safelinks.protection.outlook.com") || host.equals("l.facebook.com") || host.equals("lm.facebook.com") || host.equals("l.instagram.com") || host.equals("l.messenger.com");
    }

    /** First word of the site (or of its registered name) that is a common-word brand such as "bolt" or "booking". */
    private static String weakName(String own, String regLabel, List<String> sub) {
        List<String> a = tokens(regLabel);
        if (a.size() >= 2 && WEAK.containsKey(a.get(0))) return a.get(0);
        for (String s : sub) if (!"www".equals(s)) return WEAK.containsKey(s) && !"gov".equals(s) && !"meta".equals(s) && !"fan".equals(s) ? s : null;
        return null;
    }

    /** "4oi3dg", "1z42z41aa": letters and digits mixed as a machine does. */
    private static boolean machineToken(String t) {
        if (t.length() < 5) return false;
        int turns = 0, digits = 0;
        for (int i = 0; i < t.length(); i++) {
            boolean d = Character.isDigit(t.charAt(i));
            if (d) digits++;
            if (i > 0 && d != Character.isDigit(t.charAt(i - 1))) turns++;
        }
        return digits > 0 && digits < t.length() && turns >= 3;
    }

    /**
     * 2.9.0: a site on free hosting (pages.dev, github.io, vercel.app…). Most are honest projects, so the hosting alone is only worth
     * a look; an address made by a machine, or one that talks about accounts and appeals, is what throw-away phishing pages have.
     */
    private static boolean addHostingFindings(Verdict v, ParsedUrl u, String own, String suffix, boolean known) {
        v.add(Verdict.Level.INFO, 20, "Găzduit gratuit pe " + suffix + ": oricine poate crea un astfel de site în câteva minute, și cine face pagini oneste, și escrocii.");
        if (known) return false;
        String path = u.decodedPath.toLowerCase(Locale.ROOT), label = own.substring(own.lastIndexOf('.') + 1);
        String last = path.replaceAll("/+$", ""); last = last.substring(last.lastIndexOf('/') + 1).replaceAll("\\.(html?|php|aspx?)$", "");
        String w = firstOf("-" + own + "-" + path, HOSTED_LURES);
        if (w == null) { List<String> c = credentialWords(own + (last.matches("login|log-in|signin|sign-in|sign|verify|auth|password|account|payment|plata|card|otp|unlock") ? " login" : "")); if (!c.isEmpty()) w = last.length() > 0 && c.get(0).equals("login") ? last : c.get(0); }
        if (w != null) {
            v.add(Verdict.Level.SUSPICIOUS, 50, "Pagină despre conturi („" + w.replaceAll("^-|-$", "") + "”) pe găzduire gratuită: băncile și firmele reale nu îți cer datele pe astfel de adrese.");
            return true;
        }
        int machine = 0; String[] parts = label.split("-");
        for (String p : parts) if (machineToken(p) || p.length() >= 7 && !p.matches(".*[aeiouy].*")) machine += 2; else if (p.matches("[a-z]*[0-9]+[a-z]+[a-z0-9]*") || p.length() >= 4 && p.matches("[^aeiouy0-9]+")) machine++;
        if (!"r2.dev".equals(suffix) && (machine >= 3 || machine == 2 && parts.length <= 2 && machineToken(parts[0])))
            v.add(Verdict.Level.SUSPICIOUS, 40, "Numele site-ului („" + abbreviate(label, 40) + "”) este o înșiruire de litere și cifre făcută automat, ca la paginile de phishing de unică folosință.");
        return false;
    }

    private boolean addCloudFindings(Verdict v, ParsedUrl u, String cloud, List<String> credWords) {
        String owner = cloud.contains("Google") || cloud.contains("Firebase") ? "Google" : cloud.contains("Amazon") ? "Amazon"
            : cloud.contains("Microsoft") ? "Microsoft" : cloud.contains("GitHub") ? "GitHub" : null;
        boolean page = u.decodedPath.toLowerCase(Locale.ROOT).matches(".*\\.(html?|php|aspx?)$") || u.decodedPath.endsWith("/") || u.decodedPath.isEmpty();
        if (!page) page = !u.decodedPath.substring(u.decodedPath.lastIndexOf('/') + 1).contains(".");   // "/login", "/view/bt-pay/home"
        boolean pageLike = page || !u.fragment.isEmpty();
        String lure = firstOf(u.decodedPath.toLowerCase(Locale.ROOT), HOSTED_LURES);
        if (credWords.isEmpty() && lure != null) credWords = Arrays.asList(lure.replaceAll("^-|-$", ""));
        v.add(pageLike ? Verdict.Level.INFO : Verdict.Level.CLEAN, pageLike ? 25 : 0, (pageLike ? "Pagină urcată pe " : "Fișier găzduit pe ") + cloud + (owner != null
            ? ": adresa este într-adevăr a " + owner + ", dar " + (pageLike ? "pagina a pus-o" : "fișierul l-a pus") + " acolo cineva oarecare, nu " + owner + "."
            : ": spațiu în cloud unde oricine poate urca o pagină.") + " Escrocii folosesc astfel de spații ca să pară de încredere și să treacă de filtre.");
        List<String> random = new ArrayList<String>();
        for (String seg : u.decodedPath.split("/")) if (randomLooking(seg)) random.add(seg);
        if (!random.isEmpty())
            v.add(Verdict.Level.INFO, 15, "Numele " + (random.size() > 1 ? "folderului și al paginii sunt" : "paginii este") + " o înșiruire de litere la întâmplare („"
                + abbreviate(join(random, "/"), 40) + "”), tipic pentru pagini de spam de unică folosință.");
        String hidden = hiddenFragmentParams(u.fragment);
        boolean decoded = !u.nestedUrls.isEmpty();
        if (hidden != null)
            v.add(Verdict.Level.INFO, 30, "După „#” se ascunde " + hidden + " („" + abbreviate(u.fragment, 45) + "”): browserul nu le trimite serverului, "
                + "dar scriptul paginii le citește și te duce în altă parte." + (decoded ? "" : " Destinația reală nu se poate afla fără să deschizi pagina, deci nu o deschide."));
        if (page && (hidden != null || decoded) && (!random.isEmpty() || hidden != null))
            v.add(Verdict.Level.SUSPICIOUS, 50, "Tiparul paginilor-capcană din spam (cazinouri, „ai câștigat”, întâlniri): găzduire gratuită în cloud + destinație ascunsă"
                + (random.isEmpty() ? "" : " + nume aleatoriu") + ". Nu deschide linkul și nu introduce date.");
        if (page && !credWords.isEmpty() && (u.decodedPath.length() > 1 || !u.fragment.isEmpty() || !cloud.startsWith("Amazon") && !cloud.startsWith("Azure") && !cloud.startsWith("Microsoft"))) {
            v.add(Verdict.Level.SUSPICIOUS, 55, "Pagină de „" + credWords.get(0) + "” urcată pe un spațiu de stocare: băncile și firmele reale nu îți cer datele pe astfel de adrese.");
            return true;
        }
        return false;
    }

    private static String join(List<String> l, String sep) {
        StringBuilder b = new StringBuilder();
        for (String s : l) { if (b.length() > 0) b.append(sep); b.append(s); }
        return b.toString();
    }

    /** Removes the "Phishing probabil. " style label a nested verdict puts in front of its first reason. */
    private static String stripLabel(String r) { return r.replaceFirst("^(Amenințare confirmată|Phishing probabil|Adresă suspectă)\\. ", ""); }

    private static void addIpFindings(Verdict v, ParsedUrl u) {
        String ip = u.ipv4 != null ? u.ipv4 : u.host;
        String cls = u.ipClass == null ? "public" : u.ipClass;
        String where;
        if ("private".equals(cls)) where = "o adresă din rețeaua locală (router, imprimantă, alt aparat din casă sau birou)";
        else if ("linklocal".equals(cls)) where = "o adresă locală auto-configurată, care nu există pe internet";
        else if ("loopback".equals(cls)) where = "chiar telefonul tău";
        else if ("unspecified".equals(cls)) where = "o adresă nulă (0.0.0.0 / ::), folosită în atacuri asupra aplicațiilor locale";
        else if ("reserved".equals(cls)) where = "o adresă rezervată (documentație / teste), care nu există pe internet";
        else where = "un server public de pe internet, fără nume de site";

        if (u.obfuscatedIp) {
            v.add(Verdict.Level.SUSPICIOUS, 70, "Adresă IP ascunsă (scrisă în hexazecimal / octal / zecimal): de fapt este " + ip + ", adică " + where + ".");
        } else if (u.mappedIpv4 != null) {
            v.add(Verdict.Level.SUSPICIOUS, 65, "Adresă IPv6 care ascunde adresa IPv4 " + u.mappedIpv4 + ", adică " + where + ".");
        } else if ("public".equals(cls)) {
            v.add(Verdict.Level.SUSPICIOUS, 50, "Folosește o adresă " + (u.ipv6 ? "IPv6" : "IP") + " publică (" + ip + ") în locul unui nume de site.");
        } else if ("loopback".equals(cls) || "unspecified".equals(cls)) {
            v.add(Verdict.Level.SUSPICIOUS, 45, "Adresa (" + ip + ") duce la " + where + ". Un link primit nu are de ce să trimită aici.");
        } else {
            v.add(Verdict.Level.INFO, 30, "Adresa " + ip + " este " + where + ". Deschide-o doar dacă știi ce este.");
        }
    }

    /** Result of "Află destinația": every address on the way, where it stopped and why. */
    public static final class Resolution {
        public final List<String> hops = new ArrayList<String>();   // hops.get(0) = the link the user gave
        public String finalUrl;
        /** null when a real destination was found; otherwise a Romanian sentence explaining why not. */
        public String problem;
        public boolean reachedLimit;
    }

    static final int MAX_HOPS = 6;
    private static final String RESOLVER_UA = "Kira-LinkCheck (Android; +https://github.com/BIV9925/Kira)";

    /**
     * "Află destinația": only after the user taps the button. Asks ONLY link-shortening services where the link
     * points (redirects not followed automatically), hop by hop while the next address is also a shortener,
     * at most {@link #MAX_HOPS} hops, never twice the same address. The final website is never contacted:
     * Kira analyses its address locally (and with Safe Browsing prefixes if the user turned that on).
     * 2.1.6: before, a service that answered without a redirect made Kira silently repeat the first analysis.
     */
    public Resolution resolveRedirects(String url) {
        Resolution r = new Resolution();
        String current = url.trim().matches("(?i)^https?://.*") ? url.trim() : "https://" + url.trim();
        r.hops.add(current);
        Set<String> seen = new HashSet<String>();
        for (int hop = 0; ; hop++) {
            ParsedUrl u = ParsedUrl.parse(current);
            if (u == null) { r.problem = "Adresa primită nu este validă: " + abbreviate(current, 80) + "."; break; }
            if (!isShortener(u.host)) break;                          // reached a real site: do not contact it
            if (hop >= MAX_HOPS) { r.reachedLimit = true; r.problem = "Linkul trece prin prea multe servicii de scurtare (peste " + MAX_HOPS + "), semn de ascundere intenționată. Kira s-a oprit aici."; break; }
            if (!seen.add(current.toLowerCase(Locale.ROOT))) { r.problem = "Linkul se învârte în cerc (redirecționare în buclă)."; break; }
            String next;
            try { next = askShortener(current); }
            catch (java.net.UnknownHostException e) { r.problem = "Serviciul " + u.host + " nu a putut fi găsit (fără internet sau DNS blocat, de ex. de VPN)."; break; }
            catch (java.net.SocketTimeoutException e) { r.problem = "Serviciul " + u.host + " nu a răspuns la timp."; break; }
            catch (Exception e) { r.problem = "Nu am putut întreba serviciul " + u.host + " (" + TolerantInputStream.describe(e) + ")."; break; }
            if (next == null || next.startsWith("!")) {
                String code = next == null ? "" : next.substring(1);
                r.problem = "Serviciul " + u.host + " nu a dat nicio destinație" + (code.isEmpty() ? "" : " (răspuns HTTP " + code + ")")
                    + ". Linkul poate fi inexistent, expirat, șters pentru abuz, sau ascuns în spatele unei pagini de avertizare. "
                    + "Kira NU a putut vedea unde duce, deci nu îl considera sigur.";
                break;
            }
            current = next;
            r.hops.add(current);
        }
        r.finalUrl = current;
        return r;
    }

    /** One question to a shortener. Returns the next address, or "!code" when it gave none. */
    private String askShortener(String current) throws Exception {
        String loc = null; int code;
        java.net.HttpURLConnection c = open(current, "HEAD");
        try { code = c.getResponseCode(); loc = c.getHeaderField("Location"); } finally { c.disconnect(); }
        if (code >= 300 && code < 400 && loc != null) return absolute(current, loc);
        // some services refuse HEAD or answer with a small HTML page ("meta refresh" / script) instead of a redirect
        c = open(current, "GET");
        try {
            code = c.getResponseCode();
            loc = c.getHeaderField("Location");
            if (code >= 300 && code < 400 && loc != null) return absolute(current, loc);
            if (code == 200) {
                java.io.InputStream in = c.getInputStream();
                byte[] buf = new byte[32 * 1024]; int got = 0, n;
                while (got < buf.length && (n = in.read(buf, got, buf.length - got)) > 0) got += n;
                String html = new String(buf, 0, got, StandardCharsets.ISO_8859_1);
                String found = findHtmlRedirect(html);
                if (found != null) return absolute(current, found);
            }
        } finally { c.disconnect(); }
        return "!" + code;
    }

    private static java.net.HttpURLConnection open(String url, String method) throws Exception {
        // Kira never talks unencrypted HTTP (network_security_config.xml): an http:// short link is asked over https://
        // (every known shortener answers there too). Only the request changes; the address shown stays as written.
        url = httpsForRequest(url);
        java.net.HttpURLConnection c = NetLog.open(url, "Află destinația unui link scurt (pas cu pas)", "doar adresa linkului, ca un browser");
        c.setInstanceFollowRedirects(false);
        c.setRequestMethod(method);
        c.setConnectTimeout(6000); c.setReadTimeout(6000);
        c.setUseCaches(false);
        // not a browser: shorteners then answer with a plain redirect instead of a page with scripts
        c.setRequestProperty("User-Agent", RESOLVER_UA);
        c.setRequestProperty("Accept", "text/html;q=0.5, */*;q=0.1");
        return c;
    }

    /** http://… → https://…, anything else unchanged. */
    static String httpsForRequest(String url) {
        return url != null && url.regionMatches(true, 0, "http://", 0, 7) ? "https://" + url.substring(7) : url;
    }

    private static String absolute(String base, String loc) throws Exception {
        return new java.net.URL(new java.net.URL(base), loc.trim()).toString();
    }

    private static final Pattern META_REFRESH = Pattern.compile("(?is)<meta[^>]+http-equiv\\s*=\\s*[\"']?refresh[^>]*content\\s*=\\s*[\"']?\\s*\\d*\\s*;?\\s*url\\s*=\\s*['\"]?([^\"'>\\s]+)");
    private static final Pattern META_REFRESH2 = Pattern.compile("(?is)<meta[^>]+content\\s*=\\s*[\"']?\\s*\\d*\\s*;\\s*url\\s*=\\s*['\"]?([^\"'>\\s]+)[^>]*http-equiv\\s*=\\s*[\"']?refresh");
    private static final Pattern JS_LOCATION = Pattern.compile("(?is)(?:window\\.|document\\.|top\\.)?location(?:\\.href)?\\s*(?:=|\\.replace\\(|\\.assign\\()\\s*[\"']((?:https?:)?//[^\"']+)[\"']");
    private static final Pattern CANONICAL = Pattern.compile("(?is)<(?:link[^>]+rel\\s*=\\s*[\"']?canonical[^>]*href|a[^>]+id\\s*=\\s*[\"']?(?:redirect|continue|link)[^>]*href)\\s*=\\s*[\"']((?:https?:)?//[^\"']+)[\"']");

    /** Finds the destination in a shortener's HTML answer (meta refresh, location script, canonical link). Never runs scripts. */
    static String findHtmlRedirect(String html) {
        if (html == null) return null;
        for (Pattern p : new Pattern[]{META_REFRESH, META_REFRESH2, JS_LOCATION, CANONICAL}) {
            Matcher m = p.matcher(html);
            if (m.find()) {
                String u = m.group(1).replace("&amp;", "&").replace("\\/", "/").trim();
                if (!u.isEmpty()) return u.startsWith("//") ? "https:" + u : u;
            }
        }
        return null;
    }

    /**
     * Builds the result shown after "Află destinația": the whole chain, the initial and the final domain,
     * every intermediate address checked locally, and a clear message when no destination was found
     * (instead of repeating the first analysis).
     */
    public Verdict analyzeResolution(String original, Resolution r, boolean allowOnline) {
        if (r.hops.size() < 2) {
            Verdict v = new Verdict();
            v.combinedScore = true;
            v.target = original;
            ParsedUrl p0 = ParsedUrl.parse(original);
            v.detail = p0 == null ? "" : p0.host;
            v.add(Verdict.Level.INFO, 30, r.problem != null ? r.problem : "Serviciul nu a dat nicio destinație.");
            v.reasons.add("Destinația a rămas necunoscută. Nu deschide linkul dacă nu știi sigur de la cine vine.");
            v.certainty = "destinație necunoscută";
            return v;
        }
        Verdict v = analyze(r.finalUrl, allowOnline);
        v.target = r.finalUrl;
        StringBuilder chain = new StringBuilder();
        for (int i = 0; i < r.hops.size(); i++) {
            ParsedUrl p = ParsedUrl.parse(r.hops.get(i));
            if (i > 0) chain.append("  →  ");
            chain.append(p == null ? abbreviate(r.hops.get(i), 40) : p.host);
        }
        // every intermediate address is checked too: a dangerous hop makes the whole link dangerous
        for (int i = 1; i < r.hops.size() - 1; i++) {
            Verdict h = analyze(r.hops.get(i), false);
            if (h.isThreat()) {
                v.add(h.level, Math.max(50, h.riskScore), "Pasul " + (i + 1) + " din lanț (" + h.detail + ") este suspect: " + stripLabel(h.reasons.isEmpty() ? "" : h.reasons.get(0)));
                v.sources.addAll(h.sources);
            }
        }
        ParsedUrl first = ParsedUrl.parse(original), last = ParsedUrl.parse(r.finalUrl);
        String firstHost = first == null ? original : first.host, lastHost = last == null ? r.finalUrl : last.host;
        if (r.hops.size() > 3) v.add(Verdict.Level.INFO, 15, "Linkul trece prin " + (r.hops.size() - 1) + " redirecționări, mai mult decât e normal.");
        if (r.problem != null) v.add(Verdict.Level.INFO, 20, r.problem);
        v.reasons.add("Lanțul de redirecționare: " + chain + ".");
        v.reasons.add("Domeniul inițial: " + firstHost + "  ·  domeniul final: " + lastHost + ". Site-ul final nu a fost deschis, doar adresa lui a fost analizată.");
        if (v.level == Verdict.Level.INFO && v.riskScore >= 50) v.level = Verdict.Level.SUSPICIOUS;
        v.shortened = false;
        return v;
    }

    /** Kept for older callers: only the final address. */
    public String resolveShortLink(String url) { return resolveRedirects(url).finalUrl; }

    static String hostOf(String urlOrHost) {
        ParsedUrl p = ParsedUrl.parse(urlOrHost);
        return p == null ? String.valueOf(urlOrHost) : p.host;
    }

    public boolean isShortener(String host) { return host != null && matchesSet(host, shorteners) && !matchesSet(host, trusted); }

    // =================================================================== helpers

    private boolean isTrusted(String host) {
        if (host == null) return false;
        String h = host.toLowerCase(Locale.ROOT);
        return matchesSet(h, trusted) || BRAND_TLDS.contains(h.substring(h.lastIndexOf('.') + 1)) || ownCountrySite(registrable(h));
    }

    /** Brand names of 5+ letters glued to other words, e.g. "paypalsecure", "revolutverify". */
    private static String brandInside(String label) {
        for (String b : BRANDS.keySet()) if (b.length() >= 5 && label.contains(b) && !label.equals(b) && !ORDINARY.matcher(label).find()) return b;
        return null;
    }

    /** Ordinary words that contain a brand ("orangerie", "pineapple"). */
    private static final Pattern ORDINARY = Pattern.compile("[a-z]icloud|icloudn|pineapple|applebee|orangery|orangerie|snapple|appleton|grapple|applegate|applewood|orangetheory|orangecounty|vodafonezig");

    /** Ordinary words and well-known sites one or two letters away from a brand: "mail" is not a fake "gmail". */
    private static final Set<String> NOT_IMITATION = set(
        "aicloud", "alex", "alte", "altei", "altem", "alten", "alter", "altes", "amazone", "amazons", "ample", "anac", "anak", "anal", "anas", "apele", "appie", "apples",
        "appli", "apply", "argus", "armazon", "atex", "balance", "banane", "bance", "behance", "bianche", "binaire", "binare", "binarie", "bookface", "byzance", "cargas",
        "cargos", "cargue", "cartus", "casebook", "cedex", "chimebank", "cloud", "clouds", "coinage", "comeback", "commbank", "dcloud", "docusend", "ecloud", "email", "emails",
        "evolut", "fede", "feder", "fedez", "finance", "finances", "frange", "gail", "gameday", "garant", "garante", "garantia", "garantie", "garantii", "garantir", "garantis",
        "garantit", "georgescu", "ghidul", "globe", "globo", "glove", "grail", "grange", "hicloud", "hinted", "homebase", "homeland", "hometalk", "hotmarket", "hotmart",
        "hydroelectric", "idroelettrica", "ifionline", "imcloud", "instalaram", "instaurar", "instaurat", "integram", "jcloud", "kmail", "linked", "linken", "linkin", "macbook",
        "mail", "mapple", "mcloud", "metamail", "metasky", "metatask", "minted", "mycloud", "ocloud", "onelook", "onmicrosoft", "orage", "orang", "orangen", "oranges", "oranje",
        "osta", "outbook", "outlooks", "papal", "payday", "paypay", "pcloud", "ponta", "printed", "qcloud", "range", "ranges", "refinance", "revelat", "revocat", "revolt",
        "revolue", "revolute", "rozwiniete", "safeway", "savedby", "scloud", "shopify", "smartcmobile", "snaf", "softbank", "someday", "specify", "spotty", "tcloud", "telco",
        "telecom", "telekit", "telesat", "telesom", "telkom", "tinted", "tmail", "tremor", "tresor", "trevor", "tunes", "ucloud", "vcloud", "vented", "vintage", "vinte",
        "vmail", "wcloud", "weltbank", "whatap", "xcloud", "xmail");

    /**
     * @param registered the word is in the registered name; in a subdomain ("mail.", "finance.", "cloud.") administrators use ordinary
     *                   words, so there only a clear disguise counts (digits for letters, or one letter in a long name).
     */
    private static String lookalike(String token, boolean registered) {
        if (NOT_IMITATION.contains(token)) return null;
        String norm = normalizeDigits(token);
        for (String b : BRANDS.keySet()) {
            if (b.length() < 4 || b.equals("posta") || !token.matches(".*[a-z].*[a-z].*[a-z].*")) continue;
            if (norm.equals(b)) return b;
            int d = distance(token, b);
            if (b.length() == 4) { if (registered && d == 1 && token.length() == 4 && twin(token, b)) return b; continue; }
            if (d == 1 && (registered || b.length() >= 7)) return b;
            if (registered && b.length() >= 7 && d == 2 && !b.endsWith("bank") && token.charAt(0) == b.charAt(0) && token.charAt(token.length() - 1) == b.charAt(b.length() - 1)) return b;
            if (b.length() >= 6 && !norm.equals(token) && !NOT_IMITATION.contains(norm) && distance(norm, b) == 1) return b;
        }
        return null;
    }

    /** Same length, one letter replaced by one that looks alike ("emaq", "anat"). */
    private static boolean twin(String a, String b) {
        for (int i = 0; i < a.length(); i++) if (a.charAt(i) != b.charAt(i)) {
            String p = "" + a.charAt(i) + b.charAt(i);
            return "qg gq il li lj ij nm mn uv vu ce ec oc co tf ft hn nh".contains(p);
        }
        return false;
    }

    private static String normalizeDigits(String s) {
        return s.replace('0', 'o').replace('1', 'l').replace('3', 'e').replace('4', 'a').replace('5', 's').replace('7', 't')
            .replace('8', 'b').replace("rn", "m").replace("vv", "w");
    }

    /** 2.9.0: the brand a page title speaks of ("FAN Courier - plata"), or null. Whole words only. */
    static String brandNamed(String title) {
        String[] w = java.text.Normalizer.normalize(title.toLowerCase(Locale.ROOT), java.text.Normalizer.Form.NFD).replaceAll("\\p{M}", "").split("[^a-z0-9]+");
        for (int len = 3; len >= 1; len--) for (int i = 0; i + len <= w.length; i++) {
            StringBuilder b = new StringBuilder();
            for (int j = i; j < i + len; j++) b.append(w[j]);
            if (b.length() >= 3 && BRANDS.containsKey(b.toString())) return b.toString();
        }
        return null;
    }

    static boolean belongsTo(String host, String brand) {
        String[] d = BRANDS.get(brand);
        if (d != null) for (String x : d) if (host.equals(x) || host.endsWith("." + x)) return true;
        return ownCountrySite(registrable(host)) && host.contains(brand);
    }

    private static String officialOf(String brand) { String[] d = BRANDS.get(brand); return d == null ? brand : d[0]; }

    static String skeleton(String unicode) {
        String n = Normalizer.normalize(unicode.toLowerCase(Locale.ROOT), Normalizer.Form.NFD).replaceAll("\\p{M}", "");
        StringBuilder b = new StringBuilder();
        for (char c : n.toCharArray()) { Character r = CONFUSABLE.get(c); b.append(r == null ? c : r); }
        return b.toString();
    }

    private static boolean latinOnly(String host) {
        for (int i = 0; i < host.length(); i++) {
            Character.UnicodeScript s = Character.UnicodeScript.of(host.codePointAt(i));
            if (s != Character.UnicodeScript.LATIN && s != Character.UnicodeScript.COMMON) return false;
        }
        return true;
    }

    private static boolean mixedScripts(String host) {
        for (String label : host.split("\\.")) {
            boolean latin = false, other = false;
            for (int i = 0; i < label.length(); i++) {
                Character.UnicodeScript s = Character.UnicodeScript.of(label.codePointAt(i));
                if (s == Character.UnicodeScript.LATIN) latin = true;
                else if (s != Character.UnicodeScript.COMMON && s != Character.UnicodeScript.INHERITED) other = true;
            }
            if (latin && other) return true;
        }
        return false;
    }

    private static List<String> tokens(String s) {
        List<String> out = new ArrayList<String>();
        for (String t : s.toLowerCase(Locale.ROOT).split("[^a-z0-9\\u00a1-\\uffff]+")) if (!t.isEmpty()) out.add(t);
        return out;
    }

    private static List<String> credentialWords(String s) {
        List<String> out = new ArrayList<String>();
        Set<String> toks = new HashSet<String>(tokens(s));
        String low = s.toLowerCase(Locale.ROOT);
        for (String w : CREDENTIAL_WORDS) if (w.length() <= 4 ? toks.contains(w) : low.contains(w)) out.add(w);
        return out;
    }

    static String registrable(String host) {
        if (host.matches("[0-9.]+") || host.contains(":")) return host;
        String[] p = host.split("\\.");
        if (p.length <= 2) return host;
        for (int n = Math.min(3, p.length - 1); n >= 2; n--) {
            if (isSuffix(joinFrom(p, p.length - n))) return joinFrom(p, p.length - n - 1);
        }
        return joinFrom(p, p.length - 2);
    }

    /** "com.tw", "co.id": in most countries names are registered under these. */
    private static boolean isSuffix(String s) { return MULTI_SUFFIX.contains(s) || FREE_HOSTING.contains(s) || s.matches("(?:com|co|net|org|gov|edu|ac)\\.[a-z]{2}") && !s.equals("co.ro") && !s.equals("gov.ro") && !s.equals("edu.ro"); }

    private static String suffixOf(String host) {
        String[] p = host.split("\\.");
        for (int n = Math.min(3, p.length - 1); n >= 2; n--) {
            String suffix = joinFrom(p, p.length - n);
            if (isSuffix(suffix)) return suffix;
        }
        return p[p.length - 1];
    }

    private static String joinFrom(String[] p, int from) {
        StringBuilder b = new StringBuilder();
        for (int i = Math.max(0, from); i < p.length; i++) { if (b.length() > 0) b.append('.'); b.append(p[i]); }
        return b.toString();
    }

    static int distance(String a, String b) {
        if (Math.abs(a.length() - b.length()) > 2) return 99;
        int[] prev = new int[b.length() + 1], cur = new int[b.length() + 1];
        for (int j = 0; j <= b.length(); j++) prev[j] = j;
        for (int i = 1; i <= a.length(); i++) {
            cur[0] = i;
            for (int j = 1; j <= b.length(); j++)
                cur[j] = Math.min(Math.min(cur[j - 1] + 1, prev[j] + 1), prev[j - 1] + (a.charAt(i - 1) == b.charAt(j - 1) ? 0 : 1));
            int[] t = prev; prev = cur; cur = t;
        }
        return prev[b.length()];
    }

    private static boolean matchesSet(String host, Set<String> set) {
        String h = host;
        while (true) {
            if (set.contains(h)) return true;
            int dot = h.indexOf('.');
            if (dot < 0) return false;
            h = h.substring(dot + 1);
        }
    }

    private static int countChar(String s, char c) { int n = 0; for (int i = 0; i < s.length(); i++) if (s.charAt(i) == c) n++; return n; }
    private static String abbreviate(String s, int n) { return s.length() <= n ? s : s.substring(0, n) + "…"; }
    private static Set<String> set(String... s) { return new HashSet<String>(Arrays.asList(s)); }
    private static String join(List<String> parts) {
        StringBuilder b = new StringBuilder();
        for (String s : parts) { if (b.length() > 0) b.append(", "); b.append(s); }
        return b.toString();
    }

    // =================================================================== URL parsing

    /** Parses a URL the way a browser does, exposing every trick used to disguise the real destination. */
    static final class ParsedUrl {
        String scheme = "", host = "", unicodeHost = "", userinfo, ipv4, normalized = "";
        String decodedPath = "", decodedQuery = "";
        boolean obfuscatedIp, ipv6, encodedHost, encodedPathLetters;
        boolean doubleEncoded, queryDoubleEncoded, unicodeEscaped, localName;
        /** public | private | loopback | linklocal | unspecified | reserved (documentation, test, multicast) */
        String ipClass;
        String mappedIpv4;   // IPv4 hidden inside an IPv6 address (::ffff:a.b.c.d, NAT64, IPv4-compatible)
        int port = -1;
        final List<String> nestedUrls = new ArrayList<String>();
        /** 2.1.6: text after '#' (decoded). Browsers never send it, but the page's script can read it and redirect. */
        String fragment = "";
        /** Where each nested URL was found: "param", "fragment", "path" or "base64" (same order as nestedUrls). */
        final List<String> nestedWhere = new ArrayList<String>();
        static final int MAX_NESTED = 5;

        private void addNested(String url, String where) {
            if (url == null || nestedUrls.size() >= MAX_NESTED) return;
            String low = url.toLowerCase(Locale.ROOT);
            if (low.startsWith("//")) url = "https:" + url;
            for (String n : nestedUrls) if (n.equalsIgnoreCase(url)) return;
            nestedUrls.add(url); nestedWhere.add(where);
        }

        /** Looks at key=value pairs (query or fragment) for a destination, also when it is base64-encoded. */
        private void scanPairs(String text, String where) {
            for (String pair : text.split("[&;]")) {
                int eq = pair.indexOf('=');
                if (eq <= 0) continue;
                String key = pct(pair.substring(0, eq)).toLowerCase(Locale.ROOT).replaceAll("^.*[/?]", "");
                String val = pctAll(pair.substring(eq + 1)).trim();
                String vl = val.toLowerCase(Locale.ROOT);
                boolean urlish = vl.startsWith("http://") || vl.startsWith("https://") || vl.startsWith("//") || vl.startsWith("www.")
                    || (REDIRECT_KEYS.contains(key) && vl.matches("^[a-z0-9.-]+\\.[a-z]{2,}(/.*)?$"));
                if (urlish) { addNested(val, where); continue; }
                if (val.startsWith("a1") && "u".equals(key) && host.endsWith("bing.com")) { String b = base64Url(val.substring(2)); if (b != null) { addNested(b, "base64"); continue; } }
                if (REDIRECT_KEYS.contains(key) || key.endsWith("url") || key.endsWith("uri") || "fragment".equals(where) || val.length() >= 24) {
                    String b = base64Url(pct(pair.substring(eq + 1), false).trim());
                    if (b != null) addNested(b, "base64");
                }
            }
        }

        /** A value like "aHR0cHM6Ly9ldmlsLmV4YW1wbGU=" that decodes to a web address, or null. */
        static String base64Url(String val) {
            if (val == null || val.length() < 12 || val.length() > 4000 || !val.matches("[A-Za-z0-9+/_-]+={0,2}")) return null;
            try {
                String norm = val.replace('-', '+').replace('_', '/');
                while (norm.length() % 4 != 0) norm += "=";
                String d = new String(java.util.Base64.getDecoder().decode(norm), StandardCharsets.UTF_8).trim();
                String dl = d.toLowerCase(Locale.ROOT);
                if ((dl.startsWith("http://") || dl.startsWith("https://")) && !d.matches(".*[\\x00-\\x1f].*")) return d;
                // 2.5.0: encoded several times, or a URL inside encoded JSON / parameters ({"u":"https://…"}, url=https%3A…)
                if (d.matches("[A-Za-z0-9+/_-]{12,}={0,2}")) return base64Url(d);
                String dd = pctAll(d);
                Matcher m = Pattern.compile("https?://[^\\s\"'<>{}|\\\\^`]+").matcher(dd);
                if (!dd.matches(".*[\\x00-\\x08].*") && m.find()) return m.group();
            } catch (Exception ignored) {}
            return null;
        }

        static ParsedUrl parse(String raw) {
            if (raw == null) return null;
            String s = raw.trim().replaceAll("[\\s\\u200b-\\u200f\\u202a-\\u202e\\u2060\\ufeff]", "");
            if (s.isEmpty()) return null;
            ParsedUrl u = new ParsedUrl();
            String low = s.toLowerCase(Locale.ROOT);
            if (low.startsWith("data:") || low.startsWith("javascript:")) {
                u.scheme = low.substring(0, low.indexOf(':')); u.host = u.scheme; u.unicodeHost = u.scheme; return u;
            }
            s = s.replace('\\', '/');
            int se = s.indexOf("://");
            if (se > 0 && s.substring(0, se).matches("(?i)[a-z][a-z0-9+.-]*")) { u.scheme = s.substring(0, se).toLowerCase(Locale.ROOT); s = s.substring(se + 3); }
            else { u.scheme = "https"; if (s.startsWith("//")) s = s.substring(2); }
            String frag = "";
            int hash = s.indexOf('#'); if (hash >= 0) { frag = s.substring(hash + 1); s = s.substring(0, hash); }
            int end = s.length();
            for (int i = 0; i < s.length(); i++) if ("/?".indexOf(s.charAt(i)) >= 0) { end = i; break; }
            String authority = s.substring(0, end), rest = s.substring(end);
            int at = authority.lastIndexOf('@');
            if (at >= 0) { u.userinfo = pct(authority.substring(0, at)); authority = authority.substring(at + 1); }
            String hostPart = authority;
            if (hostPart.startsWith("[")) {
                int rb = hostPart.indexOf(']');
                if (rb < 0) return null;
                String lit = hostPart.substring(1, rb);
                lit = lit.replaceAll("%.*$", "");   // zone id (fe80::1%25wlan0) is local only
                byte[] a6 = parseIpv6(lit);
                if (a6 == null) return null;
                u.ipv6 = true; u.host = lit.toLowerCase(Locale.ROOT);
                classifyIpv6(u, a6);
                if (rb + 1 < hostPart.length() && hostPart.charAt(rb + 1) == ':') u.port = parsePort(hostPart.substring(rb + 2));
            } else {
                int colon = hostPart.lastIndexOf(':');
                if (colon >= 0) { u.port = parsePort(hostPart.substring(colon + 1)); hostPart = hostPart.substring(0, colon); }
                if (hostPart.contains("%")) {
                    u.encodedHost = true;
                    if (pctDepth(hostPart) >= 2) u.doubleEncoded = true;
                    if (hasUnicodeEscape(hostPart)) u.unicodeEscaped = true;
                    hostPart = pctAll(hostPart);
                }
                hostPart = hostPart.toLowerCase(Locale.ROOT).replace('。', '.').replaceAll("^\\.+|\\.+$", "");
                if (hostPart.isEmpty()) return null;
                String ip = parseIpv4(hostPart);
                if (ip != null) {
                    u.ipv4 = ip; u.host = ip; u.obfuscatedIp = !hostPart.equals(ip);
                    u.ipClass = ipv4Class(ip);
                } else if (hostPart.equals("localhost") || hostPart.endsWith(".localhost") || hostPart.equals("localhost.localdomain")) {
                    u.localName = true; u.host = hostPart; u.ipClass = "loopback";
                } else {
                    try { u.host = IDN.toASCII(hostPart, IDN.ALLOW_UNASSIGNED).toLowerCase(Locale.ROOT); }
                    catch (Exception e) { u.host = hostPart; }
                    if (!u.host.contains(".")) return null;
                }
            }
            try { u.unicodeHost = IDN.toUnicode(u.host, IDN.ALLOW_UNASSIGNED).toLowerCase(Locale.ROOT); } catch (Exception e) { u.unicodeHost = u.host; }
            String path = rest, query = "";
            int q = rest.indexOf('?');
            if (q >= 0) { path = rest.substring(0, q); query = rest.substring(q + 1); }
            u.decodedPath = pctAll(path);
            u.decodedQuery = pctAll(query);
            if (pctDepth(path) >= 2) u.doubleEncoded = true;
            if (pctDepth(query) >= 2) u.queryDoubleEncoded = true;
            if (hasUnicodeEscape(path) || hasUnicodeEscape(query)) u.unicodeEscaped = true;
            String once = path.replaceAll("(?i)%25", "%");
            u.encodedPathLetters = once.matches("(?i).*%(4[1-9a-f]|5[0-9a]|6[1-9a-f]|7[0-9a]|3[0-9]|2[de]).*") || once.matches("(?i).*%u00[2-7][0-9a-f].*");
            u.normalized = u.scheme + "://" + (u.ipv6 ? "[" + u.host + "]" : u.host) + (u.port > 0 ? ":" + u.port : "") + (path.isEmpty() ? "/" : path) + (query.isEmpty() ? "" : "?" + query);
            u.scanPairs(query, "param");
            // 2.1.6: destinations glued to the path (example.com/out/https://other.site) and hidden after '#'
            String dp = u.decodedPath;
            int hp = dp.toLowerCase(Locale.ROOT).indexOf("http", 1);
            if (hp > 0 && dp.substring(hp).toLowerCase(Locale.ROOT).matches("^https?:/{1,2}[^/].*")) u.addNested(dp.substring(hp).replaceFirst("(?i)^(https?):/(?!/)", "$1://"), "path");
            if (u.host.startsWith("www.google.") && dp.matches("/amp/(s/)?[a-z0-9-]+(\\.[a-z0-9-]+)+(/.*)?")) u.addNested("https://" + dp.replaceFirst("^/amp/(s/)?", ""), "path");
            if (u.host.endsWith(".translate.goog")) u.addNested("https://" + u.host.substring(0, u.host.length() - 15).replace("--", "\u0000").replace('-', '.').replace('\u0000', '-') + path, "path");
            if (!frag.isEmpty()) {
                u.fragment = pctAll(frag);
                String fl = u.fragment.toLowerCase(Locale.ROOT);
                if (fl.startsWith("http://") || fl.startsWith("https://") || fl.startsWith("//")) u.addNested(u.fragment, "fragment");
                else {
                    int fq = u.fragment.indexOf('?');
                    u.scanPairs(fq >= 0 ? frag.substring(Math.min(frag.length(), frag.indexOf('?') + 1)) : frag, "fragment");
                    int fh = fl.indexOf("http");
                    if (u.nestedUrls.isEmpty() && fh >= 0 && fl.substring(fh).matches("^https?://.+")) u.addNested(u.fragment.substring(fh), "fragment");
                }
            }
            return u;
        }

        private static int parsePort(String s) { try { return Integer.parseInt(s); } catch (Exception e) { return -1; } }

        /** inet_aton rules: 1-4 parts, each decimal, 0x-hex or 0-octal; the last part fills the remaining bytes. */
        static String parseIpv4(String h) {
            if (!h.matches("(?i)^[0-9a-fx.]+$") || !h.matches("^[0-9].*")) return null;
            String[] parts = h.split("\\.", -1);
            if (parts.length > 4) return null;
            long[] v = new long[parts.length];
            for (int i = 0; i < parts.length; i++) {
                String p = parts[i].toLowerCase(Locale.ROOT);
                if (p.isEmpty()) return null;
                try {
                    if (p.startsWith("0x")) v[i] = p.length() == 2 ? 0 : Long.parseLong(p.substring(2), 16);
                    else if (p.length() > 1 && p.startsWith("0")) v[i] = Long.parseLong(p.substring(1), 8);
                    else v[i] = Long.parseLong(p);
                } catch (Exception e) { return null; }
            }
            long ip = 0;
            for (int i = 0; i < parts.length - 1; i++) { if (v[i] > 255) return null; ip = (ip << 8) | v[i]; }
            int restBytes = 5 - parts.length;
            long last = v[parts.length - 1];
            if (last >= (1L << (8 * restBytes))) return null;
            ip = (ip << (8 * restBytes)) | last;
            return ((ip >> 24) & 255) + "." + ((ip >> 16) & 255) + "." + ((ip >> 8) & 255) + "." + (ip & 255);
        }

        static String pct(String s) { return pct(s, true); }

        static String pct(String s, boolean plusIsSpace) {
            if (s.indexOf('%') < 0 && (!plusIsSpace || s.indexOf('+') < 0)) return s;
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            byte[] b = s.getBytes(StandardCharsets.UTF_8);
            for (int i = 0; i < b.length; i++) {
                if (b[i] == '%' && i + 5 < b.length && (b[i + 1] == 'u' || b[i + 1] == 'U')
                    && hex(b[i + 2]) >= 0 && hex(b[i + 3]) >= 0 && hex(b[i + 4]) >= 0 && hex(b[i + 5]) >= 0) {
                    char ch = (char) ((hex(b[i + 2]) << 12) | (hex(b[i + 3]) << 8) | (hex(b[i + 4]) << 4) | hex(b[i + 5]));
                    byte[] enc = String.valueOf(ch).getBytes(StandardCharsets.UTF_8);
                    out.write(enc, 0, enc.length); i += 5;
                }
                else if (b[i] == '%' && i + 2 < b.length && hex(b[i + 1]) >= 0 && hex(b[i + 2]) >= 0) { out.write(hex(b[i + 1]) * 16 + hex(b[i + 2])); i += 2; }
                else if (b[i] == '+' && plusIsSpace) out.write(' ');
                else out.write(b[i]);
            }
            return new String(out.toByteArray(), StandardCharsets.UTF_8);
        }

        /** How many decoding rounds a text needs before no %-escape is left (2+ = double encoding). '+' is ignored. */
        static int pctDepth(String s) {
            int n = 0;
            for (int i = 0; i < 6; i++) {
                if (s.indexOf('%') < 0) break;
                String d = pct(s, false);
                if (d.equals(s)) break;
                n++; s = d;
            }
            return n;
        }

        static boolean hasUnicodeEscape(String s) {
            String low = s.toLowerCase(Locale.ROOT);
            return low.matches("(?s).*%(25)*u[0-9a-f]{4}.*");
        }

        static String ipv4Class(String ip) {
            String[] p = ip.split("\\.");
            int a = Integer.parseInt(p[0]), b = Integer.parseInt(p[1]), c = Integer.parseInt(p[2]);
            if (a == 127) return "loopback";
            if (a == 0) return "unspecified";
            if (a == 10 || (a == 172 && b >= 16 && b <= 31) || (a == 192 && b == 168) || (a == 100 && b >= 64 && b <= 127)) return "private";
            if (a == 169 && b == 254) return "linklocal";
            if ((a == 192 && b == 0 && c == 2) || (a == 198 && b == 51 && c == 100) || (a == 203 && b == 0 && c == 113)
                || (a == 198 && (b == 18 || b == 19)) || (a == 192 && b == 0 && c == 0) || a >= 224) return "reserved";
            return "public";
        }

        /** RFC 4291 text form (with "::" and an optional trailing dotted IPv4) to 16 bytes, or null. */
        static byte[] parseIpv6(String s) {
            if (s == null || s.isEmpty() || !s.matches("(?i)[0-9a-f:.]+")) return null;
            int[] g = new int[8];
            String head = s, tail = "";
            int dc = s.indexOf("::");
            if (dc >= 0) { if (s.indexOf("::", dc + 1) >= 0) return null; head = s.substring(0, dc); tail = s.substring(dc + 2); }
            List<Integer> h = groups6(head), t = groups6(tail);
            if (h == null || t == null) return null;
            int total = h.size() + t.size();
            if (dc < 0 ? total != 8 : total > 7) return null;
            for (int i = 0; i < h.size(); i++) g[i] = h.get(i);
            for (int i = 0; i < t.size(); i++) g[8 - t.size() + i] = t.get(i);
            byte[] out = new byte[16];
            for (int i = 0; i < 8; i++) { out[2 * i] = (byte) (g[i] >> 8); out[2 * i + 1] = (byte) g[i]; }
            return out;
        }

        private static List<Integer> groups6(String s) {
            List<Integer> out = new ArrayList<Integer>();
            if (s.isEmpty()) return out;
            String[] parts = s.split(":", -1);
            for (int i = 0; i < parts.length; i++) {
                String x = parts[i];
                if (i == parts.length - 1 && x.contains(".")) {
                    if (!x.matches("\\d{1,3}(\\.\\d{1,3}){3}")) return null;
                    String[] o = x.split("\\.");
                    int[] v = new int[4];
                    for (int k = 0; k < 4; k++) { v[k] = Integer.parseInt(o[k]); if (v[k] > 255) return null; }
                    out.add((v[0] << 8) | v[1]); out.add((v[2] << 8) | v[3]);
                } else {
                    if (x.isEmpty() || x.length() > 4 || !x.matches("(?i)[0-9a-f]+")) return null;
                    out.add(Integer.parseInt(x, 16));
                }
            }
            return out;
        }

        static void classifyIpv6(ParsedUrl u, byte[] a) {
            boolean zero10 = true;
            for (int i = 0; i < 10; i++) if (a[i] != 0) zero10 = false;
            boolean allZero = zero10 && a[10] == 0 && a[11] == 0 && a[12] == 0 && a[13] == 0 && a[14] == 0 && a[15] == 0;
            String v4 = (a[12] & 255) + "." + (a[13] & 255) + "." + (a[14] & 255) + "." + (a[15] & 255);
            boolean nat64 = (a[0] & 255) == 0x00 && (a[1] & 255) == 0x64 && (a[2] & 255) == 0xff && (a[3] & 255) == 0x9b;
            for (int i = 4; i < 12 && nat64; i++) if (a[i] != 0) nat64 = false;
            if (allZero) { u.ipClass = "unspecified"; return; }
            if (zero10 && a[10] == 0 && a[11] == 0 && a[12] == 0 && a[13] == 0 && a[14] == 0 && a[15] == 1) { u.ipClass = "loopback"; return; }
            if ((zero10 && (a[10] & 255) == 0xff && (a[11] & 255) == 0xff) || (zero10 && a[10] == 0 && a[11] == 0) || nat64) {
                u.mappedIpv4 = v4; u.ipClass = ipv4Class(v4); return;
            }
            int b0 = a[0] & 255, b1 = a[1] & 255;
            if (b0 == 0xfe && (b1 & 0xc0) == 0x80) u.ipClass = "linklocal";
            else if ((b0 & 0xfe) == 0xfc) u.ipClass = "private";
            else if (b0 == 0x20 && b1 == 0x01 && (a[2] & 255) == 0x0d && (a[3] & 255) == 0xb8) u.ipClass = "reserved";
            else if (b0 == 0xff) u.ipClass = "reserved";
            else u.ipClass = "public";
        }

        static String pctAll(String s) {
            for (int i = 0; i < 6; i++) { String d = pct(s); if (d.equals(s)) break; s = d; }
            return s;
        }

        private static int hex(byte c) {
            if (c >= '0' && c <= '9') return c - '0';
            if (c >= 'a' && c <= 'f') return c - 'a' + 10;
            if (c >= 'A' && c <= 'F') return c - 'A' + 10;
            return -1;
        }
    }
}
