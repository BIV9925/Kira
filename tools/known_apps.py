#!/usr/bin/env python3
"""Builds app/src/main/assets/lists/known_apps.txt: real apps that scammers imitate, with the certificate of their maker.

The certificates are NOT typed by hand. Each company publishes, on its own web site, the package name and SHA-256
certificate of its Android app (https://SITE/.well-known/assetlinks.json, "Digital Asset Links"). This script reads those
statements through Google's public Digital Asset Links service, so an entry always comes from the company itself.
A line whose site publishes nothing has "?" instead of a certificate: Kira then knows only the package name.

  python3 tools/known_apps.py            # rebuild the list (needs internet; old certificates are kept if a site fails)
"""
import concurrent.futures, datetime, json, urllib.parse, urllib.request
from pathlib import Path

OUT = Path(__file__).resolve().parents[1] / 'app/src/main/assets/lists/known_apps.txt'
API = 'https://digitalassetlinks.googleapis.com/v1/statements:list?source.web.site=https://%s&relation=delegate_permission/common.%s'

# package | names shown under the icon (comma separated; "~" = common word, weaker sign) | kind | site that vouches for it
APPS = '''
ro.bcr.georgego|George Romania,George BCR,BCR George,BCR,~George|bank|www.bcr.ro
ro.btrl.pay|BT Pay,Banca Transilvania|bank|-
ro.btrl.forb|BT Go|bank|goapp.bancatransilvania.ro
ro.ing.mobile.banking.android.activity|ING Home'Bank,ING HomeBank,ING Romania,ING Bank|bank|ing.ro
ro.brd.udp.prd|YOU BRD,BRD,BRD Mobile|bank|you.brd.ro
ro.raiffeisen.smartmobile|Raiffeisen Smart Mobile,Smart Mobile,Raiffeisen Bank,Raiffeisen|bank|-
hr.asseco.android.jimba.cecro|CEC Bank Mobile Banking,CEC Bank,CEC app|bank|-
hr.asseco.android.jimba.mUCI.ro|UniCredit Mobile Banking,Mobile Banking UniCredit,UniCredit,UniCredit Bank|bank|www.unicredit.ro
com.garantibank.cepsubesiro|Garanti BBVA Romania,Garanti BBVA Mobile,Garanti BBVA|bank|www.garantibbva.ro
ro.digibank.app|Salt Bank|bank|salt.bank
com.revolut.revolut|Revolut|bank|www.revolut.com
com.revolut.business|Revolut Business|bank|www.revolut.com
com.revolut.junior|Revolut Kids & Teens,Revolut <18|bank|www.revolut.com
com.revolut.invest|Revolut Invest|bank|www.revolut.com
com.revolut.revolutx|Revolut X|bank|www.revolut.com
com.transferwise.android|TransferWise,~Wise|bank|wise.com
de.number26.android|N26|bank|app.n26.com
com.monese.monese.live|Monese|bank|www.monese.com
com.paypal.android.p2pmobile|PayPal|bank|www.paypal.com
com.myklarnamobile|Klarna|bank|app.klarna.com
com.moneybookers.skrillpayments|Skrill|bank|account.skrill.com
com.google.android.apps.walletnfcrel|Google Wallet,Google Pay|bank|pay.google.com
com.binance.dev|Binance|crypto|www.binance.com
com.coinbase.android|Coinbase|crypto|www.coinbase.com
com.kraken.trade|Kraken Pro|crypto|www.kraken.com
com.kraken.invest.app|~Kraken|crypto|www.kraken.com
com.bybit.app|Bybit|crypto|www.bybit.com
com.okinc.okex.gp|OKX|crypto|www.okx.com
co.mona.android|Crypto.com|crypto|crypto.com
io.metamask|MetaMask|crypto|metamask.io
com.wallet.crypto.trustapp|Trust Wallet|crypto|trustwallet.com
app.phantom|~Phantom|crypto|phantom.com
com.etoro.openbook|eToro|crypto|www.etoro.com
com.avuscapital.trading212|Trading 212|crypto|www.trading212.com
com.btcapitalpartners.bttrade|BT Trade|crypto|www.bt-trade.ro
com.whatsapp|WhatsApp,WhatsApp Messenger|chat|www.whatsapp.com
com.whatsapp.w4b|WhatsApp Business,WA Business|chat|www.whatsapp.com
org.telegram.messenger|Telegram|chat|telegram.org
org.telegram.messenger.web|Telegram|chat|telegram.org
org.thunderdog.challegram|Telegram X|chat|telegram.org
org.thoughtcrime.securesms|~Signal|chat|signal.me
com.viber.voip|Viber,Rakuten Viber|chat|invite.viber.com
com.facebook.orca|Facebook Messenger,~Messenger|chat|www.messenger.com
com.discord|Discord|chat|discord.com
ch.threema.app|Threema|chat|threema.id
com.facebook.katana|Facebook|social|www.facebook.com
com.facebook.lite|Facebook Lite|social|www.facebook.com
com.instagram.android|Instagram|social|www.instagram.com
com.instagram.lite|Instagram Lite|social|www.instagram.com
com.instagram.barcelona|~Threads|social|www.threads.net
com.zhiliaoapp.musically|TikTok|social|www.tiktok.com
com.zhiliaoapp.musically.go|TikTok Lite|social|www.tiktok.com
com.snapchat.android|Snapchat|social|www.snapchat.com
com.twitter.android|Twitter,~X|social|x.com
com.linkedin.android|LinkedIn|social|www.linkedin.com
com.pinterest|Pinterest|social|www.pinterest.com
com.reddit.frontpage|Reddit|social|www.reddit.com
ro.emag.android|eMAG,eMAG.ro|shop|www.emag.ro
com.fashiondays.android|Fashion Days|shop|www.fashiondays.ro
ro.altex.mobile|Altex|shop|altex.ro
ro.mercador|OLX,OLX.ro,OLX Romania|shop|www.olx.ro
ro.autovit|Autovit,Autovit.ro|shop|www.autovit.ro
fr.vinted|Vinted|shop|www.vinted.ro
com.einnovation.temu|Temu|shop|www.temu.com
com.zzkko|SHEIN|shop|api-shein.shein.com
com.alibaba.aliexpresshd|AliExpress|shop|www.aliexpress.com
com.amazon.mShop.android.shopping|Amazon Shopping,Amazon|shop|www.amazon.com
com.ebay.mobile|eBay|shop|www.ebay.com
trendyol.com|Trendyol|shop|www.trendyol.com
com.lidl.eci.lidlplus|Lidl Plus|shop|www.lidlplus.com
com.kaufland.Kaufland|Kaufland|shop|www.kaufland.de
com.glovo|Glovo|shop|glovoapp.com
ee.mtakso.client|~Bolt|shop|bolt.eu
com.bolt.deliveryclient|Bolt Food|shop|food.bolt.eu
com.ubercab|Uber|shop|m.uber.com
com.wolt.android|Wolt|shop|wolt.com
com.booking|Booking.com|shop|www.booking.com
com.airbnb.android|Airbnb|shop|www.airbnb.com
com.sameday.client.mobile|Sameday,Sameday easybox,easybox|courier|sameday.ro
ro.fancourier.mobile|FAN Courier|courier|www.fancourier.ro
com.cargus.cma|Cargus|courier|mycargus.cargus.ro
de.dhl.paket|DHL Paket,Post & DHL|courier|www.dhl.de
com.ups.mobile.android|UPS,UPS Mobile|courier|www.ups.com
com.fedex.ida.android|FedEx Mobile,FedEx|courier|www.fedex.com
cz.zasilkovna.app|Packeta|courier|www.packeta.com
com.orange.contultauorange|My Orange,Orange Romania|telecom|www.orange.ro
ro.orange.yoxo|YOXO|telecom|www.yoxo.ro
ro.eon.myline|E.ON Myline,Myline|telecom|www.eon.ro
ro.engie.agentia|MyENGIE,MyENGIE Romania|telecom|my.engie.ro
com.netflix.mediaclient|Netflix|media|www.netflix.com
com.spotify.music|Spotify|media|open.spotify.com
com.google.android.youtube|YouTube|media|www.youtube.com
com.google.android.gm|Gmail|google|mail.google.com
com.google.android.apps.maps|Google Maps|google|maps.google.com
com.google.android.apps.photos|Google Photos,Google Foto|google|photos.google.com
com.google.android.apps.docs|Google Drive|google|drive.google.com
com.android.vending|Google Play Store,Google Play,Play Store,Magazin Google Play,Magazin Play|google|play.google.com
com.google.android.gms|Google Play services,Servicii Google Play|google|www.google.com
com.microsoft.office.outlook|Microsoft Outlook,~Outlook|office|outlook.office.com
com.microsoft.teams|Microsoft Teams,~Teams|office|login.microsoftonline.com
com.azure.authenticator|Microsoft Authenticator|office|login.microsoftonline.com
us.zoom.videomeetings|Zoom,Zoom Workplace|office|zoom.us
com.x8bit.bitwarden|Bitwarden|security|bitwarden.com
com.onepassword.android|1Password|security|1password.com
ch.protonmail.android|Proton Mail|security|proton.me
ch.protonvpn.android|Proton VPN|security|proton.me
proton.android.pass|Proton Pass|security|proton.me
com.nordvpn.android|NordVPN|security|nordvpn.onelink.me
com.teamviewer.quicksupport.market|TeamViewer QuickSupport,QuickSupport|remote|get.teamviewer.com
com.teamviewer.host.market|TeamViewer Host|remote|get.teamviewer.com
com.kira.mobile|~Kira,Kira Antivirus|security|github.com/BIV9925/Kira
'''

# Kira itself: the certificate of the APKs published in github.com/BIV9925/Kira (since 2.1.6), printed by apksigner.
FIXED = {'com.kira.mobile': 'a8625b0a5ce75d948425e6a4d12110a5b38b14f025a07ac3a5bf5ee83bd390a2'}

HEAD = '''# Kira: real apps that are often imitated, with the SHA-256 certificate(s) of their maker.
# Generated by tools/known_apps.py on %s. Do not edit by hand: change the table in that script.
# Certificates: published by each company on its own site (Digital Asset Links, /.well-known/assetlinks.json).
# package|certificates ("?" = the site publishes none)|names ("~" = common word, weaker sign)|kind|site
'''


def ask(site):
    out = {}
    for rel in ('handle_all_urls', 'get_login_creds'):
        try:
            with urllib.request.urlopen(API % (urllib.parse.quote(site), rel), timeout=60) as r:
                for s in json.load(r).get('statements', []):
                    a = s.get('target', {}).get('androidApp')
                    if a: out.setdefault(a['packageName'], set()).add(a['certificate']['sha256Fingerprint'].replace(':', '').lower())
        except Exception:
            pass
    return out


def main():
    rows = [l.split('|') for l in APPS.strip().splitlines()]
    old = {}
    if OUT.exists():
        for l in OUT.read_text('utf-8').splitlines():
            if l and l[0] != '#': p = l.split('|'); old[p[0]] = p[1]
    sites = sorted({r[3] for r in rows if '/' not in r[3]} - {'-'})
    with concurrent.futures.ThreadPoolExecutor(8) as ex:
        found = dict(zip(sites, ex.map(ask, sites)))
    lines, missing = [], []
    for pkg, names, kind, site in rows:
        certs = FIXED.get(pkg) or ','.join(sorted(found.get(site, {}).get(pkg, ()))) or old.get(pkg, '?')
        if certs == '?': missing.append(pkg)
        lines.append('|'.join((pkg, certs, names, kind, site)))
    OUT.write_text(HEAD % datetime.date.today().isoformat() + '\n'.join(lines) + '\n', 'utf-8')
    print(len(lines), 'apps;', 'without certificate:', ', '.join(missing) or '-')


if __name__ == '__main__':
    main()
