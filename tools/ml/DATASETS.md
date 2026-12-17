# Date folosite pentru modelul AI offline al Kira

Modelul (`app/src/main/assets/ml/kira_text.bin`, 4 MB) conține **doar ponderi numerice** învățate, nu textele mesajelor.
Nicio colecție de mai jos nu este inclusă în aplicație sau în depozit; `fetch_data.sh` le descarcă doar pentru re-antrenare.

| Colecție | Ce conține | Licență | Folosită pentru |
|---|---|---|---|
| **Smishing Dataset IMC'25** – Agarwal, Papasavva, Suarez-Tangil, Vasek, „Fishing for Smishing”, ACM IMC 2025 (github.com/reportsmishing/Smishing-Dataset-IMC25) | ~33.000 SMS-uri de phishing reale, raportate de oameni, în 30+ limbi, cu traducere în engleză | CC BY 4.0 | fraudă (engleză + traduceri, plus cele câteva în română) |
| **SMS Spam Collection v.1** – Almeida, Gómez Hidalgo, Yamakami (2011), UCI | 5.574 SMS-uri (747 spam, 4.827 normale) | CC BY 4.0 | spam + mesaje normale în engleză |
| **scam-detector-ro** – Five Guys team (github.com/frodo233/scam-detector-ro) | ~35.000 mesaje în română (SMS, WhatsApp, e-mail, chat), fraude și mesaje reale de la bănci, curieri, familie | MIT | fraudă + normal, română |
| **Open Fraud Intelligence** – Open Fraud Intelligence Community (github.com/Ciprian-LocalPulse/open-fraud-intelligence) | exemple de mesaje pentru tipare de fraudă din România | CC0 1.0 (datasets/) | doar test |
| **Enron-Spam** – Metsis, Androutsopoulos, Paliouras (2006), versiunea CSV din github.com/MWiechmann/enron_spam_data | e-mailuri reale de firmă (Enron, făcute publice de FERC) + spam | corpus de cercetare, fără licență explicită (scripturile depozitului: GPL-3.0) | e-mailuri normale + spam, engleză |
| **CLAIR Fraudulent E-mail Corpus** – Radev (2008), copia din github.com/Anthonyive/DSCI-550-Assignment-1 | ~4.000 e-mailuri „nigeriene” / taxă în avans | corpus de cercetare, fără licență explicită | fraudă cu taxă în avans, engleză |
| **Mesaje scrise pentru Kira** (`extra_data.py`) | mesaje normale (coduri, curieri, bănci) și fraude în engleză/română; ~100 mesaje scrise de mână doar pentru test | aceeași licență ca Kira | antrenare + test |

## De ce sunt incluse Enron-Spam și CLAIR
Fără e-mailurile normale din Enron, modelul ar fi semnalat ca „Suspect” **31% din e-mailurile normale în engleză** (măsurat:
varianta „doar licențe deschise” dă 31,3% alarme false, cea completă 0,3%). Ambele sunt colecții publice folosite în mii de
lucrări de cercetare; aplicația nu conține niciun text din ele.
Dacă vrei un model doar din date cu licență deschisă explicită: `KIRA_ML_STRICT=1` la `prepare.py` (vezi README.md).
