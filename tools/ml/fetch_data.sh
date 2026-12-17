#!/usr/bin/env bash
# Downloads the public datasets used to train Kira's text model (NOT needed to build the app: the trained model is in
# app/src/main/assets/ml/). Only needed to re-train. Licences: see DATASETS.md.
set -euo pipefail
D="${KIRA_ML_DATA:-$HOME/kira-ml-data}"
mkdir -p "$D"; cd "$D"
clone() { [ -d "$2" ] || git clone -q --depth 1 "https://github.com/$1" "$2"; }
clone frodo233/scam-detector-ro scam-detector-ro                     # MIT, Romanian
clone reportsmishing/Smishing-Dataset-IMC25 smishing-imc25            # CC BY 4.0, real smishing reports
clone MWiechmann/enron_spam_data enron-spam                           # Enron-Spam (Metsis et al. 2006), research corpus
clone Ciprian-LocalPulse/open-fraud-intelligence ofi                  # CC0 (datasets/), Romanian fraud patterns
[ -f fraud419/fradulent_emails.txt ] || { mkdir -p fraud419; curl -sSfL -o fraud419/fradulent_emails.txt \
  https://raw.githubusercontent.com/Anthonyive/DSCI-550-Assignment-1/main/data/fradulent_emails.txt; }  # CLAIR fraudulent e-mail corpus (Radev 2008)
[ -f sms/sms.tsv ] || { mkdir -p sms; curl -sSfL -o sms/sms.tsv \
  https://raw.githubusercontent.com/justmarkham/pycon-2016-tutorial/master/data/sms.tsv; }  # SMS Spam Collection v.1, CC BY 4.0
[ -f enron-spam/enron_spam_data.csv ] || (cd enron-spam && unzip -oq enron_spam_data.zip)
echo "Date descărcate în $D"
