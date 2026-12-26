# Kira pe Google Play: pașii

1. **Cont de dezvoltator** la https://play.google.com/console (taxă unică, verificarea identității).
2. **Fă pachetul**, pe telefonul sau calculatorul unde ai cheia `~/chei/kira-release.jks`:
   ```bash
   KIRA_AAB=1 bash build-termux-debian.sh
   ```
   Rezultat: `build-output/Kira-3.0.3.aab`. Scriptul cere parola; cheia și parola nu ajung în depozit.
3. **Creează aplicația** în Play Console, apoi alege cheia **înainte de primul test**: la „Play App Signing” alege să folosești
   cheia ta existentă și urmează pașii din consolă (unealta PEPK). Așa, versiunea din Play are același certificat ca APK-urile
   de pe GitHub. Dacă lași Google să creeze altă cheie, cine are Kira de pe GitHub trebuie s-o dezinstaleze ca să treacă la Play.
4. **Fișa din magazin:** textele din [fisa-magazin.md](fisa-magazin.md), imaginile din `grafica/`.
5. **Declarațiile:** răspunsurile propuse în [declaratii.md](declaratii.md). Ai nevoie de videoclipuri scurte cu funcțiile.
6. **Test închis:** conturile personale create după 13 noiembrie 2023 au nevoie de cel puțin 12 testeri înscriși
   14 zile la rând, apoi ceri acces la producție. Testul intern nu se pune la socoteală.
7. **Producție.** Verificarea durează mai mult la aplicațiile cu „Acces la toate fișierele” și VPN.

La fiecare versiune nouă crește `versionCode` în `app/build.gradle`.

`grafica/icon-512.png` este mărită din iconița de 192 px. Dacă ai originalul mai mare, folosește-l pe acela.

## Actualizare pentru testeri
1. Fă `.aab`-ul versiunii noi (pasul 2) și încarcă-l în Play Console, pe **același test** unde sunt înscriși testerii.
2. Un `versionCode` încărcat o dată nu mai poate fi folosit: 3.0.3 are 303.
3. Dacă Google ține cheia aplicației, Kira din Play și APK-ul de pe GitHub au semnături diferite: una nu se instalează peste cealaltă.
