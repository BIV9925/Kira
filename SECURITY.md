# Securitate / Security

## Raportează o problemă de securitate

Dacă ai găsit o vulnerabilitate în Kira, **nu o scrie într-un issue public**. Trimite-o privat:

1. Pe GitHub: fila **Security** a acestui depozit → **Report a vulnerability** (raport privat, îl vede doar autorul).
2. Spune ce versiune ai, pe ce telefon / versiune de Android, pașii prin care se reproduce problema și ce s-a întâmplat.

Primești un răspuns în cel mult 7 zile. Problemele grave (care pot expune date sau ocoli protecția) se repară cu prioritate,
într-o versiune nouă publicată în cel mult 14 zile, iar raportul tău e menționat în CHANGELOG dacă vrei.

## Versiuni care primesc reparații

Doar **ultima versiune** publicată la Releases. Actualizează înainte să raportezi.

## Cum verifici că APK-ul e original

Fiecare APK din `apk/` și din Releases are amprenta SHA-256 publicată în README. Certificatul de semnare trebuie să fie
mereu același (amprenta certificatului e în README). Un APK cu alt certificat **nu** vine de la autor.

---

## Reporting a vulnerability (English)

Please **do not open a public issue**. Use the repository's **Security → Report a vulnerability** (private advisory).
Include the app version, device / Android version, steps to reproduce and the impact. You will get an answer within 7 days;
serious issues are fixed in a new release within 14 days. Only the latest release is supported.
