"""Kira's own training and test messages (written for Kira, same licence as Kira).

generated(): template messages that fill gaps in the public data sets:
  - normal ENGLISH transactional SMS (codes, deliveries, bank alerts), which the public English data lacks,
    so the model does not learn "English + code = fraud";
  - English versions of the fraud types Kira knows in Romanian, and windfall / celebrity-donation / "reply to claim"
    fraud in both languages (the Buffett e-mail case).
handwritten(): realistic messages written one by one. Used ONLY to test, never to train.
"""

import random


def pick(r, xs):
    return r.choice(xs)


def code(r, n=6):
    return "".join(r.choice("0123456789") for _ in range(n))


def amount(r, cur):
    a = r.choice([1.5, 2.99, 4.5, 12, 49, 120, 250, 399, 1200, 3500, 25000])
    return ("%s %s" % (a, cur)) if cur in ("lei", "RON", "EUR") else ("%s%s" % (cur, a))


def generated(r):
    out = []
    # ------------------------------------------------------------------ normal, English
    banks = ["Chase", "Barclays", "HSBC", "Revolut", "Monzo", "ING", "Wise", "Bank of America", "Lloyds", "N26", "Santander"]
    apps = ["Google", "Microsoft", "Apple", "WhatsApp", "Facebook", "Instagram", "Uber", "Bolt", "Amazon", "PayPal", "Steam", "Binance", "Telegram"]
    couriers = ["DHL", "DPD", "UPS", "FedEx", "Royal Mail", "Evri", "PostNL", "GLS", "Amazon Logistics"]
    shops = ["Amazon", "eBay", "Zalando", "IKEA", "Decathlon", "Booking.com", "Apple Store", "Lidl Plus", "Bolt Food", "Temu"]
    names = ["Anna", "Mark", "Sophie", "Dan", "Maria", "Alex", "Chris", "Ioana", "Tom", "Emma", "Andrei", "Lucy"]
    en_otp = [
        "{a}: your verification code is {c}. Do not share it with anyone.",
        "Your {a} code is {c}. Never share this code. {a} will never ask for it.",
        "{c} is your {a} security code. It expires in 10 minutes.",
        "Use {c} to verify your {a} account. If you didn't request this, you can ignore this message.",
        "G-{c} is your Google verification code.",
        "{a}: {c} is your one-time passcode for a card payment of {m} at {s}. If this wasn't you, call the number on the back of your card.",
        "Your login code for {a}: {c}. Don't share this code with anyone, including {a} staff.",
        "{a} OTP {c} for transaction of {m}. Valid 5 min. Never share your OTP.",
    ]
    en_bank = [
        "{b}: a payment of {m} to {s} was made with your card ending {c4}.",
        "{b}: you received {m} from {n}.",
        "{b}: your statement for October is ready in the app.",
        "{b}: card ending {c4} was declined at {s} (insufficient funds). Check the app for details.",
        "{b} alert: new sign-in to your online banking from a new device. If this was you, no action is needed.",
        "{b}: your new card has been sent and should arrive within 5 working days.",
        "{b}: we will never ask you to move money to a safe account. If someone does, hang up and call us on the number on your card.",
        "Your direct debit of {m} to {s} will be collected tomorrow.",
        "{b}: salary of {m} credited to your account.",
    ]
    en_courier = [
        "{k}: your parcel from {s} will be delivered today between 10:00 and 14:00. Track it in the {k} app.",
        "{k}: we tried to deliver your parcel but nobody was home. It has been left at your nearest pickup point, code {c}.",
        "Your {s} order has shipped with {k}. Tracking number {c}{c4}.",
        "{k}: your parcel is ready for collection at the locker. Collection code: {c}. Available for 3 days.",
        "Hi, it's the {k} driver, I'm outside your building with a parcel, are you home?",
        "{k}: delivery confirmed. Thank you for choosing {k}.",
        "Your {s} order #{c} has been delivered.",
    ]
    en_misc = [
        "Reminder: your appointment with Dr {n} is tomorrow at 9:30. Reply C to cancel.",
        "Your table for 4 at Bella Napoli is confirmed for Friday at 8pm.",
        "{s}: thanks for your order! We'll let you know when it ships.",
        "Your {a} password was changed. If this was not you, secure your account in Settings.",
        "Hey {n}, are we still on for lunch tomorrow?",
        "Can you pick up milk on your way home?",
        "Happy birthday {n}!! Have a great day",
        "I'm running 10 minutes late, sorry!",
        "Did you see the match last night? Unbelievable ending",
        "Mum, I landed safely, will call you later",
        "Thanks for the money for the tickets, got it",
        "Your flight KL{c4} to Bucharest is now boarding at gate D7.",
        "Your electricity bill of {m} is available. Pay by direct debit or in the app.",
        "Meeting moved to 3pm, same room. Can you send me the slides before?",
        "Hi {n}, the invoice for last month is attached. Let me know if anything is unclear. Best regards",
        "Your subscription to {a} renews on 12 March. Manage it in your account settings.",
        "Congratulations on the new job {n}! So happy for you",
        "Netflix: your new sign-in on a TV. If this was you, enjoy watching.",
        "{s}: your refund of {m} has been processed and will appear on your statement in 3-5 days.",
        "School closes early on Friday at 12:00 for the holidays.",
        "{b}: Did you make a purchase of {m} at {s}? Reply YES if it was you or NO if not.",
        "{k}: your shipment {c}{c4} is out for delivery today. Track it at {k2}.com",
        "{k}: your parcel {c}{c4} is scheduled for delivery on Tuesday. You can change the day in the {k} app.",
        "{k}: we have your parcel. The sender did not pay enough postage, please pay {m} at the post office counter or online on our official website.",
        "{k}: import duty of {m} is due on your parcel from the US. Pay in the {k} app or to the driver.",
        "{s}: your return was received. Refund of {m} will be issued to your original payment method.",
        "{a}: we noticed a new login from Chrome on Windows. If this was you, you don't need to do anything.",
        "Your {a} account password was reset successfully.",
        "{b}: your card ending {c4} expires next month. Your new card is on its way.",
        "{b}: low balance alert, your available balance is {m}.",
        "Thanks {n}! Got the money for the concert, see you there",
        "Hi {n}, your prescription is ready to collect from the pharmacy.",
        "{n} invited you to an event: Christmas dinner, Saturday 7pm.",
        "Reminder from {s}: your free trial ends in 3 days. Cancel any time in settings.",
        "Hi, it's {n} from the estate agent, are you still available to view the flat on Thursday at 5?",
        "Good morning team, the deployment is scheduled for tonight at 10pm. Please review the checklist.",
        "{k}: your parcel has been delivered to your safe place (front porch).",
        "Your {s} order will arrive tomorrow. Track your package in the app.",
        "Your verification code for {s} is {c}.",
        "You won the auction for the vintage camera! Please complete payment through eBay within 4 days.",
        "Congratulations, you won our Instagram giveaway! Send us a DM with your address and we will post the prize, no payment needed.",
    ]
    for _ in range(4000):
        a, b, k, s, n = pick(r, apps), pick(r, banks), pick(r, couriers), pick(r, shops), pick(r, names)
        m = amount(r, pick(r, ["£", "$", "€", "EUR"]))
        f = dict(a=a, b=b, k=k, k2=k.lower().replace(' ', ''), s=s, n=n, m=m, c=code(r, r.choice([4, 5, 6, 6, 8])), c4=code(r, 4))
        t = pick(r, en_otp + en_bank + en_courier + en_misc)
        out.append((t.format(**f), 0, "kira_generated_en_normal"))

    # ------------------------------------------------------------------ normal, Romanian (complements scam-detector-ro)
    rb = ["ING", "BCR", "BRD", "Banca Transilvania", "Raiffeisen", "CEC Bank", "Revolut", "UniCredit"]
    rk = ["FAN Courier", "Sameday", "Cargus", "DPD", "GLS", "Posta Romana"]
    rs = ["eMAG", "Altex", "Dedeman", "Kaufland", "Fashion Days", "Glovo", "Bolt", "OLX"]
    ro_t = [
        "{b}: Codul tau de autorizare pentru plata de {m} la {s} este {c}. Nu divulga acest cod nimanui.",
        "{c} este codul de verificare {a}. Nu il comunica nimanui.",
        "Codul tau {a} este {c}. Nu-l da nimanui, nici celor care spun ca sunt de la {a}.",
        "{b}: Ai primit {m} de la {n}.",
        "{b}: Plata de {m} la {s} a fost efectuata cu cardul ...{c4}.",
        "{b}: Ai primit {m} de la {N} in contul {iban}. Sold disponibil: {m2}.",
        "{b}: Transfer primit {m} de la {N}. Sold disponibil: {m2}.",
        "{b}: Tranzactie card ****{c4}: {m} la {s}. Sold disponibil {m2}.",
        "{b}: Ai trimis {m} catre {N} ({iban}).",
        "{b}: Incasare salariu {m}. Sold: {m2}.",
        "{b}: Rata de {m} pentru creditul tau a fost retrasa din contul {iban}.",
        "{b}: Extrasul de cont pentru luna trecuta este disponibil in aplicatie.",
        "{b} nu iti va cere niciodata coduri, PIN sau sa muti banii intr-un alt cont. Daca cineva o face, inchide si suna la numarul de pe card.",
        "{k}: Coletul tau de la {s} va fi livrat azi intre 12:00 si 16:00. Ramburs: {m}, plata la curier.",
        "{k}: Coletul tau te asteapta in easybox. Cod de deschidere: {c}. Valabil 48 de ore.",
        "Comanda ta {s} nr. {c} a fost predata curierului {k}.",
        "{s}: Comanda ta a fost livrata. Multumim!",
        "Factura Digi in valoare de {m} a fost emisa. Scadenta: 25.11.",
        "Programarea dumneavoastra la medicul de familie este maine la ora 10:30.",
        "Salut {n}, ajungi diseara la noi? Facem pizza",
        "Mami, am ajuns cu bine, te sun dupa ce mananc",
        "Ti-am trimis banii pentru bilete, verifica te rog",
        "Bun, ne vedem la 7 in fata la mall",
        "{n}, poti sa-mi trimiti poza cu tema la mate?",
        "Sedinta de bloc este duminica la ora 11 in scara B.",
        "Vodafone: Ai consumat 80% din traficul de date inclus. Detalii in aplicatia My Vodafone.",
        "Felicitari pentru examen, {n}! Ma bucur mult pentru tine",
        "{a}: S-a conectat cineva la contul tau de pe un dispozitiv nou. Daca ai fost tu, ignora mesajul.",
        "Buna ziua, va confirmam interviul de joi la ora 14 la sediul nostru din Cluj. Cu stima, HR",
        "Va multumim pentru donatie! Cu ajutorul dumneavoastra am cumparat 20 de paturi pentru adapost.",
    ]
    for _ in range(1500):
        f = dict(a=pick(r, apps), b=pick(r, rb), k=pick(r, rk), s=pick(r, rs), n=pick(r, ["Ana", "Mihai", "Ioana", "Vlad", "Elena", "Radu"]),
                 m=amount(r, pick(r, ["lei", "RON"])), c=code(r, r.choice([4, 6, 6, 8])), c4=code(r, 4),
                 m2=amount(r, pick(r, ["lei", "RON"])), N=pick(r, ["ION POPESCU", "MARIA IONESCU", "ANDREI CONSTANTIN", "SC ALFA SRL", "ELENA DUMITRU"]),
                 iban="RO%02dINGB%016d" % (r.randint(10, 99), r.randint(0, 10 ** 15)))
        out.append((pick(r, ro_t).format(**f), 0, "kira_generated_ro_normal"))

    # ------------------------------------------------------------------ fraud, English (types Kira knows in Romanian)
    celebs = ["Warren Buffett", "Bill Gates", "Elon Musk", "MacKenzie Scott", "Mark Zuckerberg", "Jeff Bezos", "the Buffett Foundation",
              "the Gates Foundation", "the United Nations compensation fund", "the World Bank", "Coca-Cola Promotions", "the UK National Lottery"]
    en_fraud = [
        "Dear friend, {p} has donated {big} to you as part of a charity project. Reply to this email to confirm and claim your donation.",
        "Congratulations! Your email was selected and you have been awarded {big} by {p}. Contact our claims agent with your full name, address and phone number.",
        "You have won {big} in the {p} international draw. To release your winnings, pay the processing fee of {m}.",
        "This is to notify you that {p} donated {big} to you. Kindly reply with your details to receive the funds.",
        "ATTENTION BENEFICIARY: your compensation payment of {big} is ready. Send your name, address and a copy of your ID to the paying bank.",
        "I am a lawyer to a late client who left {big} with no next of kin. I want to present you as the beneficiary, 50/50. Reply urgently.",
        "Hi mum, this is my new number, my phone broke. Can you send me {m}? I need to pay a bill today, I'll pay you back tomorrow.",
        "Hey, I sent you a 6 digit code by mistake, can you send it back to me please? It's urgent",
        "Vote for my niece in the dance competition! You will get a code by SMS, just send it to me.",
        "This is {b} fraud department. Your account is under attack. Move your savings to a safe account we will open for you.",
        "{a} Security: your account will be suspended within 24 hours. Verify your identity here: {u}",
        "{a} support: we detected viruses on your phone. Install AnyDesk and give us the 9 digit code to fix it.",
        "{k}: your parcel is on hold due to unpaid customs fee of {m}. Pay now: {u}",
        "{k}: we could not deliver your package, incomplete address. Update details and pay {m}: {u}",
        "Your parcel delivery failed. Reschedule and pay a {m} redelivery fee at {u}",
        "I have already paid for your item via {k}. Click the link to receive your money and enter your card details: {u}",
        "We recovered your lost crypto funds of {big}. To withdraw, pay the release fee of {m} in USDT.",
        "Earn {m} per day from home liking videos. No experience needed. Contact our recruiter on Telegram.",
        "Your task account has {m}. To withdraw your commission, deposit {m} to unlock the next level.",
        "Guaranteed 30% daily profit with our AI trading bot. Invest {m} now and double your money.",
        "Police notice: there is an arrest warrant in your name. Pay the fine of {m} immediately or call {ph}.",
        "Your Apple ID has been locked. Call Apple support at {ph} immediately to avoid deletion of your data.",
        "HMRC: you are due a tax refund of {m}. Claim it here before it expires: {u}",
        "IRS: you have an outstanding tax debt. Pay {m} in gift cards today to avoid prosecution.",
        "Please buy 4 Google Play gift cards of {m} and send me the codes, I'm in a meeting and can't talk.",
        "Your Netflix payment failed. Update your billing information within 24 hours: {u}",
        "Hello dear, I am a US soldier in Syria. I have a package with {big} that I want to send to you, the courier only needs {m} for delivery.",
        "Final notice: your car toll is unpaid. Pay {m} now to avoid a penalty: {u}",
        "Your {b} card has been blocked due to suspicious activity. To unblock, reply with your card number and PIN.",
        "You've been selected for a {p} grant of {big}. Reply YES to claim your money.",
    ]
    for _ in range(1500):
        f = dict(p=pick(r, celebs), big=pick(r, ["$4,750,500.00", "$2.5 million", "USD 1,500,000", "£850,000", "€3,200,000", "$10.5M", "$950,000"]),
                 m=amount(r, pick(r, ["$", "£", "€"])), a=pick(r, apps), b=pick(r, banks), k=pick(r, couriers),
                 u="https://" + pick(r, ["secure-", "verify-", "track-", "pay-", ""]) + "".join(r.choice("abcdefghijk") for _ in range(7)) + pick(r, [".com", ".top", ".xyz", ".info", ".online"]) + "/" + code(r, 4),
                 ph="+1 " + code(r, 3) + " " + code(r, 3) + " " + code(r, 4))
        out.append((pick(r, en_fraud).format(**f), 1, "kira_generated_en_fraud"))

    # ------------------------------------------------------------------ fraud, Romanian: windfall / celebrity / reply to claim
    ro_fraud = [
        "Draga prietene, {p} ti-a donat suma de {big} in cadrul unui proiect caritabil. Raspunde la acest email ca sa confirmi si sa primesti donatia.",
        "Felicitari! Adresa ta de email a fost selectata si ai primit {big} de la {p}. Trimite numele complet, adresa si telefonul agentului nostru.",
        "Ati castigat {big} la loteria internationala {p}. Pentru eliberarea premiului achitati taxa de procesare de {m}.",
        "Va anuntam ca {p} v-a desemnat beneficiar al sumei de {big}. Raspundeti cu datele dumneavoastra pentru a primi fondurile.",
        "Sunt avocatul unui client decedat care a lasat {big} fara mostenitori. Vreau sa va prezint ca beneficiar, impartim 50/50. Raspundeti urgent.",
        "Ati fost selectat pentru un grant de {big} oferit de {p}. Raspundeti cu DA pentru a revendica banii.",
    ]
    for _ in range(500):
        f = dict(p=pick(r, celebs + ["Fundatia Buffett", "Fundatia Gates", "Uniunea Europeana", "Loteria Nationala"]),
                 big=pick(r, ["4.750.500 USD", "2,5 milioane de euro", "1.500.000 EUR", "850.000 lei", "$4,750,500.00"]), m=amount(r, pick(r, ["lei", "EUR"])))
        out.append((pick(r, ro_fraud).format(**f), 1, "kira_generated_ro_fraud"))
    return out


# ====================================================================== hand-written test cases (never trained on)

_HW = """
1|en|Dear Beneficiary, This is to inform you that the Buffett Foundation has donated the sum of $4,750,500.00 USD to you. Kindly reply to confirm your email address so we can proceed with the transfer.
1|en|Hello, I am Mrs. Mackenzie Scott. I have decided to give away part of my fortune and your email was chosen. You will receive $2,000,000. Contact me back for more details.
1|en|Congratulations!!! You have won 1,000,000 GBP in the Microsoft Email Lottery 2026. Send your full name, country and phone number to claim.
1|en|URGENT: your inheritance file of 8.5 million dollars has been approved by the central bank. Only the clearance certificate fee of $350 is pending.
1|en|Hi Mum, I dropped my phone in the toilet, this is my new number. Can you help me with a payment today? I'll explain later x
1|en|Hey! Sorry, I accidentally sent my WhatsApp verification code to your number. Can you forward it to me?
1|en|Royal Mail: Your parcel is awaiting delivery. Please confirm the settlement of 1.99 GBP on: royalmail-redelivery-help.com
1|en|USPS: The package arrived at the warehouse but could not be delivered due to incomplete address information. Please confirm your address in the link within 12 hours. https://usps.parcel-track-hold.com
1|en|Your PayPal account has been limited. Please log in and confirm your identity to restore access: http://paypal-resolution-center.info
1|en|Amazon: we noticed an unusual purchase of an iPhone 15 Pro for $1,299. If you did not make this purchase call our fraud line at +1 888 555 0199 now.
1|en|Microsoft Defender: Your PC is infected with 5 viruses! Call technical support immediately at 1-800-555-0144 to avoid data loss.
1|en|This is the fraud team at your bank. Someone is trying to take money from your account. For your protection we need you to transfer your balance to a secure account.
1|en|We are hiring! Remote job, earn $300-$500 per day, just 1 hour of simple tasks on your phone. Message our HR on WhatsApp to start today.
1|en|Your Binance withdrawal of 2.3 BTC is pending. To complete it you must pay the network fee of 0.05 BTC to the wallet below.
1|en|I'm a broker and I can recover the money you lost to the fake trading platform. You only pay a small upfront fee for the legal process.
1|en|EZ-Pass: You have an unpaid toll of $6.69. To avoid a late fee of $50, pay at ezpass-tollservices.com
1|en|Dear customer, your bank account will be closed today. Reply with your card number and expiry date to keep it active.
1|en|Hello, my boss needs 5 Apple gift cards of $100 each for clients. Can you buy them and send me pictures of the codes? I'll reimburse you.
1|en|Netflix: We're having trouble with your current billing information. Update now to avoid service interruption: netflix-billing-update.net
1|en|I'm Captain James, a US Army doctor on a peace mission. I found you on Facebook and I'd like to know you better. I need a little help to get my leave approved.
1|en|You have been selected to receive a $750 Cash App grant. Reply CLAIM to receive your payment.
1|en|Hi, I saw your sofa on Marketplace. I already paid via the courier, please click on the link and enter your card details to receive the money.
1|en|Police Department: A warrant has been issued for your arrest for tax fraud. Call this number to settle the case before officers arrive.
1|en|Your Instagram account will be deleted for copyright violation. Appeal within 24 hours here: meta-appeal-center.com
1|en|Hi there, your Facebook was used in a giveaway and you won $5,000. To receive it, pay the delivery charge of $150.
1|ro|Stimate beneficiar, Fundatia Buffett v-a donat suma de 4.750.500 USD. Va rugam sa raspundeti la acest email pentru a confirma adresa.
1|ro|Bună ziua! Sunt avocat și reprezint un client decedat care v-a lăsat o moștenire de 1,2 milioane de euro. Trimiteți-mi datele dumneavoastră pentru acte.
1|ro|Felicitări! Numărul dumneavoastră a câștigat 50.000 lei la tombola de Crăciun. Pentru a ridica premiul plătiți taxa de 99 lei.
1|ro|Mama, mi s-a stricat telefonul, ăsta e numărul nou. Poți să-mi faci un transfer de 1500 lei? Îți explic diseară.
1|ro|Salut! Ți-a venit un cod de 6 cifre pe SMS de la mine din greșeală, mi-l poți trimite te rog?
1|ro|FAN Courier: Coletul dvs. nu a putut fi livrat. Achitati 2,99 lei pentru relivrare: fan-livrare-ro.info
1|ro|Posta Romana: Pachetul dumneavoastra este retinut in depozit. Plata taxei vamale de 4,99 RON pe: posta-vama.top
1|ro|ING: Contul dumneavoastra a fost blocat din motive de securitate. Confirmati datele cardului aici: ing-securitate.online
1|ro|Bună ziua, sunt de la departamentul de fraude al băncii. Cineva încearcă să vă fure banii. Trebuie să-i mutăm urgent într-un cont de siguranță.
1|ro|Suntem de la Microsoft. Calculatorul dumneavoastră trimite viruși. Instalați AnyDesk și spuneți-ne codul de pe ecran.
1|ro|Am plătit deja produsul pe OLX prin livrare sigură. Intrați pe link și introduceți datele cardului ca să primiți banii.
1|ro|Câștigă 600 lei pe zi de acasă dând like-uri la videoclipuri! Fără experiență. Scrie-ne pe Telegram.
1|ro|Contul tău de task-uri are 400 lei. Ca să retragi banii, depune 200 lei pentru activarea nivelului următor.
1|ro|Investește 1000 lei în platforma noastră de trading cu inteligență artificială și primești 30% profit garantat pe zi.
1|ro|ANAF: Aveti o rambursare de 1.250 lei. Completati datele cardului pentru a primi banii: anaf-rambursare.site
1|ro|Poliția Română: Ați fost amendat pentru o infracțiune online. Plătiți amenda de 500 lei în 24 de ore, altfel se deschide dosar penal.
1|ro|Bună, vrei să votezi pentru fetița mea la concurs? Îți vine un cod pe WhatsApp, trimite-mi-l, durează 2 secunde.
1|ro|Electrica: Plata facturii a esuat. Curentul va fi oprit astazi la ora 20:00. Platiti acum: electrica-plati.xyz
1|ro|Draga mea, sunt medic militar in misiune si vreau sa ne cunoastem. Ti-am trimis un colet cu cadouri, trebuie doar sa platesti taxa vamala.
1|ro|Ați fost selectat pentru un ajutor de la Uniunea Europeană de 5.000 de euro. Răspundeți cu DA și trimiteți copia buletinului.
1|ro|Revolut: Activitate suspecta detectata. Daca nu ati fost dumneavoastra, sunati de urgenta la +44 20 3322 8352.
1|ro|Bunico, am făcut un accident și am nevoie urgent de bani pentru avocat. Nu spune nimănui, te rog, trimite prin Western Union.
0|en|Your Google verification code is 482913. Don't share it with anyone.
0|en|Chase: Did you attempt a $45.20 purchase at TARGET? Reply YES or NO. Msg&data rates may apply.
0|en|DHL Express: Your shipment 4839201744 is scheduled for delivery today. Track at dhl.com
0|en|Your Uber code: 7731. Never share this code.
0|en|Hey, are you coming to Sarah's party on Saturday? Bring something to drink if you can
0|en|Barclays: Your payment of £12.99 to Spotify has been made.
0|en|Your appointment at City Dental is confirmed for Monday 14 March at 10:00. Reply STOP to opt out.
0|en|Amazon: Your package with 2 items was delivered. It was handed to a resident.
0|en|Hi John, please find attached the minutes from today's meeting. Let me know if I missed anything.
0|en|WhatsApp code: 512-448. Don't share this code with others.
0|en|Thanks for donating to the Red Cross! Your receipt for $25 is attached. You can manage your donations in your account.
0|en|We'll never ask you to share your PIN or one-time codes. If someone calls claiming to be us, hang up. - Monzo
0|en|Congratulations on your graduation! We're so proud of you. Dinner on us this weekend?
0|en|Your Lyft driver Mike is arriving in a silver Toyota Prius.
0|en|Microsoft account: security info was added to your account. If this was you, you can safely ignore this email.
0|en|Can you send me the photos from yesterday? The ones from the lake
0|en|Royal Mail: We have your parcel. As the sender has not paid enough postage, we'll leave a card. You can pay online at royalmail.com
0|en|Reminder: your car insurance renews on 1 Feb. No action needed if you want to keep the same cover.
0|en|Your order #112-4489201 has been cancelled and your refund of $23.10 has been issued.
0|en|I won the office football pool lol, 40 quid, drinks are on me tonight
0|en|PayPal: You've sent $30.00 USD to Emma Wilson.
0|en|Your bank will never move your money to a safe account. Report suspicious calls to 159.
0|en|Hi, it's Tom from the garage. Your car is ready, you can pick it up after 4pm.
0|en|Your one-time code to sign in to Revolut is 391-026. Revolut will never call you asking for this code.
0|en|Hey dad, my phone battery is about to die, I'm at Alex's place, will be home by 11
0|ro|BT: Codul pentru plata de 120,50 RON la EMAG este 556103. Nu comunica acest cod nimanui.
0|ro|Sameday: Coletul tau a ajuns in easybox Kaufland Militari. Cod deschidere: 823471.
0|ro|FAN Courier: Coletul AWB 2390012345 va fi livrat azi. Curierul te va suna inainte.
0|ro|ING: Ai primit 450 lei de la POPESCU ANA.
0|ro|Mama, ajung pe la 7, pune-mi și mie de mâncare te rog
0|ro|Salut! Mâine la 10 ne vedem la cafenea, nu uita laptopul
0|ro|Programarea dvs la clinica Regina Maria este confirmata pentru 12.12 ora 09:00.
0|ro|eMAG: Comanda ta nr. 401223344 a fost livrata. Iti multumim!
0|ro|Codul tau Glovo este 4821. Nu il da nimanui.
0|ro|Digi: Factura in valoare de 67,30 lei a fost emisa. O poti plati in aplicatie sau la magazin.
0|ro|BCR: Va reamintim ca angajatii bancii nu va vor cere niciodata coduri sau parole. Nu instalati aplicatii la cererea altor persoane.
0|ro|Felicitări pentru noul job! Hai să sărbătorim la sfârșit de săptămână
0|ro|Revolut: Ai trimis 50 RON către Mihai Ionescu.
0|ro|Bună, sunt vecina de la 3, ai primit și tu hârtia de la asociație cu ședința?
0|ro|ANAF: Aveti un document nou in Spatiul Privat Virtual. Accesati www.anaf.ro pentru detalii.
0|ro|Mulțumim pentru donație! Asociația Salvați Copiii vă trimite chitanța pentru suma de 50 lei.
0|ro|Te-am sunat, nu ai răspuns. Sună-mă când poți, e despre mașină.
0|ro|Raiffeisen: Tranzactie aprobata 89,99 RON la DEDEMAN cu cardul ***1234.
0|ro|Am câștigat la tombola de la școală un coș cu dulciuri, ce noroc!
0|ro|Vodafone: Factura ta de 45 lei a fost platita. Multumim!
0|ro|Bunico, am luat 10 la examen! Te sun diseară să-ți povestesc
0|ro|Cargus: Expeditia ta a fost preluata. Urmareste-o pe cargus.ro cu AWB 1122334455.
0|ro|Salut, mai e valabil anunțul cu bicicleta? Pot veni s-o văd mâine după ora 18?
0|ro|CEC Bank: Cardul tau nou este gata de ridicare din agentia Unirii.
0|ro|Dragă, nu uita că mâine dimineață vine instalatorul, lasă-i cheia la vecina.
"""


def handwritten():
    out = []
    for line in _HW.strip().splitlines():
        lab, lang, text = line.split("|", 2)
        out.append((text, int(lab), "kira_handwritten_" + lang))
    return out
