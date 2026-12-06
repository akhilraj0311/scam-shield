# 🛡️ Scam Shield: Detect, Explain & Prevent Digital Scams

**Live demo:** https://akhilraj0311.github.io/scam-shield/

Paste any SMS, WhatsApp message, email or link, or upload a screenshot. Scam Shield:

1. **Detects** scam risk with a 0 to 100 score and a clear verdict (Looks safe / Suspicious / Likely scam).
2. **Explains** every red flag in plain language, highlighted right inside the message.
3. **Prevents** harm with step-by-step guidance for the specific scam type, plus India's emergency channels (1930, cybercrime.gov.in, Sanchar Saathi).

It runs **100% in your browser**. Nothing you paste or upload leaves your device, there is no sign-up, and no API key is needed.

![Scam Shield home](docs/home.png)

## ✨ Features

| | Feature | Details |
|---|---|---|
| 💬 | Message / email check | Paste any text. 30+ explainable scam patterns. |
| 🔗 | Link forensics | Look-alike brand domains (`amaz0n`, `flipkrat`), brand impersonation (`sbi-kyc-update.xyz`), URL shorteners, risky TLDs, raw IPs, punycode, `@` tricks, `.apk` downloads. The link is never opened. |
| 🖼️ | Screenshot check | On-device OCR (Tesseract.js) reads text from a WhatsApp/SMS screenshot. Drag, drop or Ctrl+V. |
| 🇮🇳 | Indian scam coverage | UPI collect / "enter PIN to receive", KYC / PAN / account block, OTP theft, fake jobs and task scams, courier / customs, **digital arrest**, electricity disconnection, instant loan apps, investment tips, lottery / KBC, "hi mom new number", sextortion. |
| 🤖 | Hybrid AI | Rule engine + link forensics + a Naive Bayes text classifier, combined into one score. Shows which words pushed the model toward "scam". |
| 🛡️ | Prevention plan | Tailored "what to do now" steps per scam type, plus golden rules. |
| 📲 | Warn your family | One tap shares the verdict and red flags on WhatsApp, or copies a safety report. |
| 🎯 | Scam-or-safe quiz | Builds awareness: users practice spotting scams, and the engine explains each answer. |
| 📚 | Scam library | 12 common scam types explained simply. |

![Result view](docs/result.png)

## 🎬 Demo walkthrough (2 minutes)

1. Open the live link. Click the **"Digital arrest"** sample chip.
   You get **97/100, Likely scam**. Red flags are highlighted in the message ("digital arrest", "stay on the video call", "transfer your savings to the RBI safe account"), each with a plain-language explanation, and the prevention plan says there is no "digital arrest" in Indian law.
2. Click **"Genuine OTP"**. The score drops to about **0, Looks safe**, because the message *warns* you not to share the OTP. The engine recognises genuine bank messages, not just keywords.
3. Switch to the **Link** tab and paste `http://sbi-kyc-update.xyz/login`. Link forensics flags the `.xyz` domain, keyword stuffing, and that it pretends to be SBI while SBI's real site is `sbi.co.in`.
   Try `amaz0n-deals.com` to see look-alike detection.
4. Switch to **Screenshot**, and drop in a screenshot of a scam SMS. The text is read on your device and analysed.
5. Click **"Warn family on WhatsApp"** to share the verdict.
6. Scroll to the **quiz** and test yourself.

![Link forensics](docs/link-forensics.png)

## 🧠 How the detection works

```
            ┌─────────────────────┐
 text ──────►  Rule engine (30+)   ├──► weighted red flags ─┐
            └─────────────────────┘                         │   noisy-OR      ┌──────────────┐
            ┌─────────────────────┐                         ├──► combination ─►  Risk score   │
 links ─────►  Link forensics      ├──► link risk ──────────┤   − safe signals│  + verdict    │
            └─────────────────────┘                         │                 │  + scam type  │
            ┌─────────────────────┐                         │                 │  + prevention │
 text ──────►  Naive Bayes model   ├──► scam probability ───┘                 └──────────────┘
            └─────────────────────┘
 screenshot ─► Tesseract.js OCR ─► text
```

- **Rule engine** (`js/engine.js`): each rule has a weight, a scam type and a human explanation. Rules are combined with a noisy-OR model, so several weak signals add up while one strong signal (e.g. "share your OTP") is enough on its own.
- **Safe signals** lower the score: genuine bank OTP messages say "do not share", and real alerts offer a "Not you?" path.
- **Link forensics**: brand-vs-official-domain checks for 30+ Indian brands, banks and government sites, Levenshtein look-alike detection with digit substitution (`0→o`, `1→l`), shortener / risky-TLD / IP / punycode checks.
- **Naive Bayes classifier** trained in the browser on labelled Indian scam and genuine messages (`js/data.js`). It contributes 30% of the score and its top words are shown for transparency.
- **Scam type** is chosen from which category's rules fired the most, and drives the tailored prevention steps.

## 🗂️ Project structure

```
index.html          UI
styles.css          Styling
js/engine.js        Detection engine (rules, link forensics, classifier, scoring)
js/data.js          Training examples and demo samples
js/app.js           UI logic, OCR, quiz, sharing
tests/engine.test.js  Engine tests (node tests/engine.test.js)
```

## 🚀 Run locally

No build step.

```bash
git clone https://github.com/akhilraj0311/scam-shield
cd scam-shield
python3 -m http.server 8000   # then open http://localhost:8000
node tests/engine.test.js     # run engine tests
```

## 🔒 Privacy

All analysis happens in the browser. The only network request is loading the OCR library from a CDN when you use the screenshot feature. The image itself is processed locally.

## 🆘 If you've been scammed (India)

- Call **1930**, the National Cyber Crime Helpline, as fast as possible.
- Report at **[cybercrime.gov.in](https://cybercrime.gov.in)**.
- Report fraud numbers on **[Sanchar Saathi (Chakshu)](https://sancharsaathi.gov.in)**.
- Call your bank to block your card / UPI.

## ⚠️ Disclaimer

Scam Shield gives guidance, not a guarantee. Always verify through official channels.

---
Built in one day for the hackathon challenge **"AI Scam Shield: Detect, Explain & Prevent Digital Scams"**.
