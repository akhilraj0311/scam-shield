/*
 * Scam Shield detection engine
 * Runs 100% in the browser. Combines:
 *   1. Explainable rule engine (Indian + global scam patterns)
 *   2. URL / domain forensics (lookalikes, shorteners, risky TLDs, raw IPs)
 *   3. A small Naive Bayes text classifier trained on labelled examples
 * Every point of risk is traceable to a red flag with a plain-language explanation.
 */
(function (global) {
  'use strict';

  // ---------- Scam type knowledge base ----------
  const SCAM_TYPES = {
    upi: {
      name: 'UPI / Collect-request fraud',
      icon: '💸',
      about: 'Fraudsters send a "collect request" or QR code and say you will RECEIVE money. Entering your UPI PIN always SENDS money.',
      steps: [
        'You never need to enter your UPI PIN or scan a QR code to receive money.',
        'Decline unknown collect requests in your UPI app.',
        'If money was debited, call 1930 immediately and report on cybercrime.gov.in. The first hour matters most.',
        'Raise a complaint inside your UPI app (GPay / PhonePe / Paytm → Help → Report fraud).'
      ]
    },
    kyc: {
      name: 'KYC / Bank account block scam',
      icon: '🏦',
      about: 'Messages claim your bank account, card, SIM or wallet will be blocked unless you "update KYC" through a link or call.',
      steps: [
        'Banks never ask you to update KYC through an SMS link or a personal phone number.',
        'Open your bank app or visit the branch directly. Do not use the link or number in the message.',
        'Never install screen-sharing apps (AnyDesk, TeamViewer, QuickSupport) at a caller\'s request.',
        'Report the number on Sanchar Saathi (Chakshu) at sancharsaathi.gov.in.'
      ]
    },
    otp: {
      name: 'OTP / Credential theft',
      icon: '🔑',
      about: 'Anyone who asks for your OTP, PIN, CVV or password is trying to take over your account or make a payment.',
      steps: [
        'Never share an OTP, PIN, CVV or password with anyone, including people claiming to be from your bank.',
        'Read the OTP SMS fully: it says what the OTP is for (often a payment, not a "verification").',
        'If you shared it, call your bank to block the card / account and call 1930.'
      ]
    },
    job: {
      name: 'Fake job / Task-based scam',
      icon: '💼',
      about: 'Offers of easy part-time work (liking videos, rating hotels, "tasks") that later demand deposits to "unlock" earnings.',
      steps: [
        'Genuine employers never ask you to pay a registration fee, deposit or "task investment".',
        'Verify the company on its official careers page and LinkedIn.',
        'Be wary of jobs offered on WhatsApp/Telegram with high pay for simple tasks.',
        'Never move to a Telegram group to "complete tasks" that need prepaid money.'
      ]
    },
    courier: {
      name: 'Courier / Customs parcel scam',
      icon: '📦',
      about: 'Claims a parcel in your name contains illegal items, or is held at customs, and demands a fee or "verification".',
      steps: [
        'Courier companies do not call to say your parcel contains drugs or passports.',
        'Track parcels only on the courier\'s official website using a tracking number you already have.',
        'Do not pay "customs clearance" fees through UPI or links sent by strangers.'
      ]
    },
    digital_arrest: {
      name: '"Digital arrest" / Fake police scam',
      icon: '🚔',
      about: 'Callers posing as CBI, police, ED, customs, TRAI or RBI claim you are under investigation and keep you on a video call, demanding money to "clear your name".',
      steps: [
        'There is no such thing as a "digital arrest" in Indian law. Police never arrest or interrogate over video calls.',
        'Government agencies never ask you to transfer money to "verify" or "secure" funds.',
        'Disconnect, do not stay on the call, and tell a family member.',
        'Report at cybercrime.gov.in or call 1930.'
      ]
    },
    lottery: {
      name: 'Lottery / Prize / Gift scam',
      icon: '🎁',
      about: 'You "won" a lottery, KBC prize, iPhone or cashback you never entered for, but must pay a fee or share details first.',
      steps: [
        'You cannot win a contest you never entered.',
        'Real prizes never require a processing fee, tax or GST payment upfront.',
        'Do not click links to "claim" rewards.'
      ]
    },
    bill: {
      name: 'Electricity / Utility disconnection scam',
      icon: '💡',
      about: 'Threatens that your electricity, gas or phone will be cut tonight unless you call a number or pay through a link.',
      steps: [
        'Utility companies send notices through official channels and never ask you to call a personal mobile number.',
        'Check your bill on the official utility portal or app.',
        'Never install apps sent by the caller.'
      ]
    },
    loan: {
      name: 'Instant loan app scam',
      icon: '📱',
      about: 'Pre-approved loans with no documents, via unknown apps that steal contacts and photos, then harass and blackmail.',
      steps: [
        'Borrow only from RBI-registered lenders and apps listed by your bank.',
        'Never install APK files from links.',
        'Do not give apps access to contacts and gallery.',
        'Report harassment at cybercrime.gov.in and to RBI Sachet (sachet.rbi.org.in).'
      ]
    },
    investment: {
      name: 'Investment / Trading / Crypto scam',
      icon: '📈',
      about: 'Promises guaranteed or very high returns, often through WhatsApp "stock tips" groups or fake trading apps.',
      steps: [
        'No legitimate investment guarantees high returns.',
        'Check if the advisor is SEBI-registered at sebi.gov.in.',
        'Fake apps show fake profits and block withdrawals until you pay "tax".'
      ]
    },
    phishing: {
      name: 'Phishing link / Impersonation',
      icon: '🎣',
      about: 'A message impersonating a brand or service with a link to a fake site that steals logins, card details or installs malware.',
      steps: [
        'Do not tap the link. Type the official website address yourself.',
        'Check the domain carefully: sbi-kyc-update.xyz is NOT sbi.co.in.',
        'Never download .apk files from messages.',
        'Turn on two-factor authentication for important accounts.'
      ]
    },
    romance: {
      name: 'Romance / Sextortion / Friend-in-need scam',
      icon: '💔',
      about: 'A new online contact or a "friend" with a new number urgently needs money, or threatens to leak private content.',
      steps: [
        'Call the friend or relative on their known number before sending money.',
        'Do not pay blackmailers. Save evidence and report at cybercrime.gov.in.',
        'Never send money to someone you have only met online.'
      ]
    }
  };

  // ---------- Red-flag rules ----------
  // weight: 0..1 contribution in a noisy-OR model. type: links to SCAM_TYPES.
  const RULES = [
    // Urgency & threats
    { id: 'urgency', label: 'Creates urgency', weight: 0.18, type: null,
      re: /\b(urgent(ly)?|immediately|right now|within (\d+|one|two|24) ?(hours?|hrs?|minutes?|mins?)|today itself|last (chance|warning|reminder)|expir(es|ing|ed) (today|soon|tonight)|act now|asap|final notice|tonight|before \d{1,2}(:\d{2})? ?(pm|am))\b/gi,
      explain: 'Scammers rush you so you act before you think or check with someone.' },
    { id: 'threat_block', label: 'Threatens to block or suspend your account', weight: 0.32, type: 'kyc',
      re: /\b(account|card|sim|wallet|pan|aadhaar|number|service|connection)s?\b[^.!?\n]{0,40}\b(will be |has been |is |be )?(blocked|suspended|deactivated|closed|frozen|disabled|terminated|barred)\b|\b(block|suspend|deactivate|freeze)\w* (your|ur) (account|card|sim|number|wallet)/gi,
      explain: 'Fear of losing access is used to push you into clicking or calling. Banks don\'t block accounts through SMS warnings with links.' },
    { id: 'kyc', label: 'Asks you to update KYC / PAN / Aadhaar', weight: 0.38, type: 'kyc',
      re: /\b(kyc|e-?kyc|re-?kyc|pan ?card|aadhaar|aadhar)\b[^.!?\n]{0,40}\b(update|expired?|pending|verify|verification|link|incomplete|not updated)\b|\b(update|complete|verify)\w*\s+(your\s+)?(kyc|pan|aadhaar|aadhar)/gi,
      explain: 'KYC update links in SMS/WhatsApp are the #1 banking scam in India. Banks ask you to visit a branch or use their official app.' },

    // Credentials
    { id: 'otp_request', label: 'Asks for an OTP / PIN / CVV / password', weight: 0.6, type: 'otp',
      re: /\b(share|send|tell|provide|give|forward|enter|confirm|read out)\b[^.!?\n]{0,30}\b(otp|one[- ]time password|upi ?pin|atm ?pin|m-?pin|pin|cvv|password|passcode|verification code)\b|\b(otp|cvv|upi pin)\b[^.!?\n]{0,25}\b(share|send|tell|provide|reply)\b/gi,
      explain: 'No bank, company or government office ever needs your OTP, PIN or CVV. Sharing it hands over your money.' },
    { id: 'remote_app', label: 'Asks you to install a remote-access / unknown app', weight: 0.5, type: 'kyc',
      re: /\b(anydesk|any desk|teamviewer|team viewer|quick ?support|rustdesk|airdroid|screen ?shar(e|ing))\b|\b(download|install)\b[^.!?\n]{0,30}\.apk\b|\.apk\b/gi,
      explain: 'Remote-access apps and APK files let a scammer see your screen and control your phone, including your banking apps.' },

    // UPI
    { id: 'upi_receive', label: 'Says you must pay / enter PIN to RECEIVE money', weight: 0.55, type: 'upi',
      re: /\b(enter|put|type)\b[^.!?\n]{0,20}\b(upi ?)?pin\b[^.!?\n]{0,40}\b(receive|get|credit|claim|refund|cashback)\b|\b(scan|accept|approve)\b[^.!?\n]{0,30}\b(qr|request|collect)\b[^.!?\n]{0,40}\b(receive|get|credit|refund|cashback)\b|\bcollect request\b/gi,
      explain: 'Entering your UPI PIN or scanning a QR code always SENDS money. You never need it to receive money.' },
    { id: 'upi_id', label: 'Contains a UPI ID to pay', weight: 0.2, type: 'upi',
      re: /\b[a-z0-9.\-_]{3,}@(ok(axis|hdfcbank|icici|sbi)|ybl|paytm|upi|apl|ibl|axl|ptyes|ptsbi|ptaxis|pthdfc|fbl|kotak|icici|sbi|hdfcbank|axisbank|freecharge|jupiteraxis|slc|waaxis|wahdfcbank|wasbi|waicici)\b/gi,
      explain: 'A request to pay a personal UPI ID is a common way scammers collect "fees", "fines" or "deposits".' },
    { id: 'refund_bait', label: 'Promises a refund / cashback / payment you didn\'t expect', weight: 0.25, type: 'upi',
      re: /\b(refund|cashback|cash back|amount (of )?(rs\.?|₹|inr) ?[\d,]+ (has been |is )?(credited|received|pending)|payment (is )?pending|money (has been )?sent by mistake|sent (to you )?by mistake|wrongly (sent|transferred|credited))\b/gi,
      explain: 'Fake refunds and "sent by mistake" stories are used to make you send money back or enter your PIN.' },

    // Digital arrest / authority impersonation
    { id: 'authority', label: 'Claims to be police / CBI / customs / RBI / TRAI', weight: 0.3, type: 'digital_arrest',
      re: /\b(cbi|police|cyber (cell|crime|police)|crime branch|narcotics|ncb|enforcement directorate|\bed\b officer|income tax (department|officer)|customs (officer|department|duty)|trai|rbi (officer|official)|reserve bank|supreme court|high court|mumbai police|delhi police|interpol|dcp|commissioner)\b/gi,
      explain: 'Scammers impersonate authorities because people fear them. Real agencies don\'t contact you by WhatsApp, SMS or video call to demand money.' },
    { id: 'arrest', label: 'Threatens arrest / legal case / "digital arrest"', weight: 0.5, type: 'digital_arrest',
      re: /\b(digital(ly)? arrest\w*|arrest warrant|warrant (has been |is )?issued|you (will|shall) be arrested|under (investigation|arrest|surveillance)|fir (has been |is )?(registered|filed|lodged)|money laundering|legal action|case (has been |is )?registered|court summons|non-?bailable)\b/gi,
      explain: 'There is no "digital arrest" in Indian law. Threats of arrest over phone or video call are a scam tactic to scare you into paying.' },
    { id: 'secrecy', label: 'Tells you to keep it secret / stay on call', weight: 0.4, type: 'digital_arrest',
      re: /\b(do not|don'?t|never) (tell|inform|share (this )?with|disclose (this )?to) (anyone|anybody|family|your family|bank|police|others)\b|\b(keep (this|it) (confidential|secret)|stay on (the )?(video )?call|do not disconnect|don'?t disconnect|don'?t cut the call)\b/gi,
      explain: 'Isolating you from family or your bank is a strong scam signal. Genuine officials never demand secrecy.' },
    { id: 'verify_funds', label: 'Asks you to transfer money to "verify" or "secure" it', weight: 0.55, type: 'digital_arrest',
      re: /\b(transfer|move|deposit)\b[^.!?\n]{0,40}\b(safe|secure|rbi|government|verification|escrow|supervis\w*|nodal) (account|accounts)\b|\b(verify|verification of) (your )?(funds|money|savings)\b/gi,
      explain: 'No government body asks you to move money to a "safe" or "verification" account. That money goes straight to the scammer.' },

    // Courier
    { id: 'parcel', label: 'Mentions a seized / held parcel or courier', weight: 0.3, type: 'courier',
      re: /\b(parcel|package|courier|shipment|consignment)\b[^.!?\n]{0,60}\b(seized|held|hold|stuck|returned|illegal|drugs|mdma|narcotics|passports?|customs|undeliver\w*|failed|pending|address (is )?(incomplete|incorrect|wrong))\b|\b(fedex|dhl|bluedart|blue dart|india post|dtdc|delhivery)\b/gi,
      explain: 'Fake courier stories (illegal items in your parcel, unpaid customs, wrong address) are used to scare you or collect small "fees".' },
    { id: 'small_fee', label: 'Asks for a small fee / charge to release something', weight: 0.3, type: null,
      re: /\b(pay|paying|deposit)\b[^.!?\n]{0,25}\b(rs\.?|₹|inr)? ?\d{1,3}(\.\d{1,2})?\b[^.!?\n]{0,30}\b(fee|charge|redeliver\w*|clearance|processing|registration|customs|duty)\b|\b(redelivery|processing|registration|clearance|customs|activation|security) (fee|charge|deposit)\b/gi,
      explain: 'Tiny "processing" or "redelivery" fees are bait to steal your card details or start bigger payments.' },

    // Job / task
    { id: 'job', label: 'Unrealistic job / part-time work offer', weight: 0.35, type: 'job',
      re: /\b(part[- ]?time|work from home|wfh|home[- ]based|online) (job|work|opportunity)\b|\b(earn|salary|income|make)\b[^.!?\n]{0,25}(rs\.?|₹|inr)? ?[\d,]{3,}k?\b[^.!?\n]{0,25}\b(per|a|\/) ?(day|daily|week|hour|hr|task)\b|\b(like|rate|review|subscribe to)\b[^.!?\n]{0,20}\b(videos?|youtube|hotels?|products?|google maps)\b[^.!?\n]{0,30}\b(earn|paid|pay|commission|income)\b|\b(daily|weekly) (payout|income|earning)\b|\btask[- ]based\b|\bprepaid tasks?\b/gi,
      explain: 'High pay for simple tasks (liking videos, rating hotels) is a classic hook. Later you are asked to "invest" to unlock earnings.' },
    { id: 'job_fee', label: 'Job requires paying a fee or deposit', weight: 0.5, type: 'job',
      re: /\b(registration|joining|training|security|onboarding|interview|document(ation)?|kit) (fee|charge|deposit|amount)\b|\b(pay|deposit|invest)\b[^.!?\n]{0,30}\b(to (start|join|unlock|withdraw|activate)|for (the )?(job|task|joining|offer letter))\b/gi,
      explain: 'A real employer pays you. Any job that asks you to pay first is a scam.' },
    { id: 'telegram', label: 'Moves you to Telegram / WhatsApp / unknown contact', weight: 0.25, type: 'job',
      re: /\b(join|contact|message|ping|add|dm)\b[^.!?\n]{0,30}\b(telegram|whatsapp|wa\.me|t\.me)\b|\bt\.me\/|\bwa\.me\/|\bhr (manager|team)\b[^.!?\n]{0,30}whatsapp/gi,
      explain: 'Scammers move conversations to encrypted chat apps where they can\'t be traced or reported easily.' },

    // Lottery / prize
    { id: 'lottery', label: 'Says you won a prize / lottery / lucky draw', weight: 0.45, type: 'lottery',
      re: /\b(congratulations?|congrats)\b|\b(you('ve| have)? (won|been selected)|winner|lucky draw|lottery|jackpot|kbc|kaun banega crorepati|prize money|lucky (customer|winner)|claim (your )?(prize|reward|gift))\b/gi,
      explain: 'You can\'t win a contest you never entered. "Prize" messages are used to collect fees or personal details.' },
    { id: 'free_gift', label: 'Offers free gifts / too-good-to-be-true deals', weight: 0.25, type: 'lottery',
      re: /\b(free (iphone|gift|recharge|laptop|data|scooty|ration)|100% free|guaranteed (gift|reward)|(9\d|8\d)% off|limited stock)\b/gi,
      explain: 'Offers that seem too good to be true usually are.' },

    // Utility bills
    { id: 'electricity', label: 'Threatens electricity / utility disconnection', weight: 0.5, type: 'bill',
      re: /\b(electricity|power|light|bijli|gas|water)\b[^.!?\n]{0,50}\b(disconnect\w*|cut|cut off|discontinu\w*|suspend\w*)\b|\b(previous month'?s? bill (was )?not (updated|paid))\b|\belectricity officer\b/gi,
      explain: 'Utility disconnection threats with a phone number are a common scam. Utilities don\'t ask you to call a personal mobile.' },

    // Loans
    { id: 'loan', label: 'Instant / pre-approved loan with no checks', weight: 0.35, type: 'loan',
      re: /\b(pre-?approved|instant|guaranteed) (personal )?loan\b|\bloan\b[^.!?\n]{0,40}\b(no (documents?|cibil|credit check|paperwork)|without (documents?|cibil)|in (\d+|5|10) (min|minutes))\b|\b(0|zero)% interest\b/gi,
      explain: 'Loans "without CIBIL or documents" often come from illegal apps that steal your contacts and blackmail you.' },

    // Investment
    { id: 'investment', label: 'Promises guaranteed / very high returns', weight: 0.45, type: 'investment',
      re: /\b(guaranteed|assured|fixed|risk[- ]free)\b[^.!?\n]{0,20}\b(returns?|profit|income)\b|\b(double|triple) (your )?(money|investment)\b|\b\d{2,3}% (returns?|profit|monthly|daily|weekly)\b|\b(stock|trading|crypto|bitcoin|forex|ipo) (tips?|group|signals?|vip)\b/gi,
      explain: 'No genuine investment guarantees high returns. Check if the advisor is SEBI-registered.' },

    // Romance / relative in need
    { id: 'relative', label: 'Friend / relative in sudden need of money', weight: 0.35, type: 'romance',
      re: /\b(hi|hello) (mom|mum|dad|papa|mummy|beta)\b|\b(this is my new number|changed my number|new number)\b|\b(stuck|stranded|hospital|accident|emergency)\b[^.!?\n]{0,40}\b(send|need|transfer)\b[^.!?\n]{0,20}\b(money|amount|rs|₹|urgently)\b/gi,
      explain: 'Scammers pose as family with a "new number" and a sudden emergency. Call the person on their old number first.' },
    { id: 'sextortion', label: 'Blackmail / threat to leak private content', weight: 0.6, type: 'romance',
      re: /\b(leak|share|upload|send)\b[^.!?\n]{0,30}\b(your )?(video|photos?|pictures?|images?)\b[^.!?\n]{0,40}\b(family|friends|contacts|social media|viral)\b|\b(nude|morphed|obscene) (video|photos?)\b/gi,
      explain: 'Blackmail threats are crimes. Don\'t pay. Save evidence and report at cybercrime.gov.in.' },

    // Generic phishing signals
    { id: 'click_link', label: 'Pushes you to click a link', weight: 0.2, type: 'phishing',
      re: /\b(click|tap|visit|open|follow)\b[^.!?\n]{0,20}\b(here|below|the link|this link|link)\b|\b(link|url)\b[^.!?\n]{0,15}\b(below|given|attached)\b/gi,
      explain: 'A link plus pressure is the most common phishing pattern. Go to the official site yourself instead.' },
    { id: 'call_number', label: 'Asks you to call an unknown number', weight: 0.2, type: 'kyc',
      re: /\b(call|contact|whatsapp|dial|reach)\b[^.!?\n]{0,25}(\+?91[\s-]?)?[6-9]\d{4}[\s-]?\d{5}\b/gi,
      explain: 'Official bodies list helpline numbers on their websites. A personal 10-digit mobile in a warning message is a red flag.' },
    { id: 'personal_info', label: 'Asks for personal or banking details', weight: 0.35, type: 'otp',
      re: /\b(share|send|provide|enter|update|confirm|verify)\b[^.!?\n]{0,30}\b(bank (details|account)|account number|card (number|details)|debit card|credit card|date of birth|net ?banking|login (details|credentials)|ifsc|aadhaar number|pan number)\b/gi,
      explain: 'Your bank and card details let a fraudster empty your account or take loans in your name.' },
    { id: 'generic_greeting', label: 'Generic greeting (not your name)', weight: 0.08, type: 'phishing',
      re: /\b(dear (customer|user|sir\/madam|sir|madam|client|account ?holder|valued customer|beneficiary|candidate)|hello (dear|customer)|attention (customer|user))\b/gi,
      explain: 'Real service messages usually address you by name. Generic greetings are typical of mass scam messages.' },
    { id: 'money_amount', label: 'Mentions a specific sum of money', weight: 0.08, type: null,
      re: /(₹|rs\.?|inr)\s?[\d,]+(\.\d+)?|\b[\d,]+(\.\d+)?\s?(rupees|lakh|lakhs|crore|crores)\b/gi,
      explain: 'Specific amounts are used to make fake rewards, fines or fees look real.' },
    { id: 'shouting', label: 'Excessive CAPS or exclamation marks', weight: 0.08, type: null,
      re: /!{2,}|\b[A-Z]{6,}\b/g, caseSensitive: true,
      explain: 'Shouting text is a pressure tactic rarely used in genuine official communication.' }
  ];

  // Signals that reduce risk (genuine service messages often contain these)
  const SAFE_SIGNALS = [
    { id: 'never_share', label: 'Contains "never share your OTP" style warning', reduce: 0.35,
      re: /\b(never|do not|don'?t|pls don'?t|please do not)\s+(share|disclose)\b[^.!?\n]{0,30}\b(otp|pin|cvv|password)\b|\bnot share (this|the) otp\b/gi,
      explain: 'Genuine bank OTP messages usually warn you never to share the OTP.' },
    { id: 'if_not_you', label: 'Offers a "not you?" reporting path', reduce: 0.15,
      re: /\bif not (done by )?you\b|\bnot you\?/gi,
      explain: 'Real transaction alerts usually tell you what to do if the transaction was not yours.' }
  ];

  // ---------- URL forensics ----------
  const OFFICIAL_DOMAINS = {
    sbi: ['sbi.co.in', 'onlinesbi.sbi', 'sbi.bank.in', 'onlinesbi.com'],
    hdfc: ['hdfcbank.com', 'hdfc.bank.in'], icici: ['icicibank.com', 'icici.bank.in'], axis: ['axisbank.com', 'axis.bank.in'],
    kotak: ['kotak.com'], paytm: ['paytm.com'], phonepe: ['phonepe.com'], gpay: ['pay.google.com'],
    google: ['google.com', 'google.co.in'], amazon: ['amazon.in', 'amazon.com'], flipkart: ['flipkart.com'],
    netflix: ['netflix.com'], apple: ['apple.com', 'icloud.com'], microsoft: ['microsoft.com', 'live.com'],
    whatsapp: ['whatsapp.com'], facebook: ['facebook.com'], instagram: ['instagram.com'],
    indiapost: ['indiapost.gov.in'], incometax: ['incometax.gov.in'], uidai: ['uidai.gov.in'],
    epfo: ['epfindia.gov.in'], irctc: ['irctc.co.in'], fedex: ['fedex.com'], dhl: ['dhl.com'],
    bluedart: ['bluedart.com'], delhivery: ['delhivery.com'], airtel: ['airtel.in'], jio: ['jio.com'],
    npci: ['npci.org.in'], rbi: ['rbi.org.in'], linkedin: ['linkedin.com'], naukri: ['naukri.com']
  };
  const SHORTENERS = ['bit.ly', 'tinyurl.com', 'goo.gl', 't.co', 'ow.ly', 'is.gd', 'cutt.ly', 'rb.gy', 'shorturl.at', 'tiny.cc', 'rebrand.ly', 'bitly.ws', 'v.gd', 'shorte.st', 'adf.ly', 'bl.ink', 's.id', 'tny.im', 'urlz.fr', 'qr.ae'];
  const RISKY_TLDS = ['xyz', 'top', 'click', 'buzz', 'icu', 'tk', 'ml', 'ga', 'cf', 'gq', 'work', 'rest', 'fit', 'loan', 'win', 'bid', 'review', 'country', 'kim', 'cam', 'monster', 'shop', 'live', 'online', 'site', 'store', 'cyou', 'sbs', 'lol', 'support', 'help', 'link', 'info', 'vip', 'pw', 'cc', 'su'];
  const BAIT_WORDS = ['kyc', 'update', 'verify', 'secure', 'login', 'signin', 'account', 'bank', 'reward', 'refund', 'bonus', 'free', 'gift', 'claim', 'support', 'helpdesk', 'customs', 'parcel', 'redeliver', 'track', 'otp', 'pay', 'wallet', 'lucky', 'offer', 'unlock', 'blocked', 'suspend', 'alert', 'confirm', 'billing'];

  function levenshtein(a, b) {
    const m = a.length, n = b.length;
    if (!m) return n; if (!n) return m;
    const d = Array.from({ length: m + 1 }, (_, i) => [i]);
    for (let j = 1; j <= n; j++) d[0][j] = j;
    for (let i = 1; i <= m; i++) for (let j = 1; j <= n; j++)
      d[i][j] = Math.min(d[i - 1][j] + 1, d[i][j - 1] + 1, d[i - 1][j - 1] + (a[i - 1] === b[j - 1] ? 0 : 1));
    return d[m][n];
  }

  const URL_RE = /\b((?:https?:\/\/|www\.)[^\s<>"')]+|(?:[a-z0-9-]+\.)+(?:com|in|net|org|co|xyz|top|click|buzz|icu|tk|ml|ga|cf|gq|ly|me|info|live|online|site|shop|store|link|io|app|cc|vip|pw|cyou|sbs|support|help|gov\.in|co\.in|bank\.in)(?:\/[^\s<>"')]*)?)/gi;

  function extractUrls(text) {
    const out = [];
    let m; URL_RE.lastIndex = 0;
    while ((m = URL_RE.exec(text))) {
      let raw = m[0].replace(/[.,;:!?]+$/, '');
      if (/@/.test(text.slice(Math.max(0, m.index - 1), m.index))) continue; // part of an email/UPI id
      out.push({ raw, index: m.index, length: raw.length });
    }
    return out;
  }

  function registrableDomain(host) {
    const parts = host.split('.');
    const twoLevel = ['co.in', 'gov.in', 'org.in', 'net.in', 'bank.in', 'ac.in', 'co.uk', 'com.au'];
    const last2 = parts.slice(-2).join('.');
    if (twoLevel.includes(last2) && parts.length >= 3) return parts.slice(-3).join('.');
    return last2;
  }

  function analyzeUrl(raw) {
    const flags = [];
    let href = raw;
    if (!/^https?:\/\//i.test(href)) href = 'http://' + href;
    let u;
    try { u = new URL(href); } catch (e) { return { url: raw, host: raw, flags: [{ label: 'Malformed link', weight: 0.3, explain: 'This link is not a well-formed web address, which is unusual for genuine services.' }], score: 0.3 }; }
    const host = u.hostname.toLowerCase();
    const reg = registrableDomain(host);
    const tld = host.split('.').pop();
    const full = (host + u.pathname + u.search).toLowerCase();
    const add = (label, weight, explain) => flags.push({ label, weight, explain });

    let official = false;
    for (const list of Object.values(OFFICIAL_DOMAINS)) if (list.some(d => host === d || host.endsWith('.' + d))) official = true;
    if (/\.gov\.in$|\.nic\.in$|\.bank\.in$/.test(host)) official = true;

    if (/^\d{1,3}(\.\d{1,3}){3}$/.test(host)) add('Uses a raw IP address', 0.55, 'Real companies use names, not numeric IP addresses, for their websites.');
    if (SHORTENERS.includes(reg) || SHORTENERS.includes(host)) add('Shortened link hides the real destination', 0.35, 'URL shorteners hide where the link really goes. Scammers use them to disguise fake sites.');
    if (host.startsWith('xn--') || host.includes('.xn--')) add('Uses look-alike (punycode) characters', 0.6, 'The address uses special characters that can make a fake site look identical to a real one.');
    if (RISKY_TLDS.includes(tld) && !official) add(`Cheap / high-risk domain ending ".${tld}"`, 0.35, `Domains ending in .${tld} are cheap and heavily abused for scam sites. Banks and government sites don't use them.`);
    if (u.protocol === 'http:' && /^http:\/\//i.test(raw)) add('Not secure (http, no https)', 0.15, 'The link does not use an encrypted connection.');
    if (raw.includes('@') && /^https?:\/\/[^/]*@/i.test(raw)) add('Hides the real site with "@"', 0.5, 'Everything before "@" in a link is ignored. It is a trick to make a link look like a trusted site.');
    if ((host.match(/-/g) || []).length >= 2) add('Many hyphens in the domain', 0.2, 'Domains like "sbi-kyc-update-online" imitate brands by stuffing keywords with hyphens.');
    if (host.split('.').length >= 5) add('Unusually deep sub-domains', 0.2, 'Long chains of sub-domains are used to hide the real domain at the end.');

    if (!official) {
      const baits = BAIT_WORDS.filter(w => full.includes(w));
      if (baits.length) add(`Bait words in link: ${baits.slice(0, 4).join(', ')}`, Math.min(0.15 + 0.07 * baits.length, 0.35), 'Words like "kyc", "verify" or "reward" in a link are designed to make a fake page look official.');
      // Brand impersonation
      const regName = reg.split('.')[0];
      const norm = host.replace(/0/g, 'o').replace(/1/g, 'l').replace(/3/g, 'e').replace(/5/g, 's').replace(/rn/g, 'm');
      const tokens = regName.split('-');
      for (const [brand, list] of Object.entries(OFFICIAL_DOMAINS)) {
        if (brand.length < 3) continue;
        const officialList = list.join(', ');
        if (host.includes(brand) || norm.includes(brand)) { add(`Pretends to be ${brand.toUpperCase()} but isn't its official site`, 0.55, `"${host}" contains "${brand}" but the official site is ${officialList}. This is a classic impersonation trick.`); break; }
        const offName = list[0].split('.')[0];
        if (offName.length >= 5 && tokens.some(t => t !== offName && levenshtein(t, offName) <= 2)) { add(`Look-alike of ${list[0]}`, 0.6, `"${reg}" is spelled almost like "${list[0]}". Fraudsters register misspelled domains to fool you.`); break; }
      }
    }
    if (/\.(apk|exe|scr|bat|msi)(\?|$)/i.test(u.pathname)) add('Link downloads an app file (.apk/.exe)', 0.6, 'Installing apps from links can give scammers full control of your phone.');

    let score = 1; flags.forEach(f => { score *= (1 - f.weight); }); score = 1 - score;
    if (official && !flags.length) score = 0;
    return { url: raw, host, official, flags, score };
  }

  // ---------- Naive Bayes classifier ----------
  const STOP = new Set('a an the to of and or in on for is are be your you ur we our this that it at by from with as has have was will been i me my us please pls kindly'.split(' '));
  function tokenize(t) {
    return t.toLowerCase().replace(/https?:\/\/\S+/g, ' urltoken ').replace(/(₹|rs\.?|inr)\s?[\d,]+/g, ' moneytoken ').replace(/\b\d{6}\b/g, ' sixdigit ').replace(/[^a-z0-9ऀ-ॿ ]+/g, ' ').split(/\s+/).filter(w => w.length > 1 && !STOP.has(w));
  }
  class NaiveBayes {
    constructor() { this.wc = { scam: {}, ham: {} }; this.dc = { scam: 0, ham: 0 }; this.tc = { scam: 0, ham: 0 }; this.vocab = new Set(); }
    train(text, label) { this.dc[label]++; const toks = tokenize(text); for (const w of toks) { this.wc[label][w] = (this.wc[label][w] || 0) + 1; this.tc[label]++; this.vocab.add(w); } }
    predict(text) {
      const toks = tokenize(text); const V = this.vocab.size; const total = this.dc.scam + this.dc.ham;
      const lp = {}; const contrib = {};
      for (const c of ['scam', 'ham']) {
        lp[c] = Math.log(this.dc[c] / total);
        for (const w of toks) { if (!this.vocab.has(w)) continue; const p = Math.log(((this.wc[c][w] || 0) + 1) / (this.tc[c] + V)); lp[c] += p; contrib[w] = (contrib[w] || 0) + (c === 'scam' ? p : -p); }
      }
      const diff = lp.ham - lp.scam; const p = 1 / (1 + Math.exp(Math.max(-50, Math.min(50, diff))));
      const top = Object.entries(contrib).filter(([, v]) => v > 0.6).sort((a, b) => b[1] - a[1]).slice(0, 6).map(([w]) => w);
      return { p, top, known: toks.filter(w => this.vocab.has(w)).length };
    }
  }
  const nb = new NaiveBayes();
  (global.SCAM_TRAINING || []).forEach(([label, text]) => nb.train(text, label));

  // ---------- Main analysis ----------
  function analyze(text) {
    text = (text || '').trim();
    const flags = []; const spans = []; const typeScore = {};
    if (!text) return null;

    for (const r of RULES) {
      const re = new RegExp(r.re.source, r.re.flags);
      const matches = []; let m;
      while ((m = re.exec(text))) { if (!m[0]) { re.lastIndex++; continue; } matches.push({ index: m.index, length: m[0].length, text: m[0] }); }
      if (r.id === 'shouting' && matches.length < 2) continue;
      if (matches.length) {
        const weight = Math.min(r.weight * (1 + 0.15 * (matches.length - 1)), 0.9);
        flags.push({ id: r.id, label: r.label, weight, explain: r.explain, type: r.type, evidence: [...new Set(matches.map(x => x.text.trim()))].slice(0, 3) });
        matches.forEach(x => spans.push({ ...x, label: r.label }));
        if (r.type) typeScore[r.type] = (typeScore[r.type] || 0) + weight;
      }
    }

    // URLs
    const urls = extractUrls(text).map(u => ({ ...analyzeUrl(u.raw), index: u.index, length: u.length }));
    urls.forEach(u => {
      if (u.score > 0.05) {
        flags.push({ id: 'url', label: `Contains a suspicious link (${u.host})`, weight: Math.min(u.score, 0.85), explain: u.flags.map(f => f.label).join(' · '), type: 'phishing', evidence: [u.url] });
        spans.push({ index: u.index, length: u.length, text: u.url, label: 'Suspicious link' });
        typeScore.phishing = (typeScore.phishing || 0) + u.score;
      }
    });

    // Safe signals
    const safe = [];
    for (const s of SAFE_SIGNALS) { const re = new RegExp(s.re.source, s.re.flags); if (re.test(text)) safe.push(s); }

    // Classifier
    const ml = nb.predict(text);

    // Noisy-OR combination of rule weights
    let keep = 1; flags.forEach(f => { keep *= (1 - f.weight); });
    let ruleScore = 1 - keep;
    // If an OTP warning is present, the OTP rule likely matched the warning itself
    if (safe.some(s => s.id === 'never_share')) {
      const otpFlag = flags.find(f => f.id === 'otp_request');
      if (otpFlag) { ruleScore = 1 - (keep / (1 - otpFlag.weight)); otpFlag.weight = 0; otpFlag.neutralised = true; }
    }
    safe.forEach(s => { ruleScore *= (1 - s.reduce); });

    const mlWeight = ml.known >= 3 ? 0.3 : 0.1;
    let score = ruleScore * (1 - mlWeight) + ml.p * mlWeight;
    // Very strong single signals should never be diluted below "likely scam"
    const strongest = Math.max(0, ...flags.filter(f => !f.neutralised).map(f => f.weight));
    if (strongest >= 0.55) score = Math.max(score, 0.62);
    score = Math.round(Math.max(0, Math.min(1, score)) * 100);

    let verdict, level;
    if (score >= 60) { verdict = 'Likely scam'; level = 'high'; }
    else if (score >= 30) { verdict = 'Suspicious, be careful'; level = 'medium'; }
    else { verdict = 'Looks safe'; level = 'low'; }

    const types = Object.entries(typeScore).sort((a, b) => b[1] - a[1]).filter(([, v]) => v >= 0.25).slice(0, 3).map(([k]) => ({ key: k, ...SCAM_TYPES[k] }));
    const activeFlags = flags.filter(f => !f.neutralised).sort((a, b) => b.weight - a.weight);

    return {
      score, verdict, level,
      flags: activeFlags,
      safeSignals: safe,
      urls,
      types,
      ml: { probability: Math.round(ml.p * 100), topWords: ml.top },
      spans: mergeSpans(spans),
      summary: buildSummary(score, level, activeFlags, types)
    };
  }

  function mergeSpans(spans) {
    spans.sort((a, b) => a.index - b.index || b.length - a.length);
    const out = [];
    for (const s of spans) {
      const last = out[out.length - 1];
      if (last && s.index < last.index + last.length) {
        const end = Math.max(last.index + last.length, s.index + s.length);
        last.length = end - last.index; if (!last.labels.includes(s.label)) last.labels.push(s.label);
      } else out.push({ index: s.index, length: s.length, labels: [s.label] });
    }
    return out;
  }

  function buildSummary(score, level, flags, types) {
    if (level === 'low' && !flags.length) return 'We didn\'t find common scam patterns in this message. Still, never share OTPs or PINs, and verify anything involving money through official channels.';
    const top = flags.slice(0, 3).map(f => f.label.charAt(0).toLowerCase() + f.label.slice(1));
    const t = types[0] ? ` It matches a known pattern: ${types[0].name}.` : '';
    if (level === 'high') return `This message shows strong signs of a scam: it ${joinNice(top)}.${t} Do not click links, call numbers, pay, or share any codes.`;
    if (level === 'medium') return `This message has some warning signs: it ${joinNice(top)}.${t} Verify through official channels before you act.`;
    return `Low risk, but note: it ${joinNice(top)}. Verify if in doubt.`;
  }
  function joinNice(arr) {
    const a = arr;
    if (a.length <= 1) return a.join('');
    return a.slice(0, -1).join(', ') + ' and ' + a[a.length - 1];
  }

  global.ScamEngine = { analyze, analyzeUrl, SCAM_TYPES, RULES };
})(typeof window !== 'undefined' ? window : globalThis);
