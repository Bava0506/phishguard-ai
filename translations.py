"""English / Tamil text for the UI, security warnings and explanations (Module 6)."""

LANGS = {"en": "English", "ta": "தமிழ்"}

UI = {
    "en": {
        "app_tagline": "Explainable phishing website & QR code detection",
        "home": "Home", "history": "Scan History", "admin": "Admin", "evaluation": "Model Evaluation",
        "login": "Login", "register": "Register", "logout": "Logout",
        "check_url": "Check a website URL", "enter_url": "Paste the link you want to check",
        "scan_btn": "Scan URL", "check_qr": "Check a QR code", "upload_qr": "Upload a QR code image",
        "scan_qr_btn": "Scan QR code",
        "risk_score": "Risk score", "verdict": "Verdict", "why": "Why this result?",
        "top_factors": "Most influential model factors", "download_pdf": "Download PDF report",
        "print_page": "Print this page", "scanned_url": "Scanned URL", "source": "Source",
        "date": "Date", "action": "Action", "view": "View", "delete": "Delete",
        "no_history": "You have not scanned anything yet.", "back": "Back",
        "official_domain": "Official domain", "alert": "Security alert",
        "name": "Name", "email": "Email", "password": "Password",
        "no_account": "No account yet?", "have_account": "Already registered?",
        "login_needed": "Please log in to scan links and QR codes.",
        "url_type": "Website URL", "qr_type": "QR code",
        "never_visit": "PhishGuard never opens the link - it analyses the text of the URL only.",
    },
    "ta": {
        "app_tagline": "விளக்கக்கூடிய ஃபிஷிங் இணையதளம் மற்றும் QR குறியீடு கண்டறிதல்",
        "home": "முகப்பு", "history": "ஸ்கேன் வரலாறு", "admin": "நிர்வாகம்", "evaluation": "மாதிரி மதிப்பீடு",
        "login": "உள்நுழை", "register": "பதிவு செய்", "logout": "வெளியேறு",
        "check_url": "இணையதள URL-ஐ சரிபார்", "enter_url": "சரிபார்க்க வேண்டிய இணைப்பை ஒட்டவும்",
        "scan_btn": "URL ஸ்கேன் செய்", "check_qr": "QR குறியீட்டைச் சரிபார்", "upload_qr": "QR குறியீடு படத்தைப் பதிவேற்றவும்",
        "scan_qr_btn": "QR ஸ்கேன் செய்",
        "risk_score": "ஆபத்து மதிப்பெண்", "verdict": "முடிவு", "why": "இந்த முடிவு ஏன்?",
        "top_factors": "மாதிரியில் அதிக தாக்கம் செலுத்திய காரணிகள்", "download_pdf": "PDF அறிக்கையைப் பதிவிறக்கு",
        "print_page": "இந்தப் பக்கத்தை அச்சிடு", "scanned_url": "ஸ்கேன் செய்யப்பட்ட URL", "source": "மூலம்",
        "date": "தேதி", "action": "செயல்", "view": "பார்", "delete": "நீக்கு",
        "no_history": "நீங்கள் இன்னும் எதையும் ஸ்கேன் செய்யவில்லை.", "back": "பின்செல்",
        "official_domain": "அதிகாரப்பூர்வ டொமைன்", "alert": "பாதுகாப்பு எச்சரிக்கை",
        "name": "பெயர்", "email": "மின்னஞ்சல்", "password": "கடவுச்சொல்",
        "no_account": "கணக்கு இல்லையா?", "have_account": "ஏற்கனவே பதிவு செய்துள்ளீர்களா?",
        "login_needed": "இணைப்புகளையும் QR குறியீடுகளையும் ஸ்கேன் செய்ய உள்நுழையவும்.",
        "url_type": "இணையதள URL", "qr_type": "QR குறியீடு",
        "never_visit": "PhishGuard இணைப்பைத் திறக்காது - URL-இன் எழுத்துகளை மட்டுமே பகுப்பாய்வு செய்கிறது.",
    },
}

VERDICT = {
    "en": {"safe": "Safe", "suspicious": "Suspicious", "phishing": "Phishing risk"},
    "ta": {"safe": "பாதுகாப்பானது", "suspicious": "சந்தேகத்திற்குரியது", "phishing": "ஃபிஷிங் ஆபத்து"},
}

WARNING = {
    "en": {
        "safe": "This link looks safe. Even so, never enter passwords or OTPs unless you typed the address yourself.",
        "suspicious": "This link has suspicious signs. Do not enter passwords, OTPs or bank details. Verify with the official website or app.",
        "phishing": "WARNING! This is very likely a phishing website. Do not open it and do not enter any information.",
    },
    "ta": {
        "safe": "இந்த இணைப்பு பாதுகாப்பாகத் தெரிகிறது. இருப்பினும், நீங்களே முகவரியைத் தட்டச்சு செய்தால் தவிர கடவுச்சொல் அல்லது OTP-ஐ உள்ளிட வேண்டாம்.",
        "suspicious": "இந்த இணைப்பில் சந்தேகத்திற்குரிய அறிகுறிகள் உள்ளன. கடவுச்சொல், OTP அல்லது வங்கி விவரங்களை உள்ளிட வேண்டாம். அதிகாரப்பூர்வ இணையதளம் அல்லது செயலியில் உறுதிப்படுத்துங்கள்.",
        "phishing": "எச்சரிக்கை! இது ஃபிஷிங் இணையதளமாக இருக்க அதிக வாய்ப்பு உள்ளது. இதைத் திறக்க வேண்டாம்; எந்தத் தகவலையும் உள்ளிட வேண்டாம்.",
    },
}

REASONS = {
    "trusted": {
        "en": "This is a known official domain.",
        "ta": "இது அறியப்பட்ட அதிகாரப்பூர்வ டொமைன்.",
    },
    "no_issues": {
        "en": "No significant warning signs were found in the URL.",
        "ta": "URL-இல் குறிப்பிடத்தக்க சந்தேக அறிகுறிகள் எதுவும் இல்லை.",
    },
    "ip_host": {
        "en": "The site uses a raw IP address instead of a domain name.",
        "ta": "இணையதளம் டொமைன் பெயருக்குப் பதிலாக IP முகவரியைப் பயன்படுத்துகிறது.",
    },
    "no_https": {
        "en": "The link does not use HTTPS encryption.",
        "ta": "இணைப்பு HTTPS பாதுகாப்பைப் பயன்படுத்தவில்லை.",
    },
    "long_url": {
        "en": "The URL is unusually long.",
        "ta": "URL வழக்கத்திற்கு மாறாக நீளமாக உள்ளது.",
    },
    "at_symbol": {
        "en": "The URL contains '@', which can hide the real destination.",
        "ta": "URL-இல் '@' குறியீடு உள்ளது; இது உண்மையான முகவரியை மறைக்கப் பயன்படுத்தப்படலாம்.",
    },
    "many_subdomains": {
        "en": "The domain has many subdomains, a common disguise technique.",
        "ta": "டொமைனில் அதிகமான துணை டொமைன்கள் உள்ளன; இது ஏமாற்றுவதற்கான பொதுவான உத்தி.",
    },
    "suspicious_words": {
        "en": "Suspicious words found in the link: {words}.",
        "ta": "இணைப்பில் சந்தேகத்திற்குரிய சொற்கள் உள்ளன: {words}.",
    },
    "suspicious_tld": {
        "en": "The domain ending (.{tld}) is frequently abused by attackers.",
        "ta": "இந்த டொமைன் நீட்சி (.{tld}) தாக்குதலாளர்களால் அடிக்கடி தவறாகப் பயன்படுத்தப்படுகிறது.",
    },
    "shortener": {
        "en": "This is a shortened link, so the real destination is hidden.",
        "ta": "இது சுருக்கப்பட்ட இணைப்பு; உண்மையான இலக்கு மறைக்கப்பட்டுள்ளது.",
    },
    "punycode": {
        "en": "The domain uses punycode (xn--), which can disguise look-alike characters.",
        "ta": "டொமைன் punycode (xn--) பயன்படுத்துகிறது; இது போலி எழுத்துகளை மறைக்கலாம்.",
    },
    "many_hyphens": {
        "en": "The domain contains many hyphens.",
        "ta": "டொமைனில் அதிகமான ஹைபன்கள் உள்ளன.",
    },
    "many_digits": {
        "en": "A large share of the URL is made up of digits.",
        "ta": "URL-இல் பெரும்பகுதி எண்களால் ஆனது.",
    },
    "port": {
        "en": "An unusual port number is used.",
        "ta": "வழக்கத்திற்கு மாறான போர்ட் எண் பயன்படுத்தப்படுகிறது.",
    },
    "double_slash": {
        "en": "The path contains '//', which can be used for hidden redirects.",
        "ta": "பாதையில் '//' உள்ளது; இது மறைமுகத் திசைதிருப்பலுக்குப் பயன்படலாம்.",
    },
    "brand_keyword": {
        "en": "The name '{brand}' appears, but this is not the official domain (official: {official}).",
        "ta": "'{brand}' என்ற பெயர் உள்ளது, ஆனால் இது அதிகாரப்பூர்வ டொமைன் அல்ல (அதிகாரப்பூர்வம்: {official}).",
    },
    "upi_not_pay": {
        "en": "This UPI link is a '{action}' request, not a normal payment. These are used to pull money from you.",
        "ta": "இந்த UPI இணைப்பு சாதாரண பணம் செலுத்தல் அல்ல, '{action}' கோரிக்கை. இது உங்களிடமிருந்து பணம் எடுக்கப் பயன்படலாம்.",
    },
    "upi_bad_vpa": {
        "en": "The payee UPI ID is missing or badly formed.",
        "ta": "பெறுநரின் UPI ஐடி இல்லை அல்லது தவறான வடிவில் உள்ளது.",
    },
    "upi_unknown_handle": {
        "en": "The UPI handle '@{handle}' is not a commonly used bank handle.",
        "ta": "UPI கையாளுதல் '@{handle}' பொதுவாகப் பயன்படுத்தப்படும் வங்கி கையாளுதல் அல்ல.",
    },
    "upi_no_name": {
        "en": "The QR code has no payee name, so you cannot verify who you are paying.",
        "ta": "QR குறியீட்டில் பெறுநர் பெயர் இல்லை; யாருக்குப் பணம் செலுத்துகிறீர்கள் என்பதை உறுதிப்படுத்த முடியாது.",
    },
    "upi_amount": {
        "en": "The QR code pre-fills an amount (Rs. {amount}). Check it is what you expected to pay.",
        "ta": "QR குறியீடு தொகையை (ரூ. {amount}) முன்கூட்டியே நிரப்புகிறது. இது நீங்கள் செலுத்த வேண்டிய தொகைதானா என சரிபார்க்கவும்.",
    },
    "upi_bad_words": {
        "en": "The payee name or note contains scam-style words: {words}.",
        "ta": "பெறுநர் பெயர் அல்லது குறிப்பில் மோசடி சொற்கள் உள்ளன: {words}.",
    },
    "upi_notice": {
        "en": "Scanning this code sends money to '{payee}'. You never need a UPI PIN to receive money.",
        "ta": "இந்த குறியீட்டை ஸ்கேன் செய்தால் '{payee}' என்பவருக்குப் பணம் செல்லும். பணம் பெற UPI PIN தேவையில்லை.",
    },
    "brand_lookalike": {
        "en": "The domain imitates the brand '{brand}' with altered spelling (official: {official}).",
        "ta": "இந்த டொமைன் '{brand}' பிராண்டை மாற்றிய எழுத்துகளால் போலியாகப் பின்பற்றுகிறது (அதிகாரப்பூர்வம்: {official}).",
    },
}


def t(key: str, lang: str = "en") -> str:
    return UI.get(lang, UI["en"]).get(key) or UI["en"].get(key, key)


def verdict_text(label: str, lang: str = "en") -> str:
    return VERDICT.get(lang, VERDICT["en"]).get(label, label)


def warning_text(label: str, lang: str = "en") -> str:
    return WARNING.get(lang, WARNING["en"]).get(label, "")


def render_reason(reason: dict, lang: str = "en") -> str:
    entry = REASONS.get(reason["code"])
    if not entry:
        return reason["code"]
    text = entry.get(lang) or entry["en"]
    try:
        return text.format(**reason.get("params", {}))
    except (KeyError, IndexError):
        return text
