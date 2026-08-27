from flask import Flask, request, jsonify, send_from_directory
import re
from urllib.parse import urlsplit

app = Flask(__name__)

MAX_MESSAGE_LENGTH = 10000
MAX_URL_LENGTH = 2048


# ==========================================
# RISK LEVEL
# ==========================================

def get_risk_level(score):

    if score >= 75:
        return "Very High Risk"

    if score >= 50:
        return "High Risk"

    if score >= 25:
        return "Suspicious"

    return "Low Risk"


# ==========================================
# MESSAGE SCAM RULES
# ==========================================

MESSAGE_RULES = [

    (
        "Urgency",
        12,
        [
            "urgent",
            "act now",
            "immediately",
            "right now",
            "last chance",
            "final warning",
            "expires today",
            "within 24 hours",
            "respond immediately"
        ],
        "The message tries to pressure you into acting quickly."
    ),

    (
        "Money request",
        18,
        [
            "send money",
            "bank transfer",
            "gift card",
            "bitcoin",
            "crypto",
            "cryptocurrency",
            "wire transfer",
            "pay a fee",
            "make a payment",
            "send payment"
        ],
        "The message appears to request money or an unusual payment."
    ),

    (
        "Sensitive information",
        20,
        [
            "password",
            "verification code",
            "security code",
            "one time code",
            "one-time code",
            "otp",
            "bank details",
            "card number",
            "sort code",
            "account number",
            "pin number"
        ],
        "The message asks for information that should normally be kept private."
    ),

    (
        "Threat",
        18,
        [
            "you will be arrested",
            "arrest",
            "police",
            "legal action",
            "court",
            "fine",
            "prosecution",
            "account will be closed",
            "account suspended"
        ],
        "The sender may be using fear or threats to make you act."
    ),

    (
        "Prize or lottery",
        15,
        [
            "you have won",
            "you won",
            "winner",
            "prize",
            "lottery",
            "congratulations",
            "claim your prize"
        ],
        "Unexpected prizes and lottery claims are commonly used in scams."
    ),

    (
        "Impersonation",
        10,
        [
            "your bank",
            "hmrc",
            "paypal",
            "microsoft",
            "amazon",
            "government",
            "royal mail"
        ],
        "The message may be pretending to represent a trusted organisation."
    ),

    (
        "Login request",
        12,
        [
            "click here",
            "click the link",
            "login now",
            "log in now",
            "verify your account",
            "verify now",
            "sign in"
        ],
        "The message encourages you to click a link or sign in."
    ),

    (
        "Secret or unusual request",
        10,
        [
            "keep this secret",
            "don't tell anyone",
            "do not tell anyone",
            "keep this between us"
        ],
        "Scammers may ask victims to keep unusual requests secret."
    ),

    # --------------------------------------
    # NEW CALLBACK PROTECTION
    # --------------------------------------

    (
        "Callback request",
        15,
        [
            "call us",
            "call me",
            "call now",
            "call immediately",
            "call straight away",
            "contact us by phone",
            "contact us on",
            "speak to an agent",
            "speak to someone",
            "give us a call",
            "please call",
            "ring us",
            "ring me"
        ],
        "The message asks you to make a phone call. Scammers sometimes use calls to continue a scam after gaining your trust."
    ),

    (
        "Urgent callback",
        15,
        [
            "call immediately",
            "call now",
            "call straight away",
            "call within",
            "you must call",
            "please call urgently"
        ],
        "The message combines a phone call request with urgency or pressure."
    ),

    (
        "Phone verification",
        15,
        [
            "verify by phone",
            "verify over the phone",
            "confirm by phone",
            "confirm over the phone",
            "verify your account by phone",
            "security check by phone"
        ],
        "The message asks you to verify information over the phone."
    )
]


# ==========================================
# FIND URLS
# ==========================================

def find_urls(text):

    pattern = r'https?://[^\s<>"\']+'

    return re.findall(
        pattern,
        text,
        re.IGNORECASE
    )


# ==========================================
# MESSAGE ANALYSIS
# ==========================================

def analyse_message(message):

    text = message.lower()

    score = 0

    warnings = []

    triggered_categories = set()


    # --------------------------------------
    # NORMAL SCAM RULES
    # --------------------------------------

    for category, points, keywords, explanation in MESSAGE_RULES:

        for keyword in keywords:

            if keyword in text:

                if category not in triggered_categories:

                    score += points

                    warnings.append({
                        "category": category,
                        "message": explanation
                    })

                    triggered_categories.add(category)

                break


    # --------------------------------------
    # URL DETECTION
    # --------------------------------------

    urls = find_urls(message)

    if urls:

        score += 8

        warnings.append({
            "category": "Link detected",
            "message":
                "The message contains a clickable website link."
        })


    # --------------------------------------
    # PHONE NUMBER DETECTION
    # --------------------------------------

    phone_pattern = (
        r'(?<!\d)'
        r'(?:\+44\s?|\(?0)'
        r'(?:\d[\s().-]?){9,10}\d'
        r'(?!\d)'
    )

    phone_numbers = re.findall(
        phone_pattern,
        message
    )

    if phone_numbers:

        score += 5

        warnings.append({
            "category":
                "Phone number detected",

            "message":
                "The message contains a phone number. Do not assume the number is genuine because the message contains a legitimate-looking website."
        })


    # --------------------------------------
    # CALLBACK + WEBSITE
    # --------------------------------------

    callback_detected = any(

        keyword in text

        for keyword in [

            "call us",
            "call me",
            "call now",
            "call immediately",
            "call straight away",
            "give us a call",
            "please call",
            "ring us",
            "contact us on",
            "speak to an agent",
            "you must call"

        ]

    )


    if callback_detected and urls:

        score += 12

        warnings.append({
            "category":
                "Website + callback combination",

            "message":
                "The message contains a website link and asks you to make a phone call. A legitimate website does not prove that the phone number or message is genuine."
        })


    # --------------------------------------
    # CALLBACK + PRESSURE
    # --------------------------------------

    if callback_detected and any(

        phrase in text

        for phrase in [

            "urgent",
            "immediately",
            "act now",
            "call now",
            "call immediately",
            "you must call",
            "final warning"

        ]

    ):

        score += 10

        warnings.append({
            "category":
                "Pressure to call",

            "message":
                "The message combines a callback request with pressure to act quickly."
        })


    # --------------------------------------
    # CAPITAL LETTERS
    # --------------------------------------

    letters = re.findall(
        r'[A-Za-z]',
        message
    )

    capitals = re.findall(
        r'[A-Z]',
        message
    )


    if len(letters) >= 20:

        capital_ratio = (
            len(capitals) /
            len(letters)
        )

        if capital_ratio > 0.35:

            score += 5

            warnings.append({
                "category":
                    "Excessive capitals",

                "message":
                    "The message uses an unusually large number of capital letters."
            })


    # --------------------------------------
    # EXCLAMATION MARKS
    # --------------------------------------

    if message.count("!") >= 3:

        score += 4

        warnings.append({
            "category":
                "Pressure language",

            "message":
                "The message uses several exclamation marks."
        })


    # --------------------------------------
    # SCORE LIMIT
    # --------------------------------------

    score = min(
        score,
        100
    )


    # --------------------------------------
    # SUMMARY
    # --------------------------------------

    if score >= 75:

        summary = (
            "This message contains several strong scam indicators. "
            "Avoid sending money, sharing sensitive information, or calling numbers provided in the message."
        )

    elif score >= 50:

        summary = (
            "This message contains multiple warning signs. "
            "Verify the sender independently before taking action."
        )

    elif score >= 25:

        summary = (
            "Some suspicious patterns were detected. "
            "Treat this message cautiously."
        )

    else:

        summary = (
            "No major scam patterns were detected. "
            "A low score does not prove that a message is genuine."
        )


    # --------------------------------------
    # RECOMMENDATIONS
    # --------------------------------------

    recommendations = [

        "Do not share passwords, PINs or verification codes.",

        "Do not send money based only on a message.",

        "Do not assume a phone number is genuine because the message contains a legitimate website.",

        "If you need to contact an organisation, find its contact number independently using its official website, app, statement or bank card.",

        "Do not let a caller pressure you into staying on the phone or making an immediate payment."

    ]


    return {

        "type":
            "message",

        "risk_score":
            score,

        "risk_level":
            get_risk_level(score),

        "summary":
            summary,

        "warning_signs":
            warnings,

        "urls":
            urls,

        "phone_numbers":
            phone_numbers,

        "recommendations":
            recommendations

    }


# ==========================================
# URL ANALYSIS
# ==========================================

def analyse_url(original_url):

    url = original_url.strip()

    score = 0

    warnings = []


    # --------------------------------------
    # ADD HTTPS
    # --------------------------------------

    if not re.match(
        r'^https?://',
        url,
        re.IGNORECASE
    ):

        url = "https://" + url


    # --------------------------------------
    # PARSE
    # --------------------------------------

    try:

        parsed = urlsplit(url)

        hostname = parsed.hostname

    except Exception:

        return {

            "type":
                "url",

            "risk_score":
                100,

            "risk_level":
                "Very High Risk",

            "domain":
                "Invalid URL",

            "warnings": [
                "The URL could not be interpreted."
            ],

            "recommendations": [
                "Do not open this URL."
            ]

        }


    if not hostname:

        return {

            "type":
                "url",

            "risk_score":
                100,

            "risk_level":
                "Very High Risk",

            "domain":
                "No valid domain",

            "warnings": [
                "No valid domain was found."
            ],

            "recommendations": [
                "Do not open this URL."
            ]

        }


    hostname = hostname.lower()


    # --------------------------------------
    # HTTPS
    # --------------------------------------

    if parsed.scheme.lower() != "https":

        score += 15

        warnings.append(
            "The URL does not use HTTPS."
        )


    # --------------------------------------
    # IP ADDRESS
    # --------------------------------------

    if re.fullmatch(
        r'\d{1,3}(\.\d{1,3}){3}',
        hostname
    ):

        score += 25

        warnings.append(
            "The URL uses an IP address instead of a normal domain."
        )


    # --------------------------------------
    # SHORTENED URL
    # --------------------------------------

    shorteners = {

        "bit.ly",
        "tinyurl.com",
        "t.co",
        "goo.gl",
        "ow.ly",
        "is.gd",
        "cutt.ly",
        "buff.ly"

    }


    if hostname in shorteners:

        score += 20

        warnings.append(
            "This is a shortened URL, so the final destination is hidden."
        )


    # --------------------------------------
    # SUSPICIOUS WORDS
    # --------------------------------------

    suspicious_words = [

        "verify",
        "verification",
        "secure",
        "security",
        "account",
        "login",
        "signin",
        "payment",
        "wallet",
        "update",
        "confirm",
        "claim",
        "prize",
        "password"

    ]


    found_words = []


    for word in suspicious_words:

        if word in hostname:

            found_words.append(word)


    if found_words:

        score += min(
            len(found_words) * 7,
            21
        )

        warnings.append(
            "The domain contains potentially suspicious terms: "
            + ", ".join(found_words)
            + "."
        )


    # --------------------------------------
    # MANY SUBDOMAINS
    # --------------------------------------

    if len(hostname.split(".")) >= 5:

        score += 15

        warnings.append(
            "The domain contains an unusually large number of subdomains."
        )


    # --------------------------------------
    # LONG DOMAIN
    # --------------------------------------

    if len(hostname) > 45:

        score += 10

        warnings.append(
            "The domain name is unusually long."
        )


    # --------------------------------------
    # @ SYMBOL
    # --------------------------------------

    if "@" in parsed.netloc:

        score += 25

        warnings.append(
            "The URL contains an @ symbol, which can sometimes disguise the actual destination."
        )


    # --------------------------------------
    # PORT
    # --------------------------------------

    try:

        port = parsed.port

    except ValueError:

        port = None

        score += 20

        warnings.append(
            "The URL contains an invalid port."
        )


    if port:

        if port not in [80, 443]:

            score += 15

            warnings.append(
                "The URL uses an unusual network port."
            )


    # --------------------------------------
    # HYPHENS
    # --------------------------------------

    if hostname.count("-") >= 3:

        score += 10

        warnings.append(
            "The domain contains several hyphens."
        )


    # --------------------------------------
    # PUNYCODE
    # --------------------------------------

    if "xn--" in hostname:

        score += 20

        warnings.append(
            "The domain uses punycode, which can sometimes appear in lookalike domains."
        )


    # --------------------------------------
    # LONG PATH
    # --------------------------------------

    if len(parsed.path) > 100:

        score += 5

        warnings.append(
            "The URL contains an unusually long path."
        )


    # --------------------------------------
    # LONG QUERY
    # --------------------------------------

    if len(parsed.query) > 150:

        score += 5

        warnings.append(
            "The URL contains a large amount of query data."
        )


    score = min(
        score,
        100
    )


    # --------------------------------------
    # URL RECOMMENDATIONS
    # --------------------------------------

    if score >= 75:

        first_recommendation = (
            "Avoid opening this URL."
        )

    elif score >= 50:

        first_recommendation = (
            "Treat this URL with high caution."
        )

    elif score >= 25:

        first_recommendation = (
            "Verify the domain independently before visiting."
        )

    else:

        first_recommendation = (
            "No major structural warning signs were detected."
        )


    return {

        "type":
            "url",

        "risk_score":
            score,

        "risk_level":
            get_risk_level(score),

        "domain":
            hostname,

        "url":
            url,

        "warnings":
            warnings,

        "recommendations": [

            first_recommendation,

            "Never enter passwords or payment information unless you have verified the website.",

            "A technical URL check cannot prove that a website is legitimate."

        ]

    }


# ==========================================
# HOME PAGE
# ==========================================

@app.route("/")
def home():

    return send_from_directory(
        ".",
        "index.html"
    )


# ==========================================
# MESSAGE API
# ==========================================

@app.route(
    "/check",
    methods=["POST"]
)
def check_message():

    data = request.get_json(
        silent=True
    )


    if not data:

        return jsonify({
            "error":
                "No data received."
        }), 400


    message = str(
        data.get(
            "message",
            ""
        )
    ).strip()


    if not message:

        return jsonify({
            "error":
                "Please enter a message."
        }), 400


    if len(message) > MAX_MESSAGE_LENGTH:

        return jsonify({
            "error":
                "Message is too long."
        }), 400


    return jsonify(
        analyse_message(message)
    )


# ==========================================
# URL API
# ==========================================

@app.route(
    "/check-url",
    methods=["POST"]
)
def check_url():

    data = request.get_json(
        silent=True
    )


    if not data:

        return jsonify({
            "error":
                "No data received."
        }), 400


    url = str(
        data.get(
            "url",
            ""
        )
    ).strip()


    if not url:

        return jsonify({
            "error":
                "Please enter a URL."
        }), 400


    if len(url) > MAX_URL_LENGTH:

        return jsonify({
            "error":
                "URL is too long."
        }), 400


    return jsonify(
        analyse_url(url)
    )


# ==========================================
# START SERVER
# ==========================================

if __name__ == "__main__":

    app.run(
        host="127.0.0.1",
        port=5000,
        debug=True
    )
