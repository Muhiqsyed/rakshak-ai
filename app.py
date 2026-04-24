from flask import Flask, request, jsonify
from twilio.twiml.messaging_response import MessagingResponse
import anthropic
import os
import re

app = Flask(__name__)
anthropic_client = anthropic.Anthropic(api_key=os.environ.get("ANTHROPIC_API_KEY"))

SYSTEM_PROMPT = """You are Rakshak AI, a fraud detection system for Indian users on WhatsApp/Telegram.
Analyze the message and respond ONLY in this exact format (nothing else, no extra text):

Risk Score: <number>%
Risk Level: <Low/Medium/High>
Reason: <very short reason, max 10 words>
Advice: <very short safety instruction, max 10 words>

Rules:
- High risk (70-100%): links, urgency, prizes, OTP requests, bank threats, Aadhaar/PAN, KYC fraud, government impersonation
- Medium risk (35-69%): suspicious tone, vague offers, partial red flags
- Low risk (0-34%): normal conversation, no red flags
- Consider Indian scam patterns: KYC fraud, UPI scams, lottery fraud, job scams, fake bank alerts"""

WELCOME_MSG = """🛡️ *Rakshak AI — Scam Detection Bot*

Send me any suspicious message and I'll analyze it instantly!

*How to use:*
Type: `check <suspicious message>`

*Example:*
`check You won ₹50,000! Click this link now!`

I'll reply with:
• Risk Score (0–100%)
• Risk Level (Low / Medium / High)
• Reason
• Safety Advice

Stay safe! 🙏"""


def analyze_message(message):
    try:
        response = anthropic_client.messages.create(
            model="claude-sonnet-4-20250514",
            max_tokens=1000,
            system=SYSTEM_PROMPT,
            messages=[{"role": "user", "content": f"Analyze this message for fraud: \"{message}\""}]
        )
        return response.content[0].text.strip()
    except Exception as e:
        return f"Risk Score: 50%\nRisk Level: Medium\nReason: AI unavailable, be cautious\nAdvice: Verify sender manually"


def parse_analysis(raw):
    score_match  = re.search(r'Risk Score:\s*(\d+)', raw, re.IGNORECASE)
    level_match  = re.search(r'Risk Level:\s*(Low|Medium|High)', raw, re.IGNORECASE)
    reason_match = re.search(r'Reason:\s*(.+)', raw, re.IGNORECASE)
    advice_match = re.search(r'Advice:\s*(.+)', raw, re.IGNORECASE)
    return {
        "score":  int(score_match.group(1))        if score_match  else 50,
        "level":  level_match.group(1).capitalize() if level_match  else "Medium",
        "reason": reason_match.group(1).strip()     if reason_match else "Unable to determine",
        "advice": advice_match.group(1).strip()     if advice_match else "Exercise caution",
    }


def format_reply(data, original_msg):
    score = data["score"]
    level = data["level"].upper()
    filled = round(score / 10)
    bar = "█" * filled + "░" * (10 - filled)
    emoji   = {"HIGH": "🚨", "MEDIUM": "⚠️", "LOW": "✅"}.get(level, "⚠️")
    l_emoji = {"HIGH": "🔴", "MEDIUM": "🟡", "LOW": "🟢"}.get(level, "🟡")
    preview = original_msg[:60] + "..." if len(original_msg) > 60 else original_msg
    return (
        f"{emoji} *Rakshak AI — Fraud Analysis*\n"
        f"━━━━━━━━━━━━━━━━━━━━\n"
        f"📨 *Message:*\n_{preview}_\n\n"
        f"━━━━━━━━━━━━━━━━━━━━\n"
        f"📊 *Risk Score:* {score}%\n{bar}\n\n"
        f"{l_emoji} *Risk Level:* {level}\n\n"
        f"📋 *Reason:* {data['reason']}\n\n"
        f"💡 *Advice:* {data['advice']}\n"
        f"━━━━━━━━━━━━━━━━━━━━\n"
        f"🛡️ _Stay safe with Rakshak AI_"
    )


@app.route("/webhook", methods=["POST"])
def webhook():
    incoming = request.form.get("Body", "").strip()
    resp = MessagingResponse()
    msg  = resp.message()
    low  = incoming.lower()

    if low in ["hi","hello","hey","start","hii","helo"]:
        msg.body(WELCOME_MSG)
    elif low in ["help","?","/help"]:
        msg.body("Send: `check <message>` to analyze any suspicious text.\nExample:\n`check You won ₹1 lakh! Click now!`")
    elif low.startswith("check "):
        text = incoming[6:].strip()
        if not text:
            msg.body("⚠️ Please add a message after 'check'.\nExample: `check You won ₹50,000!`")
        else:
            raw    = analyze_message(text)
            parsed = parse_analysis(raw)
            msg.body(format_reply(parsed, text))
    else:
        # Auto-detect obvious scam keywords even without "check"
        triggers = ["click","otp","bank","won","prize","urgent","kyc","verify",
                    "account","reward","lottery","claim","bit.ly","http","₹",
                    "lakh","crore","aadhaar","pan card","suspend"]
        if any(k in low for k in triggers):
            raw    = analyze_message(incoming)
            parsed = parse_analysis(raw)
            msg.body("🤖 _Suspicious content detected — auto-analyzing..._\n\n" + format_reply(parsed, incoming))
        else:
            msg.body("🛡️ *Rakshak AI*\n\nTo scan a message type:\n`check <suspicious message>`\n\nType `help` for info.")

    return str(resp)


# JSON API endpoint (for web demo / testing without Twilio)
@app.route("/analyze", methods=["POST"])
def analyze_api():
    data = request.get_json()
    text = data.get("message","").strip()
    if not text:
        return jsonify({"error": "No message provided"}), 400
    raw    = analyze_message(text)
    parsed = parse_analysis(raw)
    return jsonify(parsed)


@app.route("/", methods=["GET"])
def health():
    return jsonify({"status": "Rakshak AI running 🛡️", "version": "1.0.0"})


if __name__ == "__main__":
    port = int(os.environ.get("PORT", 5000))
    app.run(host="0.0.0.0", port=port, debug=False)
