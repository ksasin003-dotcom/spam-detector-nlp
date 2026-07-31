import re
import numpy as np
import streamlit as st
import streamlit.components.v1 as components
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.naive_bayes import MultinomialNB


# Page Configuration

st.set_page_config(
    page_title="Advanced Safety & Phishing Detector",
    layout="centered"
)


# Kinetic Energy Absorbing Suit Canvas & CSS

kinetic_suit_bg_html = """
<style>
  body {
    margin: 0;
    overflow: hidden;
    background-color: #030206;
  }
  canvas {
    position: fixed;
    top: 0;
    left: 0;
    width: 100vw;
    height: 100vh;
    z-index: -1;
  }
</style>
<canvas id="kineticCanvas"></canvas>
<script>
  const canvas = document.getElementById('kineticCanvas');
  const ctx = canvas.getContext('2d');

  function resizeCanvas() {
    canvas.width = window.innerWidth;
    canvas.height = window.innerHeight;
  }
  resizeCanvas();
  window.addEventListener('resize', resizeCanvas);

  // Geometric nodes simulating Vibranium kinetic energy pulse lines
  const nodes = [];
  const nodeCount = 45;

  for (let i = 0; i < nodeCount; i++) {
    nodes.push({
      x: Math.random() * window.innerWidth,
      y: Math.random() * window.innerHeight,
      vx: (Math.random() - 0.5) * 0.8,
      vy: (Math.random() - 0.5) * 0.8,
      radius: Math.random() * 2 + 1,
      energy: Math.random() * Math.PI * 2
    });
  }

  function draw() {
    // Dark Vibranium Suit weave base
    ctx.fillStyle = 'rgba(3, 2, 6, 0.25)';
    ctx.fillRect(0, 0, canvas.width, canvas.height);

    // Update node positions and pulsating kinetic energy intensity
    for (let i = 0; i < nodes.length; i++) {
      let n = nodes[i];
      n.x += n.vx;
      n.y += n.vy;
      n.energy += 0.03;

      if (n.x < 0 || n.x > canvas.width) n.vx *= -1;
      if (n.y < 0 || n.y > canvas.height) n.vy *= -1;

      // Draw connecting energy strands when nodes come close
      for (let j = i + 1; j < nodes.length; j++) {
        let n2 = nodes[j];
        let dist = Math.hypot(n.x - n2.x, n.y - n2.y);

        if (dist < 180) {
          let alpha = (1 - dist / 180) * (0.3 + 0.3 * Math.sin(n.energy));
          ctx.strokeStyle = `rgba(191, 0, 255, ${alpha})`;
          ctx.lineWidth = 1.2;
          ctx.beginPath();
          ctx.moveTo(n.x, n.y);
          ctx.lineTo(n2.x, n2.y);
          ctx.stroke();
        }
      }

      // Draw Glowing Kinetic Energy Nodes
      let glow = 0.5 + 0.5 * Math.sin(n.energy);
      ctx.fillStyle = `rgba(191, 0, 255, ${glow})`;
      ctx.shadowBlur = 12 * glow;
      ctx.shadowColor = '#bf00ff';
      ctx.beginPath();
      ctx.arc(n.x, n.y, n.radius, 0, Math.PI * 2);
      ctx.fill();
    }
  }

  setInterval(draw, 30);
</script>
"""

# Render Background Animation
components.html(kinetic_suit_bg_html, height=0, width=0)

# Apply Black Panther Kinetic Suit Overrides 
st.markdown(
    """
    <style>
    /* Dark Vibranium Base with Vibrant Neon Purple Glowing Grid Lines */
    .stApp {
        background-color: #030206 !important;
        background-image: 
            radial-gradient(circle at 50% 50%, rgba(191, 0, 255, 0.12) 0%, transparent 60%),
            linear-gradient(0deg, rgba(191, 0, 255, 0.25) 1px, transparent 1px),
            linear-gradient(90deg, rgba(191, 0, 255, 0.25) 1px, transparent 1px) !important;
        background-size: 100% 100%, 28px 28px, 28px 28px !important;
    }

    /* Regular text / main title inherit normal white without glow */
    h1, p, label, .stMarkdown {
        color: #ffffff !important;
        text-shadow: none !important;
    }

    /* Subheaders with Kinetic Purple Energy Glow */
    h2, h3 {
        color: #bf00ff !important;
        text-shadow: 0 0 10px #bf00ff, 0 0 20px #8a00e6 !important;
    }

    /* Textbox with Vibranium Border & Energy Glow */
    .stTextArea textarea {
        background-color: #0a0614 !important;
        color: #f3e8ff !important;
        border: 2px solid #bf00ff !important;
        box-shadow: 0 0 14px rgba(191, 0, 255, 0.45) !important;
        border-radius: 8px !important;
    }
    .stTextArea textarea:focus {
        border-color: #c084fc !important;
        box-shadow: 0 0 22px #bf00ff, inset 0 0 10px rgba(191, 0, 255, 0.3) !important;
    }

    /* Primary Button styled with Kinetic Energy Pulsing Accent */
    .stButton > button {
        background-color: #120620 !important;
        color: #bf00ff !important;
        border: 1px solid #bf00ff !important;
        border-radius: 8px !important;
        font-weight: 600 !important;
        transition: all 0.3s ease-in-out !important;
    }
    .stButton > button:hover {
        background-color: #bf00ff !important;
        color: #030206 !important;
        box-shadow: 0 0 20px #bf00ff, 0 0 35px #8a00e6 !important;
        transform: translateY(-1px);
    }
    </style>
    """,
    unsafe_allow_html=True
)


# Advanced Heuristic Risk & Immunity Engine

def analyze_heuristic_risk(text):
    text_lower = text.lower()
    flags = []
    risk_score = 0.0

    otp_pattern = re.search(r'(\bcode\b|\botp\b|\bverification\b|\bpin\b).*\b\d{4,8}\b', text_lower)
    bank_alert_pattern = re.search(r'(\bcard ending in\b|\bdebit of\b|\bauthorized on\b|\bcard ending\b)', text_lower)
    travel_pattern = re.search(r'(\bflight\b|\bboarding\b|\bgate\b).*\b(on time|delayed|starts|begins)\b', text_lower)
    delivery_pattern = re.search(r'(\border\b|\bpackage\b|\bparcel\b).*\b(delivered|front door|porch)\b', text_lower)

    suspicious_link_pattern = re.search(r'(bit\.ly|tinyurl\.com|t\.co|goo\.gl|ow\.ly|is\.gd|buff\.ly|[a-zA-Z0-9-]+\.(xyz|link|info|biz|site))', text_lower)
    has_any_link = re.search(r'https?://|www\.', text_lower)

    is_official_message = (otp_pattern or bank_alert_pattern or travel_pattern or delivery_pattern) and not suspicious_link_pattern

    if is_official_message and not has_any_link:
        return -0.20, ["Legitimate Official Transactional Message"]

    if suspicious_link_pattern:
        risk_score += 0.50
        flags.append("Contains shortened / suspicious link")
    elif has_any_link:
        risk_score += 0.35
        flags.append("Contains embedded link / URL")

    financial_terms = ['invoice', 'receipt', 'payment', 'subscription', 'refund', 'authorized', '$', 'charge', 'billing']
    fin_matches = [word for word in financial_terms if word in text_lower]
    if len(fin_matches) >= 2 or ('$' in text and any(w in text_lower for w in ['refund', 'charge', 'payment'])):
        risk_score += 0.25
        flags.append("Financial / Billing language pattern")

    action_terms = ['verify', 'confirm', 'update', 'acknowledge', 'click', 'login', 'access', 'dashboard']
    action_matches = [word for word in action_terms if word in text_lower]
    if len(action_matches) >= 2:
        risk_score += 0.25
        flags.append("Call-to-action / Verification request")

    phish_contexts = ['handbook', 'policy', 'proposal', 'rescheduled', 'discrepancy', 'bounced']
    if any(ctx in text_lower for ctx in phish_contexts) and (has_any_link or len(action_matches) >= 1):
        risk_score += 0.25
        flags.append("Sophisticated workplace/phishing context")

    return min(risk_score, 0.85), flags


# Load & Train ML Model

@st.cache_resource
def load_model():
    sample_texts = [
        "Hey, how are you doing today?",
        "Are we still meeting for lunch later?",
        "Please let me know when you receive the file.",
        "Hi, just checking in to see if you are available.",
        "Thanks for the update, appreciate it!",
        "Can you send me the report by end of day?",
        "Good morning! Hope you have a great day.",
        "Can you pick up some milk on your way home tonight?",
        "Happy birthday! Hope you have an awesome celebration today.",
        "I sent the document over email, let me know your thoughts.",
        "Are you free for a quick call to discuss the project details?",
        "Your security verification code is 482910. Do not share this code with anyone.",
        "Your flight DL104 to New York is on time. Gate boarding starts at 3:15 PM.",
        "Bank Alert: A debit of $45.20 was made at Target on card ending in 4021.",
        "Your doctor's appointment is confirmed for tomorrow at 10:00 AM with Dr. Smith.",
        "Your Amazon package has been delivered to your front door or porch.",
        "Your prescription is ready for pickup at CVS Pharmacy.",
        "Your Uber driver is arriving in 2 minutes in a silver Toyota Camry.",
        "Payroll update: Your monthly direct deposit paystub is now available on the company portal.",
        "Win a free iPhone now! Click here to claim your prize.",
        "URGENT: Your bank account is compromised. Call now.",
        "Congratulations! You won $1000 cash card! Reply WIN.",
        "Get cheap loans instantly with 0% interest! Click link.",
        "Claim your free gift card before offer expires today!",
        "Hi, I reviewed the project proposal. I noticed a discrepancy in the financial breakdown. Review attached at http://bit.ly/doc-check",
        "Thank you for your payment. Your Cloud Storage renewal of $149.99 was processed. To request a refund visit http://my-account-manage.com",
        "Hey Sarah, tried sending those notes from the conference but it bounced. Confirm your email details here: http://tinyurl.com/confirm-note",
        "Please note the updated employee handbook and hybrid work policy are available. Acknowledge policy at http://company-portal.net/login",
        "Your parcel delivery failed due to incomplete address. Update details immediately at http://bit.ly/delivery-update",
        "FINAL NOTICE: Tax refund of $450 pending. Verify details now to receive payment at http://tax-verify.org",
        "You have 1 unread important message! Access your inbox at http://bit.ly/fake-link"
    ]
    labels = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1]
    
    vectorizer = TfidfVectorizer(stop_words='english', lowercase=True, ngram_range=(1, 2))
    X = vectorizer.fit_transform(sample_texts)
    model = MultinomialNB()
    model.fit(X, labels)
    return vectorizer, model

vectorizer, model = load_model()

# Main UI

st.title("Advanced Safety & Phishing Detector")
st.write("Analyze text for spam risks, phishing links, and official message authentication.")

user_message = st.text_area(
    "Enter the message you want to check:",
    placeholder="Paste any message, email, or notification text here...",
    height=130
)

if st.button("Analyze Message Safety", type="primary"):
    if not user_message.strip():
        st.warning("Please enter a message to analyze.")
    else:
        transformed_input = vectorizer.transform([user_message])
        probabilities = model.predict_proba(transformed_input)[0]
        
        classes = list(model.classes_)
        safe_index = classes.index(0) if 0 in classes else 0
        base_safe_prob = probabilities[safe_index]

        heuristic_penalty, detected_flags = analyze_heuristic_risk(user_message)
        final_safe_prob = max(0.0, min(1.0, base_safe_prob - heuristic_penalty))
        safe_percentage = int(final_safe_prob * 100)

        if 0 <= safe_percentage <= 49:
            category = "High Risk / Spam / Phishing"
            color = "#FF4B4B"
            bg_color = "rgba(255, 75, 75, 0.25)"
            banner_func = st.error
        elif 50 <= safe_percentage <= 75:
            category = "Moderate Risk / Exercise Caution"
            color = "#FFAA00"
            bg_color = "rgba(255, 170, 0, 0.25)"
            banner_func = st.warning
        else:
            category = "Trustable / Safe"
            color = "#00C851"
            bg_color = "rgba(0, 200, 81, 0.25)"
            banner_func = st.success

        st.markdown("---")
        st.subheader("Analysis Results")
        banner_func(f"**Safety Score: {safe_percentage}%** — Classified as **{category}**")
        st.progress(safe_percentage / 100)

        st.markdown(
            f"""
            <div style="
                padding: 18px;
                border-radius: 12px;
                background-color: {bg_color};
                border: 2px solid {color};
                box-shadow: 0 0 15px {color}88;
                text-align: center;
                margin-top: 10px;
            ">git remote add origin https://github.com/YOUR-USERNAME/YOUR-REPOSITORY-NAME.git
                <span style="font-size: 26px; font-weight: bold; color: {color};">
                    {safe_percentage}% Safe
                </span>
                <p style="margin: 5px 0 0 0; font-size: 16px; color: #FFFFFF;">
                    Status: <strong>{category}</strong>
                </p>
            </div>
            """,
            unsafe_allow_html=True
        )

        if detected_flags:
            st.subheader("🔍 Security Analysis Details")
            for flag in detected_flags:
                if "Legitimate" in flag:
                    st.write(f"- ✅ **{flag}**")
                else:
                    st.write(f"- 🚩 **{flag}**")