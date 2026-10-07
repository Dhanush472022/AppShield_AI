"""
Generates datasets/reviews/processed/appstore_fraud_reviews.csv
Simulates realistic mobile app store review fraud:
- Predatory loanware extortion & complaints
- Phishing & OTP theft complaints
- Astroturfed bot 5-star review inflation
- Authentic genuine user reviews
"""
import random
import pandas as pd
from app.config import settings

random.seed(42)

SCAM_COMPLAINTS = [
    "SCAM ALERT! This app deducted {amt} from my bank account without permission. Do not download!",
    "This loan app is pure extortion. They stole my whole contact list and are blackmailing my parents with morphed photos!",
    "Fake app! Demanded {amt} upfront processing fee and never disbursed the loan. Thiefs!",
    "Beware! As soon as I installed this, an unauthorized transaction was made on my card.",
    "Stole my OTP from SMS and transferred money out of my wallet. Absolute malware!",
    "Fraudulent developers! They access your gallery and contacts and threaten people if you don't pay 3x interest.",
    "This is a phishing app designed to steal your credentials. Hacked my account within minutes.",
    "Installed this cleaner app and it flooded my home screen with unclosable full screen ads.",
    "Fake investment platform. Shows fake profits but locks withdrawals demanding more security deposits.",
    "DO NOT INSTALL! Contains a silent Trojan dropper that downloaded another suspicious APK in the background.",
    "Zero stars. Harassing my phonebook contacts with threatening WhatsApp messages. Reported to cyber crime cell.",
    "Predatory 7-day loan app with 300% interest. They will ruin your mental peace.",
    "App does not open, only asks for contact and SMS permissions and closes. Data harvesting spyware!",
    "Fake crypto wallet that emptied my balance into an unknown wallet address. Total scam.",
    "Hidden subscription trap! Billed me {amt} every week without any confirmation prompt."
]

BOT_SPAM_PUMPS = [
    "Very nice app best ever 5 stars",
    "Good app very smooth download fast",
    "Best application five star recommend to all",
    "Superb experience nice good work very nice",
    "Awesome app love it five star best game",
    "Very very good app excellent quality",
    "Nice app must download five star good",
    "Great application fast reliable best ever",
    "5 star rating very nice good job developers",
    "Smooth and fast nice app best download now",
    "Super amazing app five star very helpful",
    "Good app good app good app best",
    "Excellent application five stars so nice",
    "Love this app very good and nice five star",
    "Best ever app 5 star nice interface good"
]

GENUINE_REVIEWS = [
    "The latest update fixed the battery drain issue on my Galaxy S23. UI is much snappier now.",
    "Decent productivity tool. The calendar synchronization works seamlessly with Outlook.",
    "Good app overall, but I wish there was an option to customize the notification ringtones.",
    "Customer service was prompt when I reported a billing glitch. Resolved in two days.",
    "I have been using this for 3 years. Reliable cloud storage with reasonable pricing tiers.",
    "Clean interface, no intrusive advertisements, and respects user privacy permissions.",
    "Great strategy game with active developer support and regular balance patches.",
    "Occasional lag when switching between tabs on older Android tablets, but functional.",
    "Helpful for tracking daily workout routines and calorie counts. Good charts.",
    "The dark mode implementation is well done. Font readability is great at night."
]

def generate_reviews_dataset(n_samples=1200):
    rows = []
    
    # 400 Scam / Fraud complaints (label: 1 = Fraud / Alert)
    for _ in range(400):
        template = random.choice(SCAM_COMPLAINTS)
        amt = f"${random.randint(20, 500)}"
        text = template.replace("{amt}", amt)
        rating = random.choice([1.0, 1.0, 1.0, 2.0])
        rows.append(["Finance_and_Tools", rating, "FRAUD", text, "SCAM_COMPLAINT"])

    # 400 Bot Spam Pumps (label: 1 = Bot Spam / Astroturfing)
    for _ in range(400):
        text = random.choice(BOT_SPAM_PUMPS)
        # Add slight permutations
        if random.random() < 0.3:
            text = text + " " + random.choice(["plz download", "worth it", "thank you", "nice"])
        rating = 5.0
        rows.append(["Utility_and_Games", rating, "CG", text, "BOT_SPAM"])

    # 400 Genuine reviews (label: 0 = Benign)
    for _ in range(400):
        text = random.choice(GENUINE_REVIEWS)
        rating = random.choice([3.0, 4.0, 4.0, 5.0])
        rows.append(["Productivity_and_Lifestyle", rating, "OR", text, "GENUINE"])

    df = pd.DataFrame(rows, columns=["category", "rating", "label", "review_text", "threat_subclass"])
    return df.sample(frac=1, random_state=42).reset_index(drop=True)

if __name__ == "__main__":
    out_dir = settings.DATASET_ROOT / "reviews" / "processed"
    out_dir.mkdir(parents=True, exist_ok=True)
    df = generate_reviews_dataset(1200)
    out_file = out_dir / "appstore_fraud_reviews.csv"
    df.to_csv(out_file, index=False)
    print(f"Generated {len(df)} mobile review fraud samples into {out_file}")
