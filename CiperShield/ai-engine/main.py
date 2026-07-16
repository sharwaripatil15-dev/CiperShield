import re
import numpy as np
from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
from typing import Optional
from sklearn.ensemble import RandomForestClassifier

app = FastAPI(title="CiperShield AI Security Engine", version="1.0.0")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# ----------------------------------------------------------------------
# 🤖 Scikit-Learn Model Setup (Prototype Risk Classifier)
# ----------------------------------------------------------------------
# Features:
# 0: Known Scam Recipient Address (0 or 1)
# 1: Phishing Domain Match (0 or 1)
# 2: High Value Transaction (>10 ETH or equivalent) (0 or 1)
# 3: Unlimited Contract Approval / Malicious Data (0 or 1)
# 4: Recipient Address Age/Activity (0 for new/inactive, 1 for active/established)

# Mock training data: [ScamAddress, PhishingDomain, HighValue, MaliciousApproval, ActiveAddress]
X_train = np.array([
    # Safe transactions
    [0, 0, 0, 0, 1],
    [0, 0, 1, 0, 1],
    [0, 0, 0, 0, 1],
    [0, 0, 0, 0, 0], # New address, but otherwise clean
    [0, 0, 1, 0, 1],
    # Scam transactions
    [1, 0, 0, 0, 0], # Flagged scam address
    [0, 1, 0, 0, 0], # Visited via phishing domain
    [0, 0, 0, 1, 0], # Unlimited approval payload
    [1, 1, 0, 0, 0], # Flagged address + phishing link
    [0, 1, 1, 1, 0]  # Phishing domain + unlimited approval
])

# Labels: 0 = SAFE/LOW_RISK, 1 = HIGH_RISK/WARNING
y_train = np.array([0, 0, 0, 0, 0, 1, 1, 1, 1, 1])

# Train a Random Forest classifier
classifier = RandomForestClassifier(n_estimators=10, random_state=42)
classifier.fit(X_train, y_train)

# ----------------------------------------------------------------------
# 🔍 Heuristic Checkers
# ----------------------------------------------------------------------

SUSPICIOUS_DOMAIN_WORDS = ["claim", "airdrop", "verify", "rewards", "gift", "phish", "wallet-connect", "update-security"]
BLACKLISTED_ADDRESSES = [
    "0x0000000000000000000000000000000000000000",
    "0x71c7656ec7ab88b098defb751b7401b5f6d8976f", # Example hacker address
]

def check_domain(domain: Optional[str]) -> bool:
    if not domain:
        return False
    domain = domain.lower()
    for word in SUSPICIOUS_DOMAIN_WORDS:
        if word in domain:
            return True
    # Check for lookalikes (e.g. typosquatting / numbers instead of letters)
    if re.search(r"[0-9\-]{4,}", domain):
        return True
    return False

def check_data_payload(data: Optional[str]) -> bool:
    if not data:
        return False
    data = data.lower().strip()
    
    # ERC-20 approve function selector: 0x095ea7b3
    # Unlimited approval parameters usually contain a long sequence of 'f's (e.g. ffffffffffffffffffffffffffffffff)
    if "0x095ea7b3" in data or "095ea7b3" in data:
        if "ffffffff" in data:
            return True # Unlimited approval detected
            
    # ERC-20 transferFrom function selector: 0x23b872dd
    if "0x23b872dd" in data or "23b872dd" in data:
        return True # Suspicious direct transferFrom call
        
    return False

# ----------------------------------------------------------------------
# 📥 Request & Response Schema
# ----------------------------------------------------------------------

class ScanRequest(BaseModel):
    sender: str
    recipient: str
    amount: float
    domain: Optional[str] = None
    data: Optional[str] = None

class ScanResponse(BaseModel):
    risk_score: int
    status: str
    message: str
    flags: dict

# ----------------------------------------------------------------------
# 🌐 Routes
# ----------------------------------------------------------------------

@app.get("/")
def read_root():
    return {"status": "online", "service": "CiperShield AI Security Engine"}

@app.post("/scan", response_model=ScanResponse)
def scan_transaction(req: ScanRequest):
    sender = req.sender.lower()
    recipient = req.recipient.lower()
    
    # 1. Feature Extraction
    is_blacklisted = 1 if (recipient in BLACKLISTED_ADDRESSES or recipient.startswith("0xscam")) else 0
    is_phishing_domain = 1 if check_domain(req.domain) else 0
    is_high_value = 1 if req.amount >= 10.0 else 0
    is_malicious_data = 1 if check_data_payload(req.data) else 0
    
    # Mock address age check (if it starts with certain chars, mock it as new)
    is_active_address = 1 if recipient[2].isdigit() and int(recipient[2]) % 2 == 0 else 0

    # 2. Scikit-learn prediction
    features = np.array([[is_blacklisted, is_phishing_domain, is_high_value, is_malicious_data, is_active_address]])
    risk_probability = classifier.predict_proba(features)[0][1] # Probability of class 1 (High Risk)
    
    # 3. Calculate Risk Score (scaled from 0 to 100)
    risk_score = int(risk_probability * 100)
    
    # Boost risk score based on critical heuristics
    if is_blacklisted:
        risk_score = max(risk_score, 95)
    if is_malicious_data:
        risk_score = max(risk_score, 85)
    if is_phishing_domain:
        risk_score = max(risk_score, 75)

    # Determine status and custom security feedback message
    status = "SAFE"
    message = "This transaction appears secure. No anomalies detected."
    
    if risk_score >= 75:
        status = "HIGH_RISK"
        if is_blacklisted:
            message = "CRITICAL: The recipient address is flagged on security blacklists for theft or fraud!"
        elif is_malicious_data:
            message = "CRITICAL: Suspicious transaction payload. This transaction requests unlimited allowance to spend your tokens!"
        elif is_phishing_domain:
            message = "CRITICAL: Phishing domain threat. You were referred here by an untrusted or suspicious website."
        else:
            message = "CRITICAL: High risk score. Multiple high-level anomalies detected in address activity and transaction content."
    elif risk_score >= 35:
        status = "WARNING"
        if is_high_value:
            message = "WARNING: Large transaction amount. Verify recipient address before signing."
        else:
            message = "WARNING: Recipient address has low historical activity. Exercise caution."

    return ScanResponse(
        risk_score=risk_score,
        status=status,
        message=message,
        flags={
            "is_blacklisted": bool(is_blacklisted),
            "is_phishing_domain": bool(is_phishing_domain),
            "is_high_value": bool(is_high_value),
            "is_malicious_data": bool(is_malicious_data),
            "is_new_address": not bool(is_active_address)
        }
    )

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="127.0.0.1", port=8000)
