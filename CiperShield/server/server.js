const express = require('express');
const mongoose = require('mongoose');
const cors = require('cors');
require('dotenv').config();

const app = express();
const PORT = process.env.PORT || 5000;

app.use(cors());
app.use(express.json());

// In-Memory Database Fallbacks for robustness during local testing
const mockDB = {
  scanHistories: [],
  scamReports: [],
  walletReputations: new Map()
};

// Connect to MongoDB
let isDBConnected = false;
mongoose.connect(process.env.MONGODB_URI || 'mongodb://127.0.0.1:27017/cipershield')
  .then(() => {
    console.log('✅ Connected to MongoDB successfully.');
    isDBConnected = true;
  })
  .catch((err) => {
    console.warn('⚠️ MongoDB connection failed. Running with in-memory database fallback.');
  });

// Models
const ScanHistory = require('./models/ScanHistory');
const ScamReport = require('./models/ScamReport');
const WalletReputation = require('./models/WalletReputation');

// 🔍 API: AI Scan Transaction
app.post('/api/scan', async (req, res) => {
  const { sender, recipient, amount, domain } = req.body;

  if (!sender || !recipient) {
    return res.status(400).json({ error: 'Sender and recipient address are required' });
  }

  // 1. Fetch reputation from Database (if available)
  let isScamAddress = false;
  let reputationScore = 100;
  
  if (isDBConnected) {
    try {
      const rep = await WalletReputation.findOne({ address: recipient.toLowerCase() });
      if (rep) {
        reputationScore = rep.reputationScore;
        isScamAddress = rep.reputationScore < 50;
      }
    } catch (err) {
      console.error('Error fetching reputation:', err);
    }
  } else {
    const rep = mockDB.walletReputations.get(recipient.toLowerCase());
    if (rep) {
      reputationScore = rep.reputationScore;
      isScamAddress = rep.reputationScore < 50;
    }
  }

  // 2. Query FastAPI Python AI Service
  let riskScore = 0;
  let isPhishingDomain = false;
  let isSuspiciousContract = false;
  let riskMessage = 'Transaction appears safe. Quantum readiness check recommended.';
  let status = 'SAFE';

  try {
    const aiResponse = await fetch('http://127.0.0.1:8000/scan', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json'
      },
      body: JSON.stringify({
        sender,
        recipient,
        amount: parseFloat(amount) || 0,
        domain: domain || null,
        data: req.body.data || null
      })
    });

    if (aiResponse.ok) {
      const aiData = await aiResponse.json();
      riskScore = aiData.risk_score;
      status = aiData.status;
      riskMessage = aiData.message;
      isPhishingDomain = aiData.flags.is_phishing_domain;
      isSuspiciousContract = aiData.flags.is_malicious_data;
      // Overwrite/merge with database blacklist check
      isScamAddress = aiData.flags.is_blacklisted || isScamAddress;
      
      console.log(`🤖 AI Engine Scan completed: Risk=${riskScore}, Status=${status}`);
    } else {
      throw new Error(`AI Engine returned status: ${aiResponse.status}`);
    }
  } catch (error) {
    console.warn('⚠️ AI Engine is offline or failed. Using fallback rule-based evaluation:', error.message);
    
    // Fallback static rules
    const cleanRecipient = recipient.toLowerCase();
    if (cleanRecipient === '0x0000000000000000000000000000000000000000') {
      riskScore = 90;
      isSuspiciousContract = true;
      riskMessage = 'Sending funds to the zero address is dangerous and leads to loss of assets!';
    } else if (cleanRecipient.startsWith('0xscam') || isScamAddress) {
      riskScore = 95;
      isScamAddress = true;
      riskMessage = 'Warning: This address matches a reported malicious phishing contract or scam entity!';
    } else if (domain && (domain.includes('phish') || domain.includes('claim-rewards') || domain.includes('airdrop-verify'))) {
      riskScore = 85;
      isPhishingDomain = true;
      riskMessage = 'Warning: The referring domain resembles a known phishing or airdrop scam pattern.';
    } else if (amount && parseFloat(amount) > 1000) {
      riskScore = 30;
      riskMessage = 'Notice: Large transaction amount. Verify recipient address before signing.';
    } else {
      riskScore = Math.max(0, 100 - reputationScore);
      if (riskScore > 50) {
        riskMessage = 'Warning: Recipient address has low reputation score due to user reports.';
      }
    }
    status = riskScore >= 75 ? 'HIGH_RISK' : (riskScore >= 35 ? 'WARNING' : 'SAFE');
  }
  
  const scanData = {
    sender,
    recipient,
    riskScore,
    status,
    details: {
      isScamAddress,
      isPhishingDomain,
      isSuspiciousContract,
      reputationScore,
      riskMessage
    },
    timestamp: new Date()
  };

  // Save to DB
  if (isDBConnected) {
    try {
      const historyEntry = new ScanHistory(scanData);
      await historyEntry.save();
    } catch (err) {
      console.error('Error saving scan history to Mongo:', err);
    }
  } else {
    mockDB.scanHistories.push(scanData);
  }

  res.json(scanData);
});

// 📢 API: Submit Scam Report
app.post('/api/reputation/report', async (req, res) => {
  const { reportedAddress, reporterAddress, reason, description, txHash } = req.body;

  if (!reportedAddress || !reporterAddress || !reason || !description) {
    return res.status(400).json({ error: 'All fields are required.' });
  }

  const reportData = {
    reportedAddress: reportedAddress.toLowerCase(),
    reporterAddress: reporterAddress.toLowerCase(),
    reason,
    description,
    txHash,
    timestamp: new Date()
  };

  if (isDBConnected) {
    try {
      const newReport = new ScamReport(reportData);
      await newReport.save();

      // Update reputation score
      let reputation = await WalletReputation.findOne({ address: reportedAddress.toLowerCase() });
      if (!reputation) {
        reputation = new WalletReputation({ address: reportedAddress.toLowerCase() });
      }
      reputation.reportsCount += 1;
      // Deduct 25 points per report, floor at 0
      reputation.reputationScore = Math.max(0, 100 - (reputation.reportsCount * 25));
      reputation.lastUpdated = new Date();
      await reputation.save();
    } catch (err) {
      console.error('Error reporting scam to Mongo:', err);
      return res.status(500).json({ error: 'Database saving error' });
    }
  } else {
    mockDB.scamReports.push(reportData);
    let rep = mockDB.walletReputations.get(reportedAddress.toLowerCase());
    if (!rep) {
      rep = { address: reportedAddress.toLowerCase(), reputationScore: 100, reportsCount: 0 };
    }
    rep.reportsCount += 1;
    rep.reputationScore = Math.max(0, 100 - (rep.reportsCount * 25));
    mockDB.walletReputations.set(reportedAddress.toLowerCase(), rep);
  }

  res.json({ message: 'Scam report submitted successfully. Wallet reputation updated.', address: reportedAddress.toLowerCase() });
});

// 📈 API: Fetch Reputation details
app.get('/api/reputation/:address', async (req, res) => {
  const address = req.params.address.toLowerCase();
  
  if (isDBConnected) {
    try {
      const reputation = await WalletReputation.findOne({ address });
      if (reputation) {
        return res.json(reputation);
      }
    } catch (err) {
      console.error('Error fetching reputation:', err);
    }
  } else {
    const reputation = mockDB.walletReputations.get(address);
    if (reputation) {
      return res.json(reputation);
    }
  }

  // Default clean wallet if not found in db
  res.json({
    address,
    reputationScore: 100,
    reportsCount: 0,
    isContract: false,
    isWhitelisted: false
  });
});

// 📊 API: Dashboard stats for a wallet
app.get('/api/dashboard/:address', async (req, res) => {
  const address = req.params.address.toLowerCase();

  let history = [];
  let userReputation = 100;

  if (isDBConnected) {
    try {
      history = await ScanHistory.find({ sender: address }).sort({ timestamp: -1 }).limit(10);
      const reputation = await WalletReputation.findOne({ address });
      if (reputation) userReputation = reputation.reputationScore;
    } catch (err) {
      console.error('Dashboard aggregation failed:', err);
    }
  } else {
    history = mockDB.scanHistories
      .filter(h => h.sender.toLowerCase() === address)
      .sort((a, b) => b.timestamp - a.timestamp)
      .slice(0, 10);
    const rep = mockDB.walletReputations.get(address);
    if (rep) userReputation = rep.reputationScore;
  }

  res.json({
    wallet: address,
    reputationScore: userReputation,
    scanCount: history.length,
    recentScans: history
  });
});

app.listen(PORT, () => {
  console.log(`🚀 CiperShield Backend running on http://localhost:${PORT}`);
});
