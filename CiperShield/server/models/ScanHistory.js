const mongoose = require('mongoose');

const ScanHistorySchema = new mongoose.Schema({
  sender: {
    type: String,
    required: true,
    index: true
  },
  recipient: {
    type: String,
    required: true,
    index: true
  },
  riskScore: {
    type: Number,
    required: true
  },
  status: {
    type: String,
    enum: ['SAFE', 'WARNING', 'HIGH_RISK'],
    required: true
  },
  details: {
    isScamAddress: Boolean,
    isPhishingDomain: Boolean,
    isSuspiciousContract: Boolean,
    reputationScore: Number,
    riskMessage: String
  },
  timestamp: {
    type: Date,
    default: Date.now
  }
});

module.exports = mongoose.model('ScanHistory', ScanHistorySchema);
