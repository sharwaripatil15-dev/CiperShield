const mongoose = require('mongoose');

const ScamReportSchema = new mongoose.Schema({
  reportedAddress: {
    type: String,
    required: true,
    index: true
  },
  reporterAddress: {
    type: String,
    required: true
  },
  reason: {
    type: String,
    required: true,
    enum: ['PHISHING', 'SCAM_ADDRESS', 'MALICIOUS_CONTRACT', 'RUG_PULL', 'OTHER']
  },
  description: {
    type: String,
    required: true
  },
  txHash: {
    type: String
  },
  timestamp: {
    type: Date,
    default: Date.now
  }
});

module.exports = mongoose.model('ScamReport', ScamReportSchema);
