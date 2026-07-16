const mongoose = require('mongoose');

const WalletReputationSchema = new mongoose.Schema({
  address: {
    type: String,
    required: true,
    unique: true,
    index: true
  },
  reputationScore: {
    type: Number,
    default: 100, // Starts at 100 (fully clean)
    min: 0,
    max: 100
  },
  reportsCount: {
    type: Number,
    default: 0
  },
  isContract: {
    type: Boolean,
    default: false
  },
  isWhitelisted: {
    type: Boolean,
    default: false
  },
  lastUpdated: {
    type: Date,
    default: Date.now
  }
});

module.exports = mongoose.model('WalletReputation', WalletReputationSchema);
