import React, { useState, useEffect } from 'react';
import { 
  Shield, 
  ShieldAlert, 
  ShieldCheck, 
  AlertTriangle, 
  Send, 
  History, 
  FileText, 
  RefreshCw, 
  Check, 
  X, 
  Globe, 
  Code,
  DollarSign,
  TrendingUp,
  User,
  ArrowRight
} from 'lucide-react';

const API_BASE = 'http://localhost:5000/api';

// Pre-defined addresses for demo convenience
const DEMO_ADDRESSES = {
  safe: '0x18002a2810a9a105280b2a951c8901b0f5ef8976f',
  scam: '0xscam71C7656EC7ab88b098defB751B7401B5f6d8976f',
  zero: '0x0000000000000000000000000000000000000000',
  unverified: '0x8f72a6b291a134a6e8b233a887b8f9e0d16453ea'
};

function App() {
  // Wallet state
  const [walletConnected, setWalletConnected] = useState(false);
  const [userAddress, setUserAddress] = useState('');
  const [balance, setBalance] = useState('0.00');
  
  // PQC Certificate
  const [pqcRegistered, setPqcRegistered] = useState(false);
  const [pqcPublicKey, setPqcPublicKey] = useState('');
  
  // Tabs
  const [activeTab, setActiveTab] = useState('transfer'); // 'transfer' | 'reports' | 'history'

  // Transfer Form
  const [recipient, setRecipient] = useState('');
  const [amount, setAmount] = useState('');
  const [domain, setDomain] = useState('');
  const [dataPayload, setDataPayload] = useState('');

  // Scam Report Form
  const [reportAddress, setReportAddress] = useState('');
  const [reportReason, setReportReason] = useState('PHISHING');
  const [reportDescription, setReportDescription] = useState('');
  const [reportStatus, setReportStatus] = useState('');

  // Scanning State
  const [isScanning, setIsScanning] = useState(false);
  const [scanStepIndex, setScanStepIndex] = useState(0);
  const [scanResult, setScanResult] = useState(null);
  
  // Signing/Submission State
  const [isSigning, setIsSigning] = useState(false);
  const [signStatus, setSignStatus] = useState('');
  const [pqcSignature, setPqcSignature] = useState('');
  const [txSuccess, setTxSuccess] = useState(false);
  const [submittedTxHash, setSubmittedTxHash] = useState('');

  // Dashboard Stats
  const [stats, setStats] = useState({
    reputationScore: 100,
    scanCount: 0,
    recentScans: []
  });

  // Load Dashboard Data when address connects or scan completes
  useEffect(() => {
    if (walletConnected && userAddress) {
      fetchDashboardStats();
    }
  }, [walletConnected, userAddress]);

  const connectWallet = () => {
    if (walletConnected) {
      // Disconnect
      setWalletConnected(false);
      setUserAddress('');
      setBalance('0.00');
      setPqcRegistered(false);
      setPqcPublicKey('');
      setStats({ reputationScore: 100, scanCount: 0, recentScans: [] });
      resetScanFlow();
    } else {
      // Connect mock wallet
      setWalletConnected(true);
      setUserAddress('0x71c7656ec7ab88b098defb751b7401b5f6d8976f');
      setBalance('14.25 ETH');
    }
  };

  const registerPqc = () => {
    if (!walletConnected) return;
    setIsSigning(true);
    setSignStatus('Generating Dilithium-2 Post-Quantum Keypair...');
    
    setTimeout(() => {
      // Simulating PQC Key generation
      const mockPk = 'dilithium2_pk_0x9f5a7e6b' + Math.random().toString(16).substring(2, 10) + '...';
      setPqcPublicKey(mockPk);
      setPqcRegistered(true);
      setIsSigning(false);
      setSignStatus('');
    }, 1500);
  };

  const fetchDashboardStats = async () => {
    try {
      const response = await fetch(`${API_BASE}/dashboard/${userAddress}`);
      if (response.ok) {
        const data = await response.json();
        setStats({
          reputationScore: data.reputationScore,
          scanCount: data.scanCount,
          recentScans: data.recentScans || []
        });
      } else {
        throw new Error('Failed API response');
      }
    } catch (err) {
      console.warn('Backend server offline. Running dashboard purely in-memory.');
      // Local fallback logic
      setStats(prev => ({
        ...prev,
        reputationScore: 100
      }));
    }
  };

  const handleScanSubmit = (e) => {
    e.preventDefault();
    if (!walletConnected) return;
    if (!recipient) return;

    setIsScanning(true);
    setScanStepIndex(0);
    setScanResult(null);
    setTxSuccess(false);

    // Simulate scanning checklist steps
    const interval = setInterval(() => {
      setScanStepIndex(prev => {
        if (prev >= 3) {
          clearInterval(interval);
          triggerBackendScan();
          return 3;
        }
        return prev + 1;
      });
    }, 600);
  };

  const triggerBackendScan = async () => {
    const payload = {
      sender: userAddress,
      recipient,
      amount: parseFloat(amount) || 0,
      domain: domain || undefined,
      data: dataPayload || undefined
    };

    try {
      const response = await fetch(`${API_BASE}/scan`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(payload)
      });

      if (response.ok) {
        const data = await response.json();
        setScanResult(data);
      } else {
        throw new Error('API request failed');
      }
    } catch (err) {
      console.warn('Backend server offline. Running rule-based client security scan.');
      // Run local scanning simulation matching backend results
      setTimeout(() => {
        let score = 0;
        let msg = 'Transaction checked. No threat indicators matching blacklists or signatures.';
        let isScam = false;
        let isPhish = false;
        let isContract = false;

        const cleanRecipient = recipient.toLowerCase();
        if (cleanRecipient === DEMO_ADDRESSES.zero) {
          score = 90;
          isContract = true;
          msg = 'CRITICAL: Sending funds to the zero address is dangerous and leads to permanent asset loss!';
        } else if (cleanRecipient.startsWith('0xscam') || cleanRecipient === DEMO_ADDRESSES.scam) {
          score = 95;
          isScam = true;
          msg = 'CRITICAL: This address matches flagged cybercrime reports on decentralized security blacklists!';
        } else if (domain && (domain.includes('phish') || domain.includes('claim') || domain.includes('rewards'))) {
          score = 85;
          isPhish = true;
          msg = 'CRITICAL: The domain linking this request matches verified phishing domain patterns.';
        } else if (dataPayload && (dataPayload.includes('095ea7b3') || dataPayload.includes('ffffff'))) {
          score = 85;
          isContract = true;
          msg = 'CRITICAL: Transaction contains a dangerous ERC-20 unlimited token approval.';
        } else if (parseFloat(amount) > 10) {
          score = 25;
          msg = 'Notice: Significant asset value transfer. Ensure recipient identity is correct.';
        }

        const status = score >= 75 ? 'HIGH_RISK' : (score >= 35 ? 'WARNING' : 'SAFE');
        setScanResult({
          sender: userAddress,
          recipient,
          riskScore: score,
          status,
          details: {
            isScamAddress: isScam,
            isPhishingDomain: isPhish,
            isSuspiciousContract: isContract,
            reputationScore: 100 - score,
            riskMessage: msg
          },
          timestamp: new Date()
        });
      }, 500);
    }
  };

  const handleConfirmAndSign = () => {
    if (!walletConnected || !scanResult) return;
    setIsSigning(true);
    setSignStatus('Creating transaction payload...');

    setTimeout(() => {
      setSignStatus('Hashing transaction details via Keccak-256...');
    }, 800);

    setTimeout(() => {
      if (pqcRegistered) {
        setSignStatus('Signing using Dilithium-2 Post-Quantum signature...');
      } else {
        setSignStatus('Signing using Standard ECDSA cryptographic signature (Legacy)...');
      }
    }, 1600);

    setTimeout(() => {
      // Simulate generating signature bytes
      const randomSig = pqcRegistered 
        ? '0x_dilithium2_sig_' + Array.from({length: 32}, () => Math.floor(Math.random()*16).toString(16)).join('') 
        : '0x_ecdsa_sig_' + Array.from({length: 32}, () => Math.floor(Math.random()*16).toString(16)).join('');
      
      setPqcSignature(randomSig);
      setSignStatus('Submitting security proof on-chain (Polygon Amoy)...');
    }, 2400);

    setTimeout(() => {
      const mockTxHash = '0x' + Array.from({length: 64}, () => Math.floor(Math.random()*16).toString(16)).join('');
      setSubmittedTxHash(mockTxHash);
      setIsSigning(false);
      setTxSuccess(true);
      
      // Update local history
      const localHistoryEntry = {
        sender: userAddress,
        recipient,
        riskScore: scanResult.riskScore,
        status: scanResult.status,
        details: scanResult.details,
        timestamp: new Date()
      };
      
      setStats(prev => ({
        ...prev,
        scanCount: prev.scanCount + 1,
        recentScans: [localHistoryEntry, ...prev.recentScans].slice(0, 10)
      }));
    }, 3200);
  };

  const handleReportSubmit = async (e) => {
    e.preventDefault();
    if (!walletConnected || !reportAddress) return;

    setReportStatus('Submitting report to security consensus API...');
    const payload = {
      reportedAddress: reportAddress,
      reporterAddress: userAddress,
      reason: reportReason,
      description: reportDescription
    };

    try {
      const response = await fetch(`${API_BASE}/reputation/report`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(payload)
      });

      if (response.ok) {
        setReportStatus('Success: Scam reported. Wallet reputation updated on-chain.');
        setReportAddress('');
        setReportDescription('');
      } else {
        throw new Error('Report submission failed');
      }
    } catch (err) {
      console.warn('Backend server offline. Simulating local scam database update.');
      setTimeout(() => {
        setReportStatus('Success (Simulation): Scam reported. Wallet flagged locally.');
        setReportAddress('');
        setReportDescription('');
      }, 1000);
    }
  };

  const resetScanFlow = () => {
    setIsScanning(false);
    setScanResult(null);
    setRecipient('');
    setAmount('');
    setDomain('');
    setDataPayload('');
    setPqcSignature('');
    setTxSuccess(false);
    setSubmittedTxHash('');
  };

  return (
    <div style={{ minHeight: '100vh', display: 'flex', flexDirection: 'column' }}>
      {/* Navbar */}
      <nav className="navbar">
        <div className="logo-container">
          <Shield size={28} color="#06b6d4" style={{ filter: 'drop-shadow(0 0 8px rgba(6,182,212,0.5))' }} />
          <span className="logo-text">CiperShield</span>
        </div>
        
        <div style={{ display: 'flex', alignItems: 'center', gap: '1rem' }}>
          {walletConnected && (
            <div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem' }}>
              {pqcRegistered ? (
                <div style={{ display: 'flex', alignItems: 'center', gap: '0.25rem', color: '#10b981', fontSize: '0.85rem', fontWeight: 'bold' }}>
                  <ShieldCheck size={16} /> Quantum-Safe
                </div>
              ) : (
                <button className="btn-secondary" onClick={registerPqc} style={{ fontSize: '0.75rem', borderColor: '#f59e0b', color: '#f59e0b' }}>
                  Register PQC Certificate
                </button>
              )}
            </div>
          )}
          <button 
            className={`nav-wallet-btn ${walletConnected ? 'connected' : ''}`} 
            onClick={connectWallet}
          >
            <User size={16} />
            {walletConnected ? `${userAddress.substring(0,6)}...${userAddress.substring(38)}` : 'Connect Wallet'}
          </button>
        </div>
      </nav>

      {/* Main Grid */}
      <div className="dashboard-grid" style={{ flex: 1 }}>
        
        {/* Left Column (Forms / Scanning / Success details) */}
        <div className="main-content">
          
          {/* Stats Bar */}
          <div className="stats-row">
            <div className="glass-panel stat-card">
              <div className="stat-header">User Security Score</div>
              <div className="stat-value" style={{ color: stats.reputationScore >= 80 ? '#10b981' : (stats.reputationScore >= 50 ? '#f59e0b' : '#ef4444') }}>
                {walletConnected ? `${stats.reputationScore}/100` : '--'}
              </div>
              <div className="stat-footer" style={{ color: 'var(--text-secondary)' }}>
                {stats.reputationScore >= 80 ? '🔒 Excellent Standing' : '⚠️ Danger of Scam Flagging'}
              </div>
            </div>

            <div className="glass-panel stat-card">
              <div className="stat-header">Quantum Readiness</div>
              <div className="stat-value" style={{ color: pqcRegistered ? '#06b6d4' : '#6b7280' }}>
                {walletConnected ? (pqcRegistered ? 'SECURED' : 'LEGACY') : '--'}
              </div>
              <div className="stat-footer" style={{ color: 'var(--text-secondary)' }}>
                {pqcRegistered ? 'Dilithium-2 Cert Active' : 'Requires PQC Registration'}
              </div>
            </div>

            <div className="glass-panel stat-card">
              <div className="stat-header">Local Scan Count</div>
              <div className="stat-value" style={{ color: 'var(--accent-primary)' }}>
                {walletConnected ? stats.scanCount : '--'}
              </div>
              <div className="stat-footer" style={{ color: 'var(--text-secondary)' }}>
                Scanned in current session
              </div>
            </div>
          </div>

          {/* Core App Tab panels */}
          {!walletConnected ? (
            <div className="glass-panel padded-panel" style={{ textAlign: 'center', padding: '4rem 2rem' }}>
              <ShieldAlert size={64} color="#8b5cf6" style={{ marginBottom: '1.5rem', opacity: 0.8 }} />
              <h2>Welcome to CiperShield</h2>
              <p style={{ color: 'var(--text-secondary)', maxWidth: '500px', margin: '0.5rem auto 2rem auto' }}>
                Protect your digital assets from smart contract exploits, phishing domains, and prepare for the post-quantum cryptographic migration.
              </p>
              <button className="btn-primary" onClick={connectWallet} style={{ maxWidth: '240px' }}>
                Connect Sandbox Wallet
              </button>
            </div>
          ) : txSuccess ? (
            <div className="glass-panel padded-panel" style={{ textAlign: 'center', padding: '3rem 2rem' }}>
              <div style={{ width: '80px', height: '80px', borderRadius: '50%', background: 'rgba(16,185,129,0.1)', display: 'flex', alignItems: 'center', justifyItems: 'center', margin: '0 auto 1.5rem auto', justifyContent: 'center' }}>
                <ShieldCheck size={48} color="#10b981" />
              </div>
              <h2 style={{ color: '#10b981' }}>Transaction Completed Securely!</h2>
              <p style={{ color: 'var(--text-secondary)', maxWidth: '600px', margin: '0.5rem auto 1.5rem auto' }}>
                The transaction passed the CiperShield AI vulnerability scan and was verified with post-quantum signing logic.
              </p>

              <div style={{ background: 'rgba(255,255,255,0.02)', border: '1px solid var(--border-color)', borderRadius: '12px', padding: '1rem', textAlign: 'left', marginBottom: '2rem' }}>
                <div style={{ fontSize: '0.85rem', color: 'var(--text-secondary)', marginBottom: '0.25rem' }}>Transaction Hash</div>
                <div style={{ fontFamily: 'monospace', fontSize: '0.8rem', color: '#06b6d4', wordBreak: 'break-all' }}>{submittedTxHash}</div>
                
                <div style={{ fontSize: '0.85rem', color: 'var(--text-secondary)', marginTop: '0.75rem', marginBottom: '0.25rem' }}>Quantum Signature Proof</div>
                <div className="sig-box">{pqcSignature}</div>
              </div>

              <button className="btn-primary" onClick={resetScanFlow} style={{ maxWidth: '200px' }}>
                Send Another
              </button>
            </div>
          ) : isScanning ? (
            <div className="glass-panel padded-panel scanning-loader">
              <div className="pulse-spinner"></div>
              <h3>AI Scanning Pipeline Active...</h3>
              
              <div style={{ width: '100%', maxWidth: '400px', textAlign: 'left', marginTop: '1rem' }}>
                <div className={`scan-step ${scanStepIndex >= 0 ? 'completed' : ''}`}>
                  {scanStepIndex >= 0 ? <Check size={16} /> : <RefreshCw size={14} className="spin" />}
                  Checking recipient address database reputation
                </div>
                <div className={`scan-step ${scanStepIndex >= 1 ? 'completed' : ''}`}>
                  {scanStepIndex >= 1 ? <Check size={16} /> : (scanStepIndex === 0 ? <RefreshCw size={14} className="spin" /> : <div style={{width: 16}} />)}
                  Evaluating referral domain heuristics
                </div>
                <div className={`scan-step ${scanStepIndex >= 2 ? 'completed' : ''}`}>
                  {scanStepIndex >= 2 ? <Check size={16} /> : (scanStepIndex === 1 ? <RefreshCw size={14} className="spin" /> : <div style={{width: 16}} />)}
                  Analyzing transaction execution parameters & data
                </div>
                <div className={`scan-step ${scanStepIndex >= 3 ? 'completed' : ''}`}>
                  {scanStepIndex >= 3 ? <Check size={16} /> : (scanStepIndex === 2 ? <RefreshCw size={14} className="spin" /> : <div style={{width: 16}} />)}
                  Generating ML Risk Probability Matrix
                </div>
              </div>

              {scanResult && (
                <div className={`scanner-box ${scanResult.status}`} style={{ width: '100%', boxSizing: 'border-box' }}>
                  <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '0.5rem' }}>
                    <h4 style={{ margin: 0, textTransform: 'uppercase' }}>Scan Result: {scanResult.status.replace('_', ' ')}</h4>
                    <span style={{ fontSize: '1.25rem', fontWeight: 'bold' }}>Risk: {scanResult.riskScore}/100</span>
                  </div>
                  <p style={{ margin: '0 0 1rem 0', fontSize: '0.9rem', lineHeight: '1.4' }}>
                    {scanResult.details.riskMessage}
                  </p>
                  
                  {isSigning ? (
                    <div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem', color: 'var(--accent-secondary)', fontSize: '0.9rem' }}>
                      <RefreshCw size={16} className="spin" />
                      <span>{signStatus}</span>
                    </div>
                  ) : (
                    <div style={{ display: 'flex', gap: '1rem', marginTop: '1rem' }}>
                      {scanResult.status !== 'HIGH_RISK' ? (
                        <button className="btn-primary" onClick={handleConfirmAndSign}>
                          Confirm & Sign Transaction
                        </button>
                      ) : (
                        <button className="btn-primary" style={{ backgroundColor: 'var(--color-danger)', cursor: 'not-allowed', opacity: 0.6 }} disabled>
                          Submit Blocked (High Risk Exploit Detected)
                        </button>
                      )}
                      <button className="btn-secondary" onClick={resetScanFlow}>
                        Cancel
                      </button>
                    </div>
                  )}
                </div>
              )}
            </div>
          ) : (
            <div className="glass-panel padded-panel">
              <div className="tabs-container">
                <button 
                  className={`tab-btn ${activeTab === 'transfer' ? 'active' : ''}`}
                  onClick={() => setActiveTab('transfer')}
                >
                  <Send size={14} style={{ marginRight: '0.25rem' }} /> Send Assets
                </button>
                <button 
                  className={`tab-btn ${activeTab === 'reports' ? 'active' : ''}`}
                  onClick={() => setActiveTab('reports')}
                >
                  <FileText size={14} style={{ marginRight: '0.25rem' }} /> Report Scam
                </button>
              </div>

              {activeTab === 'transfer' ? (
                <form onSubmit={handleScanSubmit}>
                  <div className="form-title">
                    <Shield size={20} color="var(--accent-secondary)" />
                    AI-Powered Pre-Sign Scan
                  </div>

                  <div className="form-group">
                    <div style={{ display: 'flex', justifyContent: 'space-between' }}>
                      <label className="form-label">Recipient Address</label>
                      <div style={{ display: 'flex', gap: '0.5rem' }}>
                        <span 
                          onClick={() => setRecipient(DEMO_ADDRESSES.safe)} 
                          style={{ fontSize: '0.7rem', color: '#10b981', cursor: 'pointer', textDecoration: 'underline' }}
                        >
                          [Safe Demo]
                        </span>
                        <span 
                          onClick={() => setRecipient(DEMO_ADDRESSES.scam)} 
                          style={{ fontSize: '0.7rem', color: '#ef4444', cursor: 'pointer', textDecoration: 'underline' }}
                        >
                          [Scam Demo]
                        </span>
                        <span 
                          onClick={() => setRecipient(DEMO_ADDRESSES.zero)} 
                          style={{ fontSize: '0.7rem', color: '#f59e0b', cursor: 'pointer', textDecoration: 'underline' }}
                        >
                          [Zero Addr]
                        </span>
                      </div>
                    </div>
                    <input 
                      type="text" 
                      className="form-input" 
                      placeholder="Enter 0x address..." 
                      value={recipient}
                      onChange={(e) => setRecipient(e.target.value)}
                      required
                    />
                  </div>

                  <div className="form-group">
                    <label className="form-label">Amount (ETH)</label>
                    <input 
                      type="number" 
                      step="0.001"
                      className="form-input" 
                      placeholder="0.0" 
                      value={amount}
                      onChange={(e) => setAmount(e.target.value)}
                      required
                    />
                  </div>

                  <div className="form-group">
                    <div style={{ display: 'flex', justifyContent: 'space-between' }}>
                      <label className="form-label">Referring Domain (Optional)</label>
                      <span 
                        onClick={() => setDomain('claim-free-airdrop.com')} 
                        style={{ fontSize: '0.7rem', color: '#ef4444', cursor: 'pointer', textDecoration: 'underline' }}
                      >
                        [Phish Link Demo]
                      </span>
                    </div>
                    <input 
                      type="text" 
                      className="form-input" 
                      placeholder="e.g. Uniswap.org" 
                      value={domain}
                      onChange={(e) => setDomain(e.target.value)}
                    />
                  </div>

                  <div className="form-group">
                    <div style={{ display: 'flex', justifyContent: 'space-between' }}>
                      <label className="form-label">Hex Data Payload (Optional)</label>
                      <span 
                        onClick={() => setDataPayload('0x095ea7b3ffffffffffffffffffffffffffffffff')} 
                        style={{ fontSize: '0.7rem', color: '#ef4444', cursor: 'pointer', textDecoration: 'underline' }}
                      >
                        [Unlimited Approval Demo]
                      </span>
                    </div>
                    <input 
                      type="text" 
                      className="form-input" 
                      placeholder="0x..." 
                      value={dataPayload}
                      onChange={(e) => setDataPayload(e.target.value)}
                    />
                  </div>

                  <button type="submit" className="btn-primary" style={{ marginTop: '0.5rem' }}>
                    Scan & Verify Transaction
                  </button>
                </form>
              ) : (
                <form onSubmit={handleReportSubmit}>
                  <div className="form-title">
                    <ShieldAlert size={20} color="var(--color-danger)" />
                    Decentralized Scam Reporting
                  </div>

                  {reportStatus && (
                    <div style={{ padding: '0.75rem', borderRadius: '8px', background: 'rgba(255,255,255,0.05)', border: '1px solid var(--border-color)', marginBottom: '1.25rem', fontSize: '0.85rem', color: '#06b6d4' }}>
                      {reportStatus}
                    </div>
                  )}

                  <div className="form-group">
                    <label className="form-label">Malicious Wallet / Contract Address</label>
                    <input 
                      type="text" 
                      className="form-input" 
                      placeholder="0x..." 
                      value={reportAddress}
                      onChange={(e) => setReportAddress(e.target.value)}
                      required
                    />
                  </div>

                  <div className="form-group">
                    <label className="form-label">Threat Classification</label>
                    <select 
                      className="form-input" 
                      value={reportReason}
                      onChange={(e) => setReportReason(e.target.value)}
                    >
                      <option value="PHISHING">Phishing Link Creator</option>
                      <option value="SCAM_ADDRESS">Known Scam Wallet</option>
                      <option value="MALICIOUS_CONTRACT">Exploitative Smart Contract</option>
                      <option value="RUG_PULL">DeFi Rug Pull Creator</option>
                      <option value="OTHER">Other Malicious Incidents</option>
                    </select>
                  </div>

                  <div className="form-group">
                    <label className="form-label">Threat Details</label>
                    <textarea 
                      className="form-textarea" 
                      placeholder="Provide evidence, e.g. domain links, exploit behavior..." 
                      value={reportDescription}
                      onChange={(e) => setReportDescription(e.target.value)}
                      required
                    ></textarea>
                  </div>

                  <button type="submit" className="btn-primary" style={{ backgroundColor: 'var(--color-danger)', boxShadow: '0 0 20px rgba(239, 68, 68, 0.15)' }}>
                    Submit Scam Report
                  </button>
                </form>
              )}
            </div>
          )}
        </div>

        {/* Right Column (Instructions / Scam DB logs) */}
        <div className="sidebar-content">
          
          {/* Simulation instructions */}
          <div className="glass-panel padded-panel">
            <h3 style={{ margin: '0 0 0.75rem 0', color: '#06b6d4' }}>Demo Instructions</h3>
            <ul style={{ paddingLeft: '1.25rem', margin: 0, color: 'var(--text-secondary)', fontSize: '0.85rem', lineHeight: '1.5' }}>
              <li style={{ marginBottom: '0.5rem' }}>Click <strong>Connect Wallet</strong> to activate a sandbox developer key.</li>
              <li style={{ marginBottom: '0.5rem' }}>Select the <strong>[Scam Demo]</strong> address or input a phishing domain to see the AI detect risks.</li>
              <li style={{ marginBottom: '0.5rem' }}>Click <strong>Register PQC Certificate</strong> to establish a Dilithium keypair.</li>
              <li>Observe how signing displays the quantum signature hash.</li>
            </ul>
          </div>

          {/* Local Scan History Logs */}
          <div className="glass-panel padded-panel" style={{ flex: 1 }}>
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '1rem' }}>
              <h3 style={{ margin: 0, display: 'flex', alignItems: 'center', gap: '0.5rem' }}>
                <History size={18} color="var(--accent-primary)" /> Scan History
              </h3>
              <button 
                onClick={fetchDashboardStats} 
                style={{ background: 'none', border: 'none', color: 'var(--text-secondary)', cursor: 'pointer' }}
              >
                <RefreshCw size={14} />
              </button>
            </div>

            {walletConnected && stats.recentScans.length > 0 ? (
              <div style={{ display: 'flex', flexDirection: 'column', gap: '0.75rem', maxHeight: '350px', overflowY: 'auto' }}>
                {stats.recentScans.map((item, idx) => (
                  <div key={idx} style={{ background: 'rgba(255,255,255,0.02)', border: '1px solid var(--border-color)', borderRadius: '8px', padding: '0.75rem' }}>
                    <div style={{ display: 'flex', justifyContent: 'space-between', marginBottom: '0.25rem' }}>
                      <span style={{ fontSize: '0.75rem', color: 'var(--text-secondary)' }}>
                        To: {item.recipient.substring(0, 8)}...
                      </span>
                      <span className={`badge ${item.status}`} style={{ fontSize: '0.65rem' }}>
                        {item.status.replace('_', ' ')} (Risk: {item.riskScore})
                      </span>
                    </div>
                    <div style={{ fontSize: '0.8rem', color: 'var(--text-muted)', lineHeight: '1.3' }}>
                      {item.details?.riskMessage || 'Transaction evaluated.'}
                    </div>
                  </div>
                ))}
              </div>
            ) : (
              <div style={{ textAlign: 'center', color: 'var(--text-muted)', padding: '2rem 0', fontSize: '0.9rem' }}>
                No transaction scan logs recorded.
              </div>
            )}
          </div>
        </div>

      </div>
    </div>
  );
}

export default App;
