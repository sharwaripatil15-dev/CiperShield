const { expect } = require("chai");
const { ethers } = require("hardhat");

describe("WalletSecurity Smart Contract", function () {
  let WalletSecurity;
  let walletSecurity;
  let owner;
  let addr1;
  let addr2;

  beforeEach(async function () {
    WalletSecurity = await ethers.getContractFactory("WalletSecurity");
    [owner, addr1, addr2] = await ethers.getSigners();
    walletSecurity = await WalletSecurity.deploy();
  });

  describe("Wallet Registration", function () {
    it("Should allow a user to register their PQC public key", async function () {
      const pqcKey = "dilithium2_pk_0x82b910fa...";
      await expect(walletSecurity.connect(addr1).registerWallet(pqcKey))
        .to.emit(walletSecurity, "WalletRegistered")
        .withArgs(addr1.address, pqcKey);

      const registeredKey = await walletSecurity.getWalletPublicKey(addr1.address);
      expect(registeredKey).to.equal(pqcKey);
    });

    it("Should reject empty public keys", async function () {
      await expect(walletSecurity.connect(addr1).registerWallet(""))
        .to.be.revertedWith("Public key cannot be empty");
    });

    it("Should revert getWalletPublicKey if not registered", async function () {
      await expect(walletSecurity.getWalletPublicKey(addr2.address))
        .to.be.revertedWith("Wallet has no active certificate");
    });
  });

  describe("Scam Reporting", function () {
    it("Should allow users to report a scam address", async function () {
      const reported = addr2.address;
      const reason = "PHISHING";
      const desc = "Received a malicious link promising free tokens.";

      await expect(walletSecurity.connect(addr1).reportScam(reported, reason, desc))
        .to.emit(walletSecurity, "ScamReported")
        .withArgs(reported, addr1.address, reason);

      expect(await walletSecurity.reportsCount(reported)).to.equal(1);
    });

    it("Should reject reports with empty reasons", async function () {
      await expect(walletSecurity.connect(addr1).reportScam(addr2.address, "", "Malicious site"))
        .to.be.revertedWith("Reason cannot be empty");
    });
  });

  describe("Transaction Proofs", function () {
    it("Should store transaction security proof details", async function () {
      const recipient = addr2.address;
      const riskScore = 15;
      const pqcSig = ethers.hexlify(ethers.toUtf8Bytes("falcon_sig_data"));

      const tx = await walletSecurity.connect(addr1).storeTransactionProof(recipient, riskScore, pqcSig);
      const receipt = await tx.wait();
      
      // Get the generated proofHash from events
      const event = receipt.logs.find(log => log.fragment && log.fragment.name === "ProofStored");
      expect(event).to.not.be.undefined;
      const proofHash = event.args[0];

      const proof = await walletSecurity.proofs(proofHash);
      expect(proof.sender).to.equal(addr1.address);
      expect(proof.recipient).to.equal(recipient);
      expect(proof.riskScore).to.equal(riskScore);
      expect(proof.pqcSignature).to.equal(pqcSig);
    });
  });

  describe("Quantum Signature Verification", function () {
    it("Should verify valid simulated signatures", async function () {
      const pqcKey = "dilithium2_pk_0x82b910fa...";
      await walletSecurity.connect(addr1).registerWallet(pqcKey);

      const msgHash = ethers.id("test message");
      const validSig = ethers.hexlify(ethers.toUtf8Bytes("valid_sig"));
      
      expect(await walletSecurity.verifyQuantumSignature(addr1.address, msgHash, validSig)).to.be.true;
    });

    it("Should return false for invalid simulated signatures (starting with 0x00)", async function () {
      const pqcKey = "dilithium2_pk_0x82b910fa...";
      await walletSecurity.connect(addr1).registerWallet(pqcKey);

      const msgHash = ethers.id("test message");
      // Create signature payload starting with 0x00
      const invalidSig = "0x00112233";

      expect(await walletSecurity.verifyQuantumSignature(addr1.address, msgHash, invalidSig)).to.be.false;
    });

    it("Should revert verification if wallet is not registered", async function () {
      const msgHash = ethers.id("test message");
      const sig = ethers.hexlify(ethers.toUtf8Bytes("some_sig"));
      
      await expect(walletSecurity.verifyQuantumSignature(addr1.address, msgHash, sig))
        .to.be.revertedWith("Signer does not have a registered certificate");
    });
  });
});
