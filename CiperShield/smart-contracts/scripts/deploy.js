const { ethers } = require("hardhat");

async function main() {
  console.log("🚀 Initializing WalletSecurity smart contract deployment...");

  const WalletSecurity = await ethers.getContractFactory("WalletSecurity");
  const walletSecurity = await WalletSecurity.deploy();

  await walletSecurity.waitForDeployment();
  const address = await walletSecurity.getAddress();

  console.log(`✅ WalletSecurity contract deployed successfully!`);
  console.log(`📍 Contract Address: ${address}`);
}

main()
  .then(() => process.exit(0))
  .catch((error) => {
    console.error(error);
    process.exit(1);
  });
