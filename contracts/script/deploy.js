const hre = require("hardhat");

async function main() {
  console.log("🚀 Deploying CargoTraceCore to", hre.network.name);
  
  const [deployer] = await hre.ethers.getSigners();
  console.log("📡 Deployer address:", deployer.address);
  console.log("💰 Balance:", hre.ethers.utils.formatEther(await deployer.getBalance()), "ETH");
  
  // Deploy contract
  const CargoTraceCore = await hre.ethers.getContractFactory("CargoTraceCore");
  const cargoTrace = await CargoTraceCore.deploy();
  
  await cargoTrace.deployed();
  
  console.log("\n✅ Contract deployed!");
  console.log("📝 Address:", cargoTrace.address);
  console.log("🔗 Explorer:", `https://${hre.network.name === "arbitrum" ? "arbiscan.io" : "sepolia.arbiscan.io"}/address/${cargoTrace.address}`);
  
  // Verify contract on Etherscan
  if (hre.network.name !== "hardhat" && process.env.ETHERSCAN_API_KEY) {
    console.log("\n⏳ Waiting for 5 blocks before verification...");
    await cargoTrace.deployTransaction.wait(5);
    
    await hre.run("verify:verify", {
      address: cargoTrace.address,
      constructorArguments: [],
    });
    console.log("✅ Contract verified!");
  }
  
  // Save deployment info
  const fs = require("fs");
  const deploymentInfo = {
    network: hre.network.name,
    contractAddress: cargoTrace.address,
    deployer: deployer.address,
    timestamp: new Date().toISOString(),
    blockNumber: cargoTrace.deployTransaction.blockNumber,
    transactionHash: cargoTrace.deployTransaction.hash
  };
  
  fs.writeFileSync(
    `deployment-${hre.network.name}.json`,
    JSON.stringify(deploymentInfo, null, 2)
  );
  
  console.log("\n📄 Deployment info saved!");
  
  // Setup initial roles
  console.log("\n🔐 Setting up roles...");
  
  // Grant manufacturer role to deployer
  await cargoTrace.grantRole(await cargoTrace.MANUFACTURER_ROLE(), deployer.address);
  console.log("✅ Manufacturer role granted");
  
  // Add test verifiers
  const verifiers = [
    "0x..." // Add your verification addresses
  ];
  
  for (const verifier of verifiers) {
    await cargoTrace.addVerifier(verifier);
    console.log(`✅ Verifier added: ${verifier}`);
  }
  
  console.log("\n🎉 Deployment complete!");
}

main()
  .then(() => process.exit(0))
  .catch((error) => {
    console.error(error);
    process.exit(1);
  });