// Deploys ChainGuard to the local Hardhat node and writes deployment.json,
// which the Python side reads to find the contract.
const fs = require("fs");
const path = require("path");
const hre = require("hardhat");

async function main() {
  const [deployer] = await hre.ethers.getSigners();
  const factory = await hre.ethers.getContractFactory("ChainGuard");
  const contract = await factory.deploy();
  await contract.waitForDeployment();

  const address = await contract.getAddress();
  const receipt = await contract.deploymentTransaction().wait();
  const artifact = await hre.artifacts.readArtifact("ChainGuard");
  const network = await hre.ethers.provider.getNetwork();

  const out = {
    address,
    deployer: deployer.address,
    chainId: Number(network.chainId),
    deployBlock: receipt.blockNumber,
    deployedAt: new Date().toISOString(),
    deployGasUsed: receipt.gasUsed.toString(),
    rpcUrl: hre.network.config.url || "http://127.0.0.1:8545",
    abi: artifact.abi,
  };
  fs.writeFileSync(path.join(__dirname, "..", "deployment.json"), JSON.stringify(out, null, 2));
  console.log(`ChainGuard deployed at ${address} (gas ${out.deployGasUsed})`);
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
