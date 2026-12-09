const assert = require("node:assert/strict");
const { ethers } = require("hardhat");

const HASH = "0x" + "ab".repeat(32);
const OTHER = "0x" + "cd".repeat(32);

async function rejects(promise, reason) {
  await assert.rejects(promise, (err) => err.message.includes(reason));
}

describe("ChainGuard", function () {
  let contract, owner, stranger;

  beforeEach(async function () {
    [owner, stranger] = await ethers.getSigners();
    contract = await (await ethers.getContractFactory("ChainGuard")).deploy();
  });

  it("stores an alert and emits AlertLogged", async function () {
    const receipt = await (await contract.logAlert(HASH, "DoS", 9750)).wait();
    const event = receipt.logs[0];
    assert.equal(event.fragment.name, "AlertLogged");
    assert.equal(event.args.id, 0n);

    assert.equal(await contract.count(), 1n);
    const record = await contract.getRecord(0);
    assert.equal(record.alertHash, HASH);
    assert.equal(record.reporter, owner.address);
    assert.equal(record.confidenceBps, 9750n);
    assert.equal(record.attackType, "DoS");
  });

  it("rejects writes from unauthorized nodes", async function () {
    await rejects(contract.connect(stranger).logAlert(HASH, "DoS", 9000), "node not authorized");
    await contract.setAuthorized(stranger.address, true);
    await contract.connect(stranger).logAlert(HASH, "DoS", 9000);
    assert.equal(await contract.count(), 1n);
  });

  it("lets only the owner authorize nodes", async function () {
    await rejects(contract.connect(stranger).setAuthorized(stranger.address, true), "not owner");
  });

  it("rejects duplicate, empty and out-of-range input", async function () {
    await contract.logAlert(HASH, "Probe", 5000);
    await rejects(contract.logAlert(HASH, "Probe", 5000), "duplicate alert");
    await rejects(contract.logAlert(ethers.ZeroHash, "Probe", 5000), "empty hash");
    await rejects(contract.logAlert(OTHER, "Probe", 10001), "bad confidence");
  });

  it("pages hashes and finds a hash by value", async function () {
    await contract.logAlert(HASH, "DoS", 9000);
    await contract.logAlert(OTHER, "R2L", 8000);

    const [hashes] = await contract.getHashes(0, 10);
    assert.deepEqual([...hashes], [HASH, OTHER]);
    const [page] = await contract.getHashes(1, 1);
    assert.deepEqual([...page], [OTHER]);
    const [empty] = await contract.getHashes(5, 10);
    assert.equal(empty.length, 0);

    const [found, id] = await contract.findHash(OTHER);
    assert.equal(found, true);
    assert.equal(id, 1n);
    const [missing] = await contract.findHash("0x" + "11".repeat(32));
    assert.equal(missing, false);
  });
});
