import * as anchor from "@coral-xyz/anchor";
import { Program } from "@coral-xyz/anchor";
import { PublicKey, Keypair, LAMPORTS_PER_SOL } from "@solana/web3.js";
import { expect } from "chai";
import { Yieldcash } from "../target/types/yieldcash";

const ESCROW_SEED = Buffer.from("escrow");
const PENDING_SEED = Buffer.from("pending");
const DENOMINATIONS = [100_000_000, 500_000_000, 1_000_000_000, 5_000_000_000];

describe("Escrow", () => {
  const provider = anchor.AnchorProvider.env();
  anchor.setProvider(provider);
  const program = anchor.workspace.Yieldcash as Program<Yieldcash>;

  const [escrowPda] = PublicKey.findProgramAddressSync([ESCROW_SEED], program.programId);

  async function airdropAndConfirm(pubkey: PublicKey, lamports: number) {
    const sig = await provider.connection.requestAirdrop(pubkey, lamports);
    const { blockhash, lastValidBlockHeight } = await provider.connection.getLatestBlockhash();
    await provider.connection.confirmTransaction({ signature: sig, blockhash, lastValidBlockHeight });
  }

  function getPendingPda(depositor: PublicKey, count: number): PublicKey {
    const [pda] = PublicKey.findProgramAddressSync(
      [PENDING_SEED, depositor.toBuffer(), new anchor.BN(count).toArrayLike(Buffer, "le", 8)],
      program.programId
    );
    return pda;
  }

  it("initializes escrow with correct state", async () => {
    await program.methods.initialize().accountsStrict({
      authority: provider.wallet.publicKey,
      escrow: escrowPda,
      systemProgram: anchor.web3.SystemProgram.programId,
    }).rpc();

    const escrow = await program.account.escrow.fetch(escrowPda);
    expect(escrow.authority.equals(provider.wallet.publicKey)).to.be.true;
    expect(escrow.totalDeposits.toNumber()).to.equal(0);
    expect(escrow.pendingCount.toNumber()).to.equal(0);
    expect(escrow.batchCount.toNumber()).to.equal(0);
    expect(escrow.bump).to.be.greaterThan(0);
  });

  describe("denomination validation", () => {
    for (const denom of DENOMINATIONS) {
      it(`accepts ${denom / LAMPORTS_PER_SOL} SOL denomination`, async () => {
        const depositor = Keypair.generate();
        await airdropAndConfirm(depositor.publicKey, denom + LAMPORTS_PER_SOL);

        const escrowBefore = await program.account.escrow.fetch(escrowPda);
        const pendingPda = getPendingPda(depositor.publicKey, escrowBefore.pendingCount.toNumber());
        const escrowBalanceBefore = await provider.connection.getBalance(escrowPda);

        await program.methods.receiveDeposit(new anchor.BN(denom)).accountsStrict({
          depositor: depositor.publicKey,
          escrow: escrowPda,
          pendingDeposit: pendingPda,
          systemProgram: anchor.web3.SystemProgram.programId,
        }).signers([depositor]).rpc();

        const escrowAfter = await program.account.escrow.fetch(escrowPda);
        const escrowBalanceAfter = await provider.connection.getBalance(escrowPda);
        const pending = await program.account.pendingDeposit.fetch(pendingPda);

        expect(escrowBalanceAfter - escrowBalanceBefore).to.equal(denom);
        expect(escrowAfter.totalDeposits.sub(escrowBefore.totalDeposits).toNumber()).to.equal(denom);
        expect(escrowAfter.pendingCount.toNumber()).to.equal(escrowBefore.pendingCount.toNumber() + 1);
        expect(pending.depositor.equals(depositor.publicKey)).to.be.true;
        expect(pending.amount.toNumber()).to.equal(denom);
        expect(pending.batchId.toNumber()).to.equal(escrowBefore.batchCount.toNumber());
        expect(pending.timestamp.toNumber()).to.be.greaterThan(0);
      });
    }

    it("rejects non-standard amounts", async () => {
      const invalidAmounts = [0, 1, 99_999_999, 100_000_001, 150_000_000, 999_999_999];

      for (const amount of invalidAmounts) {
        const depositor = Keypair.generate();
        await airdropAndConfirm(depositor.publicKey, 2 * LAMPORTS_PER_SOL);

        const escrow = await program.account.escrow.fetch(escrowPda);
        const pendingPda = getPendingPda(depositor.publicKey, escrow.pendingCount.toNumber());

        try {
          await program.methods.receiveDeposit(new anchor.BN(amount)).accountsStrict({
            depositor: depositor.publicKey,
            escrow: escrowPda,
            pendingDeposit: pendingPda,
            systemProgram: anchor.web3.SystemProgram.programId,
          }).signers([depositor]).rpc();
          expect.fail(`Should reject amount ${amount}`);
        } catch (e: any) {
          expect(e.error.errorCode.code).to.equal("InvalidDenomination");
        }
      }
    });
  });

  describe("sequential deposits", () => {
    it("tracks multiple deposits from same depositor", async () => {
      const depositor = Keypair.generate();
      await airdropAndConfirm(depositor.publicKey, 5 * LAMPORTS_PER_SOL);

      const escrowBefore = await program.account.escrow.fetch(escrowPda);
      const startCount = escrowBefore.pendingCount.toNumber();

      for (let i = 0; i < 3; i++) {
        const pendingPda = getPendingPda(depositor.publicKey, startCount + i);
        await program.methods.receiveDeposit(new anchor.BN(DENOMINATIONS[0])).accountsStrict({
          depositor: depositor.publicKey,
          escrow: escrowPda,
          pendingDeposit: pendingPda,
          systemProgram: anchor.web3.SystemProgram.programId,
        }).signers([depositor]).rpc();

        const pending = await program.account.pendingDeposit.fetch(pendingPda);
        expect(pending.depositor.equals(depositor.publicKey)).to.be.true;
      }

      const escrowAfter = await program.account.escrow.fetch(escrowPda);
      expect(escrowAfter.pendingCount.toNumber()).to.equal(startCount + 3);
      expect(escrowAfter.totalDeposits.sub(escrowBefore.totalDeposits).toNumber())
        .to.equal(3 * DENOMINATIONS[0]);
    });
  });

  describe("lamport accounting", () => {
    it("transfers exact amount to escrow", async () => {
      const depositor = Keypair.generate();
      const amount = DENOMINATIONS[2]; // 1 SOL
      await airdropAndConfirm(depositor.publicKey, 3 * LAMPORTS_PER_SOL);

      const escrow = await program.account.escrow.fetch(escrowPda);
      const pendingPda = getPendingPda(depositor.publicKey, escrow.pendingCount.toNumber());

      const depositorBefore = await provider.connection.getBalance(depositor.publicKey);
      const escrowBefore = await provider.connection.getBalance(escrowPda);

      await program.methods.receiveDeposit(new anchor.BN(amount)).accountsStrict({
        depositor: depositor.publicKey,
        escrow: escrowPda,
        pendingDeposit: pendingPda,
        systemProgram: anchor.web3.SystemProgram.programId,
      }).signers([depositor]).rpc();

      const depositorAfter = await provider.connection.getBalance(depositor.publicKey);
      const escrowAfter = await provider.connection.getBalance(escrowPda);

      expect(escrowAfter - escrowBefore).to.equal(amount);
      expect(depositorBefore - depositorAfter).to.be.greaterThan(amount); // amount + rent + fees
    });
  });
});
