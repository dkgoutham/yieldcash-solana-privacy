import { PrivacyCash } from 'privacycash';
import { Keypair, Connection, LAMPORTS_PER_SOL } from '@solana/web3.js';
import fs from 'fs';
import path from 'path';

const ESCROW_PDA = "9Z3Aig4Ze981oPne5SosTitNBptoRqsWsSw8MJ7pyQTH";
const MIN_BALANCE = 0.1 * LAMPORTS_PER_SOL;

async function main() {
  const walletPath = process.env.ANCHOR_WALLET || path.join(process.env.HOME, '.config/solana/id.json');
  const rpcUrl = process.env.RPC_URL || 'https://api.mainnet-beta.solana.com';

  let keypair;
  try {
    const secretKey = JSON.parse(fs.readFileSync(walletPath, 'utf-8'));
    keypair = Keypair.fromSecretKey(Uint8Array.from(secretKey));
  } catch (e) {
    console.error(`Failed to load wallet from ${walletPath}: ${e.message}`);
    process.exit(1);
  }

  const connection = new Connection(rpcUrl, 'confirmed');
  const balance = await connection.getBalance(keypair.publicKey);

  console.log(`Wallet: ${keypair.publicKey.toBase58()}`);
  console.log(`Balance: ${balance / LAMPORTS_PER_SOL} SOL`);

  if (balance < MIN_BALANCE) {
    console.log(`Insufficient balance. Need at least ${MIN_BALANCE / LAMPORTS_PER_SOL} SOL for testing.`);
    process.exit(0);
  }

  const client = new PrivacyCash({
    RPC_url: rpcUrl,
    owner: keypair,
    enableDebug: false
  });

  // Check private balance
  try {
    const privateBalance = await client.getPrivateBalance();
    const lamports = privateBalance?.lamports ?? 0;
    console.log(`Private balance: ${lamports / LAMPORTS_PER_SOL} SOL`);
  } catch (e) {
    console.log(`Failed to get private balance: ${e.message}`);
  }

  // Test deposit (0.01 SOL)
  const depositAmount = 0.01 * LAMPORTS_PER_SOL;
  try {
    console.log(`Depositing ${depositAmount / LAMPORTS_PER_SOL} SOL...`);
    const result = await client.deposit({ lamports: depositAmount });
    console.log(`Deposit tx: https://solscan.io/tx/${result.tx}`);
  } catch (e) {
    console.log(`Deposit failed: ${e.message}`);
  }

  // Wait for confirmation
  await new Promise(r => setTimeout(r, 5000));

  // Test withdraw to escrow
  const withdrawAmount = 0.005 * LAMPORTS_PER_SOL;
  try {
    console.log(`Withdrawing ${withdrawAmount / LAMPORTS_PER_SOL} SOL to escrow...`);
    const result = await client.withdraw({ lamports: withdrawAmount, recipientAddress: ESCROW_PDA });
    console.log(`Withdraw tx: https://solscan.io/tx/${result.tx}`);
    console.log(`Fee: ${result.fee_in_lamports / LAMPORTS_PER_SOL} SOL`);
  } catch (e) {
    console.log(`Withdraw failed: ${e.message}`);
  }
}

main().catch(console.error);
