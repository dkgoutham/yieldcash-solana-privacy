# YieldCash: Position Privacy for DeFi on Solana

**Transfer privacy is solved. Position privacy is not. YieldCash fixes this.**

---

## The Problem: DeFi Positions Are Public Billboards

Privacy Cash and similar mixers solve **transfer privacy** — hiding the flow of funds between wallets. But the moment you stake, lend, or LP, your position is exposed again.

![The Problem: Transfer Privacy vs Position Privacy](assets/diagrams/the_problem.png)

When you stake 10,000 SOL to Marinade, you broadcast:
- Your wallet address holds a large position
- Exactly how much you have staked
- When you deposit or withdraw
- Your yield accumulation over time

---

## Quantified Threat Model

### Threat 1: MEV Extraction

![MEV Extraction](assets/diagrams/quantified_threat_model.png)

| Metric | Value | Source |
|--------|-------|--------|
| Sandwich extraction (Solana, 16 months) | **$370M - $500M** | Solana Accelerate 2025 |
| Wide sandwich attacks | **93%** of all sandwiches | bloXroute Labs |
| Single bot profit (30 days) | **$13.4M** | On-chain analysis |

### Threat 2: Surveillance Infrastructure

| Platform | Capability | Scale |
|----------|------------|-------|
| Arkham | AI wallet labeling | **800M+ labels** |
| Nansen | Smart money tracking | VCs, whales, institutions |
| Chainalysis | Law enforcement | **$12.6B seizures** |

### Threat 3: Targeted Attacks

| Metric | 2022 | 2024 | Trend |
|--------|------|------|-------|
| Personal wallet hacks (% of theft) | 7% | **44%** | ↑ 6x |
| Total crypto theft (2025) | - | **$3.4B** | ↑ |

> *"Attackers are deliberately targeting higher-value individual holdings."*
> — Chainalysis 2025

---

## The Solution: YieldCash

YieldCash introduces **Position Privacy**: the ability to hold a yield-bearing DeFi position without exposing your balance, activity, or identity.

![The Solution: YieldCash](assets/diagrams/Solution_YieldCash.png)

---

## Three Components, Three Distinct Roles

Each component solves a specific part of the privacy problem.

![Three Components, Three Distinct Roles](assets/diagrams/three_distinct_roles.png)

| Component | What It Hides | Without It |
|------------|---------------|------------|
| **Privacy Cash** | Identity → Position link | Deposits traceable to your wallet |
| **Arcium** | Balance on-chain | "User A has 10,000 shares" visible |
| **Noir** | Withdrawal amounts | Must reveal balance to prove eligibility |

---

## Why Both Arcium AND Noir?

aren't they both "hiding balances"?

**No.** They solve different problems:

![Why Both Arcium AND Noir?](assets/diagrams/both_arcium_and_noir.png)

| Operation | Arcium's Role | Noir's Role |
|-----------|---------------|-------------|
| **Deposit** | Store encrypted balance | Prove update is correct |
| **View balance** | User decrypts locally | N/A |
| **Withdraw** | Update encrypted balance | Prove withdrawal ≤ entitlement |

---

## The Hashed State Pattern: ZK-MPC Mathematical Bridge

The critical trick: **Arcium computes the commitment, not the user.**

### The Binding Problem

Without proper binding, a malicious user could:
1. Submit valid ZK proof for commitment C1 (claiming 100 shares)
2. Submit Arcium ciphertext encrypting 1000 shares
3. State becomes inconsistent

### The Solution

![Hashed State Pattern](assets/diagrams/the_solution.png)

### Why This Works

| Aspect | Weak Approach | Hashed State Pattern |
|--------|---------------|----------------------|
| Who computes commitment? | User | **Arcium MPC** |
| Source of truth | User-provided | **Arcium's encrypted state** |
| Can user mismatch? | Yes (theoretically) | **No** — Arcium derives it |
| ZK-MPC relationship | Separate systems | **Mathematically unified** |

**Result:** The Noir proof and Arcium state MUST be about the same underlying value. Enforced cryptographically, not by trust.

---

## End-to-End User Flow

### Deposit Flow

![Deposit Flow](assets/diagrams/deposit_flow.png)

### Withdrawal Flow

![Withdrawal Flow](assets/diagrams/withdrawal_flow.png)

---

## Privacy Model

### Two-Layer Architecture

![Two-Layer Architecture](assets/diagrams/two-layer_architecture.png)

### Privacy Guarantees by Layer

| Property | Layer | Guarantee Level |
|----------|-------|-----------------|
| Entry unlinkability | 1 | Strong (Privacy Cash) |
| Deposit correlation resistance | 1 | Best-effort (depends on N users) |
| Amount correlation resistance | 1 | Best-effort (standard denominations) |
| **Balance privacy** | 2 | **Cryptographic** |
| **Withdrawal authorization** | 2 | **Cryptographic** |
| **Double-spend prevention** | 2 | **Cryptographic** |

### Key Insight

Even if entry correlation is imperfect, **position privacy remains strong**. An attacker who suspects you deposited still cannot:
- Read your balance
- Track your yield accrual
- Predict your withdrawal timing or amount

---

## What We Do NOT Claim (Limitations)

| Limitation | Reality | Why It's Acceptable |
|------------|---------|---------------------|
| Perfect entry unlinkability | Correlation resistance scales with concurrent users | Position privacy (Layer 2) remains strong regardless |
| Invisible Privacy Cash deposits | Your main wallet's PC deposit is visible | PC breaks the link to withdrawal, not the deposit |
| Metadata privacy | RPC/IP can leak | Out of scope; use Tor/VPN if needed |
| Correlation immunity with N=1 | If you're the only depositor in a batch, correlation is trivial | Privacy improves with adoption |

---

## Architecture Overview

![Architecture Overview](assets/diagrams/architecture_overview.png)

---

## Yield Strategy

![Yield Strategy](assets/diagrams/yield_strategy.png)

- **Shares model**: Users hold shares, not raw SOL amounts
- **Global index**: `index = total_value / total_shares`
- **Yield accrual**: Index increases as mSOL appreciates
- **Withdrawal**: `payout = shares × index`

---

## Standard Denominations

To prevent amount correlation:

| Denomination | Lamports |
|--------------|----------|
| 0.1 SOL | 100,000,000 |
| 0.5 SOL | 500,000,000 |
| 1 SOL | 1,000,000,000 |
| 5 SOL | 5,000,000,000 |

**Enforcement**: On-chain program rejects non-standard amounts.

---

## Bounty Alignment

| Bounty | Integration | Why It's Integral |
|--------|-------------|-------------------|
| **Privacy Cash** | Entry layer | All deposits flow through PC to shared escrow |
| **Arcium**  | Storage layer | First encrypted DeFi positions on Solana; Hashed State Pattern |
| **Noir**  | Authorization layer | Full circuit suite; ZK-MPC mathematical bridge |

---

## Pros and Cons

### Strengths

| Strength | Description |
|----------|-------------|
| **Novel primitive** | First position privacy for yield-bearing DeFi on Solana |
| **Cryptographic position privacy** | Balance invisible regardless of anonymity set |
| **ZK-MPC bridge** | Hashed State Pattern provides mathematical binding |
| **Real yield** | Marinade staking, not idle capital |
| **Composable** | Pattern extends to lending, LP positions |

### Limitations

| Limitation | Mitigation |
|------------|------------|
| Entry privacy depends on anonymity set | Position privacy remains strong; privacy improves with adoption |
| Batch window latency (15 min) | Acceptable for non-urgent deposits |
| Relayer is coordination point | Permissionless batching; anyone can run relayer |
| Browser proving is slow (~30-60s) | Acceptable UX; can optimize circuits |

### Trust Assumptions

| Component | Assumption | If Violated |
|-----------|------------|-------------|
| Privacy Cash | PC relayers don't collude | Entry unlinkability weakened |
| Arcium MPC | Dishonest minority (≥1 honest node) | Position privacy intact |
| Marinade | Protocol is secure | Yield source risk |
| Noir Verifier | Deployed bytecode matches source | Invalid proofs could pass |

---

## Summary

![Summary](assets/diagrams/summary.png)

**YieldCash** solves the position privacy gap in DeFi by combining:
- **Privacy Cash** for entry unlinkability
- **Arcium** for encrypted state storage
- **Noir** for ZK-authorized operations
- **Hashed State Pattern** for mathematical ZK-MPC binding

The result: users can hold yield-bearing positions without exposing their balance, activity, or identity.

---

## References

- [Privacy Cash SDK](https://github.com/Privacy-Cash/privacy-cash-sdk)
- [Arcium Documentation](https://docs.arcium.com/developers)
- [Noir on Solana (Sunspot)](https://github.com/solana-foundation/noir-examples)
- [Marinade Finance](https://docs.marinade.finance)

