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

These aren't theoretical concerns. The threats are measured and growing.

### Threat 1: MEV Extraction

![MEV Extraction](assets/diagrams/quantified_threat_model.png)

| Metric | Value | Source |
|--------|-------|--------|
| Sandwich extraction (Solana, 16 months) | **$370M - $500M** | Solana Accelerate 2025 |
| Wide sandwich attacks | **93%** of all sandwiches | bloXroute Labs |
| Single bot profit (30 days) | **$13.4M** | On-chain analysis |

### Threat 2: Surveillance Infrastructure

The blockchain surveillance industry has matured into a powerful ecosystem:

- **Arkham** uses AI wallet labeling with over **800M+ labels** indexed
- **Nansen** tracks "smart money" — VCs, whales, and institutions
- **Chainalysis** powers law enforcement, contributing to **$12.6B in seizures**

### Threat 3: Targeted Attacks

Personal wallet hacks have surged from **7% of total theft in 2022** to **44% in 2024** — a 6x increase. Total crypto theft reached **$3.4B in 2025**.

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

- **Privacy Cash** — Hides the identity-to-position link
  - Without it: Deposits are traceable to your wallet

- **Arcium** — Encrypts balances on-chain
  - Without it: "User A has 10,000 shares" is visible to everyone

- **Noir** — Proves withdrawal eligibility without revealing amounts
  - Without it: You must reveal your balance to prove you can withdraw

---

## Why Both Arcium AND Noir?

Aren't they both "hiding balances"?

**No.** They solve different problems:

![Why Both Arcium AND Noir?](assets/diagrams/both_arcium_and_noir.png)

- **On Deposit**: Arcium stores the encrypted balance, Noir proves the update is correct
- **On View**: User decrypts locally via Arcium (Noir not involved)
- **On Withdraw**: Arcium updates the encrypted balance, Noir proves withdrawal ≤ entitlement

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

The Hashed State Pattern differs from weaker approaches in critical ways:

- **Who computes the commitment?** In weak approaches, the user does. With Hashed State Pattern, **Arcium MPC** computes it.
- **Source of truth?** Weak approaches rely on user-provided data. Hashed State Pattern uses **Arcium's encrypted state**.
- **Can the user mismatch values?** Theoretically yes in weak approaches. **Impossible** with Hashed State Pattern — Arcium derives it.
- **ZK-MPC relationship?** Weak approaches treat them as separate systems. Hashed State Pattern **mathematically unifies** them.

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

**Layer 1 (Entry Privacy)** — Best-effort guarantees that scale with usage:
- Entry unlinkability — Strong (via Privacy Cash)
- Deposit correlation resistance — Depends on number of concurrent users
- Amount correlation resistance — Enforced via standard denominations

**Layer 2 (Position Privacy)** — Cryptographic guarantees regardless of anonymity set:
- **Balance privacy** — Cryptographic
- **Withdrawal authorization** — Cryptographic
- **Double-spend prevention** — Cryptographic

### Key Insight

Even if entry correlation is imperfect, **position privacy remains strong**. An attacker who suspects you deposited still cannot:
- Read your balance
- Track your yield accrual
- Predict your withdrawal timing or amount

---

## What We Do NOT Claim (Limitations)

We believe in honest communication about what YieldCash can and cannot do:

- **Perfect entry unlinkability?** No. Correlation resistance scales with concurrent users. However, Layer 2 position privacy remains strong regardless.

- **Invisible Privacy Cash deposits?** No. Your main wallet's PC deposit is visible. PC breaks the link to the withdrawal destination, not the deposit itself.

- **Metadata privacy?** No. RPC providers and IP addresses can leak information. This is out of scope — use Tor or a VPN if needed.

- **Correlation immunity with N=1?** No. If you're the only depositor in a batch, correlation is trivial. Privacy improves with adoption.

---

## Architecture Overview

![Architecture Overview](assets/diagrams/architecture_overview.png)

---

## Yield Strategy

![Yield Strategy](assets/diagrams/yield_strategy.png)

How yield works in YieldCash:

- **Shares model** — Users hold shares, not raw SOL amounts
- **Global index** — Calculated as `total_value / total_shares`
- **Yield accrual** — The index increases as mSOL appreciates
- **Withdrawal calculation** — `payout = shares × index`

---

## Standard Denominations

To prevent amount correlation, deposits must use standard denominations:

| Denomination | Lamports |
|--------------|----------|
| 0.1 SOL | 100,000,000 |
| 0.5 SOL | 500,000,000 |
| 1 SOL | 1,000,000,000 |
| 5 SOL | 5,000,000,000 |

**Enforcement**: The on-chain program rejects non-standard amounts.

---

## Bounty Alignment

YieldCash deeply integrates three sponsor technologies:

- **Privacy Cash** (Entry Layer) — All deposits flow through PC to the shared escrow, breaking the identity-position link.

- **Arcium** (Storage Layer) — Enables the first encrypted DeFi positions on Solana through the Hashed State Pattern.

- **Noir** (Authorization Layer) — Powers the full ZK circuit suite and mathematical bridge between ZK proofs and MPC state.

---

## Pros and Cons

### Strengths

- **Novel primitive** — First position privacy for yield-bearing DeFi on Solana
- **Cryptographic position privacy** — Balance invisible regardless of anonymity set size
- **ZK-MPC bridge** — Hashed State Pattern provides mathematical binding between systems
- **Real yield** — Marinade staking generates actual returns, not idle capital
- **Composable** — The pattern extends naturally to lending, LP positions, and beyond

### Limitations

- **Entry privacy depends on anonymity set** — Position privacy remains strong, and privacy improves with adoption
- **Batch window latency (~15 min)** — Acceptable for non-urgent deposits
- **Relayer as coordination point** — Mitigated by permissionless batching; anyone can run a relayer
- **Browser proving is slow (~30-60s)** — Acceptable UX with room for circuit optimization

### Trust Assumptions

- **Privacy Cash** — Assumes PC relayers don't collude. If violated, entry unlinkability weakens.
- **Arcium MPC** — Assumes dishonest minority (at least 1 honest node). If violated, position privacy remains intact.
- **Marinade** — Assumes the protocol is secure. If violated, yield source is at risk.
- **Noir Verifier** — Assumes deployed bytecode matches source. If violated, invalid proofs could pass.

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
