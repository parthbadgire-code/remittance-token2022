# rUSD — Compliant & Confidential Remittance Stablecoin on Solana Token-2022

Production-oriented Solana **SPL Token-2022** architecture for a regulated cross-border remittance stablecoin (`rUSD`). The workspace models both the initial compliant issuance (**V1**) and a re-issued confidential + seizable issuance (**V2**), accompanied by an on-chain **Delegated Transfer Agent** program verified under **`CpiGuard`**, and an in-depth protocol & cryptographic analysis of the interaction between **`PermanentDelegate`** and **Twisted ElGamal Confidential Balances**.

![All Workspace Tests Passing](assets/tests-passing.png)

---

## Architecture Overview

```text
remittance-token2022/
├── Anchor.toml
├── Cargo.toml
├── assets/
│   └── tests-passing.png                 # Workspace test execution output
├── crates/
│   └── remittance-sdk/                   # Token-2022 issuance, fee, KYC, seizure & confidential SDK
│       ├── src/
│       │   ├── mint.rs                   # V1 & V2 mint builders (try_calculate_account_len + pre-init ordering)
│       │   ├── operations.rs             # Epoch-dynamic transfer_checked_with_fee, KYC thaw, seizure, CPI Guard
│       │   ├── confidential.rs           # Split-context ZK ElGamal lifecycle (Configure, Approve, Deposit, Apply, Transfer, Withdraw)
│       │   ├── state.rs                  # StateWithExtensions-exclusive mint & account readers
│       │   └── error.rs
│       └── tests/
│           └── lifecycle_litesvm.rs      # End-to-end LiteSVM tests for V1, V2, and confidential evasion
└── programs/
    └── delegated_transfer_agent/         # Anchor on-chain automation delegate compatible with CPI Guard
        ├── src/
        │   └── lib.rs
        └── tests/
            └── cpi_guard_delegate_litesvm.rs
```

---

## Core Protocol Capabilities

### 1. V1 Compliant Remittance Mint (`crates/remittance-sdk/src/mint.rs`)
Stacks four fixed-length Token-2022 mint extensions plus self-hosted variable-length `TokenMetadata`:
- **`TransferFeeConfig`**: Protocol-level issuer revenue fee (basis points + maximum cap) across active and scheduled epochs.
- **`MetadataPointer` + Self-Hosted `TokenMetadata`**: `MetadataPointer` points directly at the mint address itself (`metadata_address = Some(mint)`), eliminating reliance on external metadata accounts or off-chain token registries.
- **`DefaultAccountState` (`AccountState::Frozen`)**: Every newly created token account starts frozen automatically, preventing balance receipt or movement until KYC verification completes.
- **`MintCloseAuthority`**: Designated authority able to close and reclaim rent from a decommissioned mint once circulating `supply == 0`.

**Sizing & Instruction Ordering Invariants**:
1. Fixed extension space is computed via `ExtensionType::try_calculate_account_len::<Mint>(V1_MINT_EXTENSIONS)`.
2. `SystemInstruction::CreateAccount` allocates `space = pre_init_mint_len` (required by Token-2022's `InitializeMint2` length check) while pre-funding rent-exempt lamports for `pre_init_mint_len + TokenMetadata::tlv_size_of()`, allowing `spl_token_metadata_interface::instruction::initialize` to realloc in-place immediately after `InitializeMint2`.
3. Every fixed-size extension initializer executes **strictly before** `InitializeMint2`.

### 2. Live Epoch-Aware Fee Transfers (`crates/remittance-sdk/src/operations.rs`)
- All public token transfers and seizures use **`transfer_checked_with_fee`** exclusively — never `transfer` or `transfer_checked`.
- Expected fees are never computed from a hardcoded or cached basis-point constant. Instead, `calculate_live_epoch_fee` unpacks the mint via `StateWithExtensions::<Mint>::unpack`, reads `TransferFeeConfig`, and invokes **`calculate_epoch_fee(current_epoch, amount)`** using the live `Clock` epoch so scheduled `older_transfer_fee` -> `newer_transfer_fee` epoch transitions settle without `FeeMismatch` failures.

### 3. `StateWithExtensions`-Exclusive Deserialization (`crates/remittance-sdk/src/state.rs`)
- Every mint and token account read across `remittance-sdk`, `delegated_transfer_agent`, and the integration test suites unpacks exclusively through **`StateWithExtensions::<Mint>::unpack`** and **`StateWithExtensions::<Account>::unpack`** (including `get_extension::<T>()` and `get_variable_len_extension::<TokenMetadata>()`). Raw `Pack::unpack` is never used.

### 4. Individual KYC Thaw Path
- Anyone (such as a fee-sponsoring relayer) can permissionlessly create a user's Associated Token Account, which automatically initializes in `AccountState::Frozen`.
- Once a user clears KYC, `freeze_authority` executes `thaw_account` on **that individual token account only**. The mint's `DefaultAccountState` remains `AccountState::Frozen`, ensuring all subsequently created accounts continue starting frozen.

### 5. V2 Re-Issued Mint: `PermanentDelegate` + Manual-Approval Confidential Transfers
Because Token-2022 mint extensions cannot be appended after `InitializeMint`, adding privacy and regulatory seizure on the same asset requires re-issuing the mint (`V2_MINT_EXTENSIONS`) with the V1 extension stack carried forward plus:
- **`PermanentDelegate`**: Grants the regulatory compliance authority irrevocable transfer/burn authority over public balances across all accounts for that mint.
- **`ConfidentialTransferMint` (`auto_approve_new_accounts = false`)**: Enforces **`approve_policy = manual`** so accounts cannot enter the confidential pool until explicitly approved via `ApproveAccount` by the `confidential_transfer_authority`, alongside an optional `auditor_elgamal_pubkey`.
- **`ConfidentialTransferFeeConfig`**: Required whenever `TransferFeeConfig` and `ConfidentialTransferMint` coexist on the same mint so confidential transfers cannot bypass protocol transfer fees.

### 6. End-to-End Confidential Transfer Lifecycle (`crates/remittance-sdk/src/confidential.rs`)
Implements the full Twisted ElGamal + AES-GCM-SIV confidential workflow using split **ZK ElGamal Proof Context State Accounts** (`ZkE1Gama1Proof11111111111111111111111111111`) so multi-proof operations remain comfortably below Solana's 1,232-byte legacy transaction size limit:
1. **Permissionless ATA Creation vs. Owner-Only `ConfigureAccount`**: Verifies that while a third-party relayer can create the ATA, only the wallet owner can sign `ConfigureAccount` (reallocating for `ConfidentialTransferAccount` + `ConfidentialTransferFeeAmount` and verifying `PubkeyValidityProofData`).
2. **Manual Policy Approval (`ApproveAccount`)**: Blocks confidential `Deposit` prior to approval; unlocks once `confidential_transfer_authority` signs `ApproveAccount`.
3. **`DepositConfidentialTokens` (`deposit`)**: Converts public `Account.amount` into encrypted 16-bit `lo` / 32-bit `hi` pending ElGamal ciphertexts.
4. **`ApplyPendingBalance` (`apply_pending_balance`)**: Rolls pending credits into `available_balance` and updates the owner's AES-encrypted `decryptable_available_balance`.
5. **Confidential `TransferWithFee`**: Generates and pre-verifies five split ZK proof context accounts (`VerifyCiphertextCommitmentEquality`, `VerifyBatchedGroupedCiphertext3HandlesValidity`, `VerifyPercentageWithCap`, `VerifyBatchedGroupedCiphertext2HandlesValidity`, `VerifyBatchedRangeProofU256`), executes `transfer_with_fee`, and closes all five context state accounts to reclaim rent.
6. **`ApplyPendingBalance` -> `WithdrawConfidentialTokens` (`withdraw`)**: Recipient rolls incoming confidential credits from pending into available balance first, verifies `VerifyCiphertextCommitmentEquality` + `VerifyBatchedRangeProofU64` proof contexts, withdraws back into public `Account.amount`, and closes the proof context accounts.

### 7. Delegated Automation Agent + `CpiGuard` (`programs/delegated_transfer_agent`)
Implements the non-custodial keeper/agent automation pattern:
1. User registers an `AgentPolicy` PDA (`["agent_policy", source_token_account]`) specifying an authorized `keeper` and `max_per_tx` cap.
2. User grants delegated token allowance to the `AgentPolicy` PDA at top-level via `ApproveChecked`.
3. User reallocates their token account for `ExtensionType::CpiGuard` and enables **`CpiGuard`** (`lock_cpi = true`).
4. With `CpiGuard` active:
   - Any CPI attempting to transfer using the **user's wallet signature** (`attempt_owner_cpi_transfer`) is **rejected** by Token-2022 with `CpiGuardTransferBlocked`.
   - The **exact same unmodified** `execute_delegated_transfer` instruction — signing via `invoke_signed` as the pre-approved `AgentPolicy` PDA delegate and computing the live fee via `StateWithExtensions::<Mint>` + `calculate_epoch_fee` + `transfer_checked_with_fee` — **succeeds cleanly**.

---

## Security Analysis: What Happens If a Sanctioned User Moves Their Balance Into the Confidential System Before the Permanent Delegate Acts?

Combining **`PermanentDelegate`** (regulatory seizure) and **`ConfidentialTransferMint`** (Twisted ElGamal balance privacy) on the same Token-2022 mint exposes a fundamental **architectural and cryptographic gap**: **once a sanctioned user deposits their tokens into the confidential balance subsystem, the `PermanentDelegate` can no longer seize, transfer, or burn those funds.**

```mermaid
sequenceDiagram
    participant User as Sanctioned User
    participant T22 as Token-2022 Runtime
    participant PD as PermanentDelegate
    participant FA as FreezeAuthority

    User->>T22: DepositConfidentialTokens(500 rUSD)
    Note over T22: base.amount: 500 -> 0<br/>pending_balance (ElGamal): +500
    PD->>T22: transfer_checked_with_fee(500 rUSD)
    T22-->>PD: Error: InsufficientFunds (reads base.amount == 0)
    PD->>T22: ConfidentialTransferInstruction::Withdraw
    T22-->>PD: Error: OwnerMismatch + impossible without User's ElGamalSecretKey
    FA->>T22: FreezeAccount(user_ata)
    User->>T22: Withdraw / ConfidentialTransfer
    T22-->>User: Error: AccountFrozen (funds immobilized in unseizable limbo)
```

### Why Seizure Fails Across Four Distinct Layers

1. **Balance Partitioning (`Account.amount == 0`)**
   When the user executes `ConfidentialTransferInstruction::Deposit`, Token-2022 debits the plaintext base token account field (`token_account.base.amount`) down to `0` and credits the extension's Twisted ElGamal ciphertexts (`pending_balance_lo` / `pending_balance_hi`, later consolidated into `available_balance`). Standard `PermanentDelegate` seizure paths (`transfer_checked_with_fee` and `burn_checked`) operate **exclusively** on `token_account.base.amount` and immediately fail with `TokenError::InsufficientFunds`.

2. **Protocol-Level Authority Exclusion (`OwnerMismatch`)**
   In `spl-token-2022`'s confidential processor (`confidential_transfer/processor.rs`), `process_withdraw`, `process_transfer`, `process_apply_pending_balance`, and `process_empty_account` validate authorization via `Processor::validate_owner(program_id, &token_account.base.owner, ...)` rather than checking the mint's `PermanentDelegate`. Unlike public transfers and burns, **Token-2022 grants `PermanentDelegate` zero authority over confidential balance instructions**.

3. **Cryptographic Impossibility Under Twisted ElGamal (Even With an Auditor Key)**
   This gap is not merely a missing `if authority == permanent_delegate` check — it is enforced by the cryptography itself:
   - Every confidential `Withdraw` or `Transfer` from `available_balance` requires a valid **`CiphertextCommitmentEqualityProofData`** (paired with a `BatchedRangeProof`) certifying that the homomorphically updated `available_balance` ciphertext encrypts the exact non-negative remaining balance committed in a fresh Pedersen commitment.
   - Generating `CiphertextCommitmentEqualityProofData::new` mathematically requires the account holder's private **`ElGamalSecretKey`** $s$ (where $P_{\text{owner}} = s^{-1} H$). Only the sanctioned user possesses $s$.
   - Configuring an **`auditor_elgamal_pubkey`** on `ConfidentialTransferMint` does **not** enable seizure: the auditor key only receives an encrypted handle on confidential *transfer payloads* for compliance visibility. It cannot decrypt `available_balance` directly if no transfers occurred, never reveals the user's `ElGamalSecretKey` $s$, and cannot forge a zero-knowledge proof opening the user's `available_balance` ciphertext.

4. **Containment vs. Recovery Deadlock (`FreezeAccount` & Supply Stranding)**
   - **If `FreezeAccount` is NOT called**: The sanctioned wallet completely evades `PermanentDelegate` seizure. They can call `ApplyPendingBalance` and continue transferring value confidentially to other approved accounts while their public balance reads `0`.
   - **If `FreezeAccount` IS called by `freeze_authority`**: While internal bookkeeping consolidation (`ApplyPendingBalance`) touches no external balance, Token-2022 explicitly enforces `if token_account.base.is_frozen() { return Err(TokenError::AccountFrozen.into()); }` on `Withdraw`, confidential `Transfer` / `TransferWithFee`, and `Deposit`. The issuer achieves **containment** (the sanctioned user cannot withdraw or transfer the shielded tokens), **not seizure/recovery**: the funds remain permanently locked inside encrypted state, unrecoverable by the issuer.
   - **Secondary Consequence on `MintCloseAuthority`**: Because the frozen confidential tokens can never be seized or burned, `Mint.supply` can never return to `0`, permanently preventing the issuer from decommissioning and closing the mint via `MintCloseAuthority`.

### Design Takeaways for Regulated Stablecoin Issuers
- **Manual Confidential Gatekeeping (`approve_policy = manual`)**: Never enable `auto_approve_new_accounts = true` on a seizable regulated stablecoin; restrict `ApproveAccount` to continuously screened, higher-trust tiers.
- **Freeze-First Incident Response**: Sanctions playbooks must atomically execute `FreezeAccount` ahead of or alongside any public designation so wallets cannot front-run enforcement via `DepositConfidentialTokens`, and seize public `base.amount` *before* freezing (or thaw-seize-refreeze atomically within a single transaction for public balances).

---

## Build & Run Tests

### Prerequisites
- Rust `1.89.0+`
- Solana / Agave CLI `3.1.x` (`cargo-build-sbf`)

### 1. Compile the On-Chain Delegated Agent SBF Program
```bash
cargo build-sbf --manifest-path programs/delegated_transfer_agent/Cargo.toml
```

### 2. Run the Full Workspace Integration Test Suite
```bash
cargo test --workspace
```
