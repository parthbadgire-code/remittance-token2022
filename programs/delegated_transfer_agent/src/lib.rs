use anchor_lang::prelude::*;
use spl_token_2022_interface::{
    extension::{
        transfer_fee::{instruction::transfer_checked_with_fee, TransferFeeConfig},
        BaseStateWithExtensions, StateWithExtensions,
    },
    state::{Account as Token2022Account, Mint as Token2022Mint},
    ID as TOKEN_2022_PROGRAM_ID,
};

declare_id!("8rzoNTXjAtspjCSk6G12p6AmLsvPDQ1VMeXbTyQM8bq6");

pub const AGENT_POLICY_SEED: &[u8] = b"agent_policy";

#[error_code]
pub enum AgentError {
    #[msg("Amount must be greater than zero")]
    ZeroAmount,
    #[msg("Transfer exceeds per-transaction policy cap")]
    ExceedsMaxPerTx,
    #[msg("Unauthorized keeper signer")]
    UnauthorizedKeeper,
    #[msg("Invalid Token-2022 program ID")]
    InvalidTokenProgram,
    #[msg("Failed to unpack Token-2022 state via StateWithExtensions")]
    InvalidExtensionState,
    #[msg("Mint mismatch against registered agent policy")]
    MintMismatch,
    #[msg("Source token account mismatch against registered agent policy")]
    SourceAccountMismatch,
    #[msg("Fee calculation overflowed")]
    FeeOverflow,
}

#[account]
#[derive(InitSpace)]
pub struct AgentPolicy {
    pub owner: Pubkey,
    pub keeper: Pubkey,
    pub mint: Pubkey,
    pub source_token_account: Pubkey,
    pub max_per_tx: u64,
    pub total_transferred: u64,
    pub bump: u8,
}

fn to_spl_pubkey(pk: &Pubkey) -> solana_pubkey::Pubkey {
    solana_pubkey::Pubkey::new_from_array(pk.to_bytes())
}

fn to_anchor_ix(ix: solana_instruction::Instruction) -> anchor_lang::solana_program::instruction::Instruction {
    anchor_lang::solana_program::instruction::Instruction {
        program_id: Pubkey::new_from_array(ix.program_id.to_bytes()),
        accounts: ix
            .accounts
            .into_iter()
            .map(|m| anchor_lang::solana_program::instruction::AccountMeta {
                pubkey: Pubkey::new_from_array(m.pubkey.to_bytes()),
                is_signer: m.is_signer,
                is_writable: m.is_writable,
            })
            .collect(),
        data: ix.data,
    }
}

#[program]
pub mod delegated_transfer_agent {
    use super::*;

    /// Registers an automated transfer policy whose PDA acts as the Token-2022 delegate.
    /// The account owner subsequently grants `ApproveChecked` to `agent_policy` at top-level
    /// and may enable `CpiGuard` on `source_token_account` without breaking delegated transfers.
    pub fn register_agent(
        ctx: Context<RegisterAgent>,
        keeper: Pubkey,
        max_per_tx: u64,
    ) -> Result<()> {
        require!(max_per_tx > 0, AgentError::ZeroAmount);
        require!(
            ctx.accounts.token_program.key().to_bytes() == TOKEN_2022_PROGRAM_ID.to_bytes(),
            AgentError::InvalidTokenProgram
        );

        let mint_key = ctx.accounts.mint.key();
        let owner_key = ctx.accounts.owner.key();

        {
            let mint_data = ctx.accounts.mint.try_borrow_data()?;
            let _mint_state = StateWithExtensions::<Token2022Mint>::unpack(&mint_data)
                .map_err(|_| error!(AgentError::InvalidExtensionState))?;

            let source_data = ctx.accounts.source_token_account.try_borrow_data()?;
            let source_state = StateWithExtensions::<Token2022Account>::unpack(&source_data)
                .map_err(|_| error!(AgentError::InvalidExtensionState))?;

            require!(
                source_state.base.mint.to_bytes() == mint_key.to_bytes(),
                AgentError::MintMismatch
            );
            require!(
                source_state.base.owner.to_bytes() == owner_key.to_bytes(),
                AgentError::SourceAccountMismatch
            );
        }

        ctx.accounts.agent_policy.set_inner(AgentPolicy {
            owner: owner_key,
            keeper,
            mint: mint_key,
            source_token_account: ctx.accounts.source_token_account.key(),
            max_per_tx,
            total_transferred: 0,
            bump: ctx.bumps.agent_policy,
        });

        Ok(())
    }

    /// Executes a delegated transfer on the user's behalf via the `agent_policy` PDA delegate.
    /// Computes the live epoch fee via `StateWithExtensions::<Mint>` + `calculate_epoch_fee`
    /// and invokes `transfer_checked_with_fee`. Works identically before and after `CpiGuard`
    /// is enabled on `source_token_account`.
    pub fn execute_delegated_transfer(
        ctx: Context<ExecuteDelegatedTransfer>,
        amount: u64,
    ) -> Result<()> {
        require!(amount > 0, AgentError::ZeroAmount);
        let policy = &ctx.accounts.agent_policy;
        require!(amount <= policy.max_per_tx, AgentError::ExceedsMaxPerTx);
        require!(
            ctx.accounts.keeper.key() == policy.keeper,
            AgentError::UnauthorizedKeeper
        );
        require!(
            ctx.accounts.token_program.key().to_bytes() == TOKEN_2022_PROGRAM_ID.to_bytes(),
            AgentError::InvalidTokenProgram
        );
        require!(
            ctx.accounts.mint.key() == policy.mint,
            AgentError::MintMismatch
        );
        require!(
            ctx.accounts.source_token_account.key() == policy.source_token_account,
            AgentError::SourceAccountMismatch
        );

        let current_epoch = Clock::get()?.epoch;
        let (decimals, fee) = {
            let mint_data = ctx.accounts.mint.try_borrow_data()?;
            let mint_state = StateWithExtensions::<Token2022Mint>::unpack(&mint_data)
                .map_err(|_| error!(AgentError::InvalidExtensionState))?;
            let fee_cfg = mint_state
                .get_extension::<TransferFeeConfig>()
                .map_err(|_| error!(AgentError::InvalidExtensionState))?;
            let calculated_fee = fee_cfg
                .calculate_epoch_fee(current_epoch, amount)
                .ok_or_else(|| error!(AgentError::FeeOverflow))?;
            (mint_state.base.decimals, calculated_fee)
        };

        let spl_ix = transfer_checked_with_fee(
            &TOKEN_2022_PROGRAM_ID,
            &to_spl_pubkey(&ctx.accounts.source_token_account.key()),
            &to_spl_pubkey(&ctx.accounts.mint.key()),
            &to_spl_pubkey(&ctx.accounts.destination_token_account.key()),
            &to_spl_pubkey(&ctx.accounts.agent_policy.key()),
            &[],
            amount,
            decimals,
            fee,
        )
        .map_err(|_| error!(AgentError::InvalidExtensionState))?;

        let source_key = ctx.accounts.source_token_account.key();
        let signer_seeds: &[&[&[u8]]] = &[&[
            AGENT_POLICY_SEED,
            source_key.as_ref(),
            &[ctx.accounts.agent_policy.bump],
        ]];

        anchor_lang::solana_program::program::invoke_signed(
            &to_anchor_ix(spl_ix),
            &[
                ctx.accounts.source_token_account.to_account_info(),
                ctx.accounts.mint.to_account_info(),
                ctx.accounts.destination_token_account.to_account_info(),
                ctx.accounts.agent_policy.to_account_info(),
            ],
            signer_seeds,
        )?;

        ctx.accounts.agent_policy.total_transferred = ctx
            .accounts
            .agent_policy
            .total_transferred
            .saturating_add(amount);

        Ok(())
    }

    /// Diagnostic CPI entrypoint that forwards the user's own wallet signature into Token-2022.
    /// Once `CpiGuard` is enabled on `source_token_account`, Token-2022 rejects this path with
    /// `CpiGuardTransferBlocked`, whereas `execute_delegated_transfer` (PDA delegate) succeeds.
    pub fn attempt_owner_cpi_transfer(
        ctx: Context<AttemptOwnerCpiTransfer>,
        amount: u64,
    ) -> Result<()> {
        require!(amount > 0, AgentError::ZeroAmount);
        require!(
            ctx.accounts.token_program.key().to_bytes() == TOKEN_2022_PROGRAM_ID.to_bytes(),
            AgentError::InvalidTokenProgram
        );

        let current_epoch = Clock::get()?.epoch;
        let (decimals, fee) = {
            let mint_data = ctx.accounts.mint.try_borrow_data()?;
            let mint_state = StateWithExtensions::<Token2022Mint>::unpack(&mint_data)
                .map_err(|_| error!(AgentError::InvalidExtensionState))?;
            let fee_cfg = mint_state
                .get_extension::<TransferFeeConfig>()
                .map_err(|_| error!(AgentError::InvalidExtensionState))?;
            let calculated_fee = fee_cfg
                .calculate_epoch_fee(current_epoch, amount)
                .ok_or_else(|| error!(AgentError::FeeOverflow))?;
            (mint_state.base.decimals, calculated_fee)
        };

        let spl_ix = transfer_checked_with_fee(
            &TOKEN_2022_PROGRAM_ID,
            &to_spl_pubkey(&ctx.accounts.source_token_account.key()),
            &to_spl_pubkey(&ctx.accounts.mint.key()),
            &to_spl_pubkey(&ctx.accounts.destination_token_account.key()),
            &to_spl_pubkey(&ctx.accounts.owner.key()),
            &[],
            amount,
            decimals,
            fee,
        )
        .map_err(|_| error!(AgentError::InvalidExtensionState))?;

        anchor_lang::solana_program::program::invoke(
            &to_anchor_ix(spl_ix),
            &[
                ctx.accounts.source_token_account.to_account_info(),
                ctx.accounts.mint.to_account_info(),
                ctx.accounts.destination_token_account.to_account_info(),
                ctx.accounts.owner.to_account_info(),
            ],
        )?;

        Ok(())
    }
}

#[derive(Accounts)]
pub struct RegisterAgent<'info> {
    #[account(mut)]
    pub owner: Signer<'info>,

    /// CHECK: Validated via `StateWithExtensions::<Mint>::unpack`
    pub mint: UncheckedAccount<'info>,

    /// CHECK: Validated via `StateWithExtensions::<Account>::unpack`
    pub source_token_account: UncheckedAccount<'info>,

    #[account(
        init,
        payer = owner,
        space = 8 + AgentPolicy::INIT_SPACE,
        seeds = [AGENT_POLICY_SEED, source_token_account.key().as_ref()],
        bump
    )]
    pub agent_policy: Account<'info, AgentPolicy>,

    /// CHECK: Verified equal to `spl_token_2022_interface::ID`
    pub token_program: UncheckedAccount<'info>,
    pub system_program: Program<'info, System>,
}

#[derive(Accounts)]
pub struct ExecuteDelegatedTransfer<'info> {
    pub keeper: Signer<'info>,

    #[account(
        mut,
        seeds = [AGENT_POLICY_SEED, source_token_account.key().as_ref()],
        bump = agent_policy.bump
    )]
    pub agent_policy: Account<'info, AgentPolicy>,

    /// CHECK: Validated via `StateWithExtensions::<Mint>::unpack`
    pub mint: UncheckedAccount<'info>,

    /// CHECK: Validated against `agent_policy.source_token_account`
    #[account(mut)]
    pub source_token_account: UncheckedAccount<'info>,

    /// CHECK: Validated by Token-2022 `transfer_checked_with_fee` CPI
    #[account(mut)]
    pub destination_token_account: UncheckedAccount<'info>,

    /// CHECK: Verified equal to `spl_token_2022_interface::ID`
    pub token_program: UncheckedAccount<'info>,
}

#[derive(Accounts)]
pub struct AttemptOwnerCpiTransfer<'info> {
    pub owner: Signer<'info>,

    /// CHECK: Validated via `StateWithExtensions::<Mint>::unpack`
    pub mint: UncheckedAccount<'info>,

    /// CHECK: Validated by Token-2022 CPI
    #[account(mut)]
    pub source_token_account: UncheckedAccount<'info>,

    /// CHECK: Validated by Token-2022 CPI
    #[account(mut)]
    pub destination_token_account: UncheckedAccount<'info>,

    /// CHECK: Verified equal to `spl_token_2022_interface::ID`
    pub token_program: UncheckedAccount<'info>,
}
