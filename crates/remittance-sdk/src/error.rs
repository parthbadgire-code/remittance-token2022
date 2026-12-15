use core::fmt;
use solana_program_error::ProgramError;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RemittanceError {
    Program(ProgramError),
    FeeCalculationOverflow,
    ConfidentialProofGeneration(&'static str),
    DecryptionFailed,
    PendingBalanceConversion,
}

impl fmt::Display for RemittanceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Program(err) => write!(f, "program error: {err}"),
            Self::FeeCalculationOverflow => write!(f, "epoch transfer fee calculation overflow"),
            Self::ConfidentialProofGeneration(msg) => {
                write!(f, "confidential ZK proof generation failed: {msg}")
            }
            Self::DecryptionFailed => write!(f, "failed to decrypt confidential balance"),
            Self::PendingBalanceConversion => {
                write!(f, "failed to combine lo/hi pending balance ciphertexts")
            }
        }
    }
}

impl std::error::Error for RemittanceError {}

impl From<ProgramError> for RemittanceError {
    fn from(value: ProgramError) -> Self {
        Self::Program(value)
    }
}
