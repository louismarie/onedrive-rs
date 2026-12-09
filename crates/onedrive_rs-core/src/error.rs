use thiserror::Error;

/// Typed error enum for all `onedrive_rs-core` operations.
#[derive(Debug, Error)]
pub enum CoreError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("JSON serialization error: {0}")]
    Json(#[from] serde_json::Error),

    #[error("invalid path '{path}': {reason}")]
    InvalidPath { path: String, reason: String },

    #[error("invalid byte range: {0}")]
    InvalidRange(String),

    #[error("upload session error: {0}")]
    UploadSession(String),

    #[error("Graph delta protocol error: {0}")]
    DeltaProtocol(String),

    #[error("corrupt sync journal: {0}")]
    JournalCorrupt(String),

    #[error("simulation error: {0}")]
    Simulation(String),
}
