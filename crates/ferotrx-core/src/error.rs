use std::io;

/// Errors returned by the FeroTRX core library.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("I/O error: {0}")]
    Io(#[from] io::Error),
    #[error("capture is not a pcap or pcapng file (magic {0:02x?})")]
    UnknownFormat([u8; 4]),
    #[error("malformed capture: {0}")]
    Malformed(String),
    #[error("packets mix link types {0} and {1}; one output needs a single link type")]
    MixedLinkTypes(u32, u32),
    #[error("invalid rate: {0}")]
    InvalidRate(String),
    #[error("{0}")]
    InvalidSpec(String),
    #[error("tcp: {0}")]
    Tcp(String),
    #[error("udp: {0}")]
    Udp(String),
    #[error("hosts: {0}")]
    Host(String),
    #[error("benchmark: {0}")]
    Bench(String),
    #[error("profile: {0}")]
    Profile(String),
    #[error("sending packet {index} failed: {source}")]
    Sink {
        index: u64,
        #[source]
        source: crate::SinkError,
    },
}

// Errors of the pcap-file crate: I/O errors stay I/O errors, the rest means
// the capture is malformed.

impl From<pcap_file::pcap::PcapReadError> for Error {
    fn from(e: pcap_file::pcap::PcapReadError) -> Self {
        match e {
            pcap_file::pcap::PcapReadError::Io(io) => Error::Io(io),
            other => Error::Malformed(other.to_string()),
        }
    }
}

impl From<pcap_file::pcap::PcapWriteError> for Error {
    fn from(e: pcap_file::pcap::PcapWriteError) -> Self {
        match e {
            pcap_file::pcap::PcapWriteError::Io(io)
            | pcap_file::pcap::PcapWriteError::FieldWriteFailed(_, io) => Error::Io(io),
            other => Error::Malformed(other.to_string()),
        }
    }
}

impl From<pcap_file::pcap::PcapValidationError> for Error {
    fn from(e: pcap_file::pcap::PcapValidationError) -> Self {
        Error::Malformed(e.to_string())
    }
}

impl From<pcap_file::pcapng::PcapNgReadError> for Error {
    fn from(e: pcap_file::pcapng::PcapNgReadError) -> Self {
        match e {
            pcap_file::pcapng::PcapNgReadError::Io(io) => Error::Io(io),
            other => Error::Malformed(other.to_string()),
        }
    }
}

/// Result type of the FeroTRX core library.
pub type Result<T> = std::result::Result<T, Error>;
