//! # skill-host-container
//!
//! Host and workload defence:
//! * [`fim`]: file integrity baselines with BLAKE3, confined to allowed roots;
//! * [`procs`]: suspicious process detection from `/proc` without `unsafe`;
//! * [`container`]: quarantine by cutting the network, never by killing, so
//!   forensic evidence (memory, files) survives.
#![forbid(unsafe_code)]

pub mod container;
pub mod fim;
pub mod procs;

pub use container::{ContainerRuntime, ContainerSkill, Workload};
pub use fim::{Baseline, FimReport};
pub use procs::{ProcFlag, SuspiciousProcess, classify, scan_proc};
