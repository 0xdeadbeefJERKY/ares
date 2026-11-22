//! Blue-feature compatibility shims for red-side code paths.
//!
//! `BLUE_SIMULATED_SOURCE_PREFIX` marks sources created by blue benchmark
//! replay. In a `--no-default-features` (no-blue) build nothing can ever
//! create such sources, so the red-side `starts_with` checks are dead code —
//! but they must stay *correct*: the shim keeps the constant's value identical
//! to the blue module's, so any code (including tests) that feeds a
//! `blue_simulated:` string gets the same behavior in both builds.

#[cfg(feature = "blue")]
pub use crate::orchestrator::blue::simulated_response::BLUE_SIMULATED_SOURCE_PREFIX;

#[cfg(not(feature = "blue"))]
pub const BLUE_SIMULATED_SOURCE_PREFIX: &str = "blue_simulated:";

#[cfg(all(test, not(feature = "blue")))]
mod tests {
    use super::BLUE_SIMULATED_SOURCE_PREFIX;

    #[test]
    fn prefix_matches_the_blue_modules_value() {
        // Same bytes as orchestrator::blue::simulated_response in a blue
        // build — behavioral parity between the two build profiles.
        assert_eq!(BLUE_SIMULATED_SOURCE_PREFIX, "blue_simulated:");
    }

    #[test]
    fn ordinary_tool_output_is_never_blue_simulated() {
        assert!(!"nmap -sS 10.1.10.10".starts_with(BLUE_SIMULATED_SOURCE_PREFIX));
        assert!(!"impacket-secretsdump output".starts_with(BLUE_SIMULATED_SOURCE_PREFIX));
    }
}
