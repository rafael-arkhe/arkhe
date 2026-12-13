//! Canonical Merkle Mountain Range (MMR) profile identifiers and fail-closed
//! [`MmrProfilePolicy`] verification policy.
//!
//! All new MMR checkpoints, receipts, and proofs across the Arkhe ecosystem use
//! [`MmrProfile::AkgMmrV2`] (`"AKG-MMR-v2"`) by default. Legacy MMR formats
//! ([`MmrProfile::LegacyRootV1`], [`MmrProfile::LegacyOvbV2`], and
//! [`MmrProfile::LegacyWormgraphV1`]) remain verifiable read-only only when
//! explicitly authorized via [`MmrProfilePolicy`].

use std::fmt;

const MMR_PROFILE_BIT_AKG_MMR_V2: u8 = 1 << 0;
const MMR_PROFILE_BIT_LEGACY_ROOT_V1: u8 = 1 << 1;
const MMR_PROFILE_BIT_LEGACY_OVB_V2: u8 = 1 << 2;
const MMR_PROFILE_BIT_LEGACY_WORMGRAPH_V1: u8 = 1 << 3;

/// Canonical identifier for BLAKE3 Merkle Mountain Range (MMR) root and proof
/// encodings across the Arkhe stack.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
#[repr(u16)]
pub enum MmrProfile {
    /// Canonical production `AKG-MMR-v2` profile (`arkhe-mmr`).
    #[default]
    AkgMmrV2 = 1,
    /// Legacy `arkhe-mmr/root/v1` attestation MMR profile (read-only compatibility).
    LegacyRootV1 = 2,
    /// Legacy `.ovb` v2 right-to-left peak-bagging profile (read-only compatibility).
    LegacyOvbV2 = 3,
    /// Legacy `arkhe-mmr@1` WormGraph anchored checkpoint profile (read-only compatibility).
    LegacyWormgraphV1 = 4,
}

impl MmrProfile {
    /// All registered MMR profiles in canonical order.
    pub const ALL: &'static [Self] = &[
        Self::AkgMmrV2,
        Self::LegacyRootV1,
        Self::LegacyOvbV2,
        Self::LegacyWormgraphV1,
    ];

    /// Returns the canonical wire identifier for this MMR profile.
    #[must_use]
    pub const fn as_u16(self) -> u16 {
        self as u16
    }

    /// Parses a wire identifier into an [`MmrProfile`], rejecting unknown values.
    #[must_use]
    pub const fn from_u16(raw: u16) -> Option<Self> {
        match raw {
            1 => Some(Self::AkgMmrV2),
            2 => Some(Self::LegacyRootV1),
            3 => Some(Self::LegacyOvbV2),
            4 => Some(Self::LegacyWormgraphV1),
            _ => None,
        }
    }

    /// Returns the canonical string identifier for this MMR profile.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::AkgMmrV2 => "AKG-MMR-v2",
            Self::LegacyRootV1 => "arkhe-mmr/root/v1",
            Self::LegacyOvbV2 => "arkhe-mmr-ovb/v2",
            Self::LegacyWormgraphV1 => "arkhe-mmr@1",
        }
    }

    /// Parses a canonical MMR profile string identifier, rejecting unknown values.
    #[must_use]
    pub fn from_str_id(label: &str) -> Option<Self> {
        match label {
            "AKG-MMR-v2" => Some(Self::AkgMmrV2),
            "arkhe-mmr/root/v1" => Some(Self::LegacyRootV1),
            "arkhe-mmr-ovb/v2" => Some(Self::LegacyOvbV2),
            "arkhe-mmr@1" => Some(Self::LegacyWormgraphV1),
            _ => None,
        }
    }

    /// Returns `true` if this profile is the canonical production MMR profile.
    #[must_use]
    pub const fn is_canonical(self) -> bool {
        matches!(self, Self::AkgMmrV2)
    }

    /// Returns `true` if this profile is restricted to read-only legacy verification.
    #[must_use]
    pub const fn is_legacy(self) -> bool {
        !self.is_canonical()
    }

    const fn bit(self) -> u8 {
        match self {
            Self::AkgMmrV2 => MMR_PROFILE_BIT_AKG_MMR_V2,
            Self::LegacyRootV1 => MMR_PROFILE_BIT_LEGACY_ROOT_V1,
            Self::LegacyOvbV2 => MMR_PROFILE_BIT_LEGACY_OVB_V2,
            Self::LegacyWormgraphV1 => MMR_PROFILE_BIT_LEGACY_WORMGRAPH_V1,
        }
    }
}

impl fmt::Display for MmrProfile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Error returned when an MMR profile is unknown or disallowed by
/// [`MmrProfilePolicy`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MmrProfileError {
    /// The supplied MMR profile identifier is not recognized.
    UnknownProfile(String),
    /// The MMR profile is disallowed by the caller's [`MmrProfilePolicy`].
    DisallowedProfile {
        /// The profile declared by the artifact or caller.
        profile: MmrProfile,
    },
}

impl fmt::Display for MmrProfileError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnknownProfile(label) => write!(f, "unknown MMR profile '{label}'"),
            Self::DisallowedProfile { profile } => {
                write!(
                    f,
                    "MMR profile '{profile}' is disallowed by MmrProfilePolicy"
                )
            }
        }
    }
}

impl std::error::Error for MmrProfileError {}

/// Explicit fail-closed policy specifying which [`MmrProfile`] values a
/// verifier accepts.
///
/// Defaults to [`MmrProfilePolicy::akg_mmr_v2_only`] so production verifiers
/// reject legacy MMR profiles unless the caller explicitly enables read-only
/// compatibility. Verifiers must never silently fall back across MMR profiles.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct MmrProfilePolicy {
    allowed_mask: u8,
}

impl Default for MmrProfilePolicy {
    fn default() -> Self {
        Self::akg_mmr_v2_only()
    }
}

impl MmrProfilePolicy {
    /// Safe production default: accepts only [`MmrProfile::AkgMmrV2`].
    #[must_use]
    pub const fn akg_mmr_v2_only() -> Self {
        Self {
            allowed_mask: MMR_PROFILE_BIT_AKG_MMR_V2,
        }
    }

    /// Constructs a policy from an explicit slice of allowed [`MmrProfile`]s.
    ///
    /// An empty slice rejects every profile (fail-closed).
    #[must_use]
    pub fn from_allowed(profiles: &[MmrProfile]) -> Self {
        let mut mask = 0u8;
        for &profile in profiles {
            mask |= profile.bit();
        }
        Self { allowed_mask: mask }
    }

    /// Returns a new policy that additionally permits read-only verification
    /// of legacy [`MmrProfile::LegacyRootV1`] (`arkhe-mmr/root/v1`).
    #[must_use]
    pub const fn with_legacy_root_v1(self) -> Self {
        Self {
            allowed_mask: self.allowed_mask | MMR_PROFILE_BIT_LEGACY_ROOT_V1,
        }
    }

    /// Returns a new policy that additionally permits read-only verification
    /// of legacy [`MmrProfile::LegacyOvbV2`] (`.ovb` v2).
    #[must_use]
    pub const fn with_legacy_ovb_v2(self) -> Self {
        Self {
            allowed_mask: self.allowed_mask | MMR_PROFILE_BIT_LEGACY_OVB_V2,
        }
    }

    /// Returns a new policy that additionally permits read-only verification
    /// of legacy [`MmrProfile::LegacyWormgraphV1`] (`arkhe-mmr@1`).
    #[must_use]
    pub const fn with_legacy_wormgraph_v1(self) -> Self {
        Self {
            allowed_mask: self.allowed_mask | MMR_PROFILE_BIT_LEGACY_WORMGRAPH_V1,
        }
    }

    /// Returns `true` if `profile` is explicitly permitted by this policy.
    #[must_use]
    pub const fn allows(self, profile: MmrProfile) -> bool {
        (self.allowed_mask & profile.bit()) != 0
    }

    /// Enforces this policy against `profile`, failing closed on disallowance.
    pub const fn require_allowed(self, profile: MmrProfile) -> Result<(), MmrProfileError> {
        if self.allows(profile) {
            Ok(())
        } else {
            Err(MmrProfileError::DisallowedProfile { profile })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_profile_and_policy_are_akg_mmr_v2_only() {
        assert_eq!(MmrProfile::default(), MmrProfile::AkgMmrV2);
        let policy = MmrProfilePolicy::default();
        assert_eq!(policy, MmrProfilePolicy::akg_mmr_v2_only());
        assert!(policy.allows(MmrProfile::AkgMmrV2));
        assert!(!policy.allows(MmrProfile::LegacyRootV1));
        assert!(!policy.allows(MmrProfile::LegacyOvbV2));
        assert!(!policy.allows(MmrProfile::LegacyWormgraphV1));
        assert_eq!(policy.require_allowed(MmrProfile::AkgMmrV2), Ok(()));
        assert_eq!(
            policy.require_allowed(MmrProfile::LegacyRootV1),
            Err(MmrProfileError::DisallowedProfile {
                profile: MmrProfile::LegacyRootV1
            })
        );
        assert_eq!(
            policy.require_allowed(MmrProfile::LegacyOvbV2),
            Err(MmrProfileError::DisallowedProfile {
                profile: MmrProfile::LegacyOvbV2
            })
        );
        assert_eq!(
            policy.require_allowed(MmrProfile::LegacyWormgraphV1),
            Err(MmrProfileError::DisallowedProfile {
                profile: MmrProfile::LegacyWormgraphV1
            })
        );
    }

    #[test]
    fn opt_in_legacy_flags_are_independent_and_empty_policy_fails_closed() {
        let empty = MmrProfilePolicy::from_allowed(&[]);
        for &profile in MmrProfile::ALL {
            assert!(!empty.allows(profile));
            assert!(empty.require_allowed(profile).is_err());
        }

        let with_v1 = MmrProfilePolicy::default().with_legacy_root_v1();
        assert!(with_v1.allows(MmrProfile::AkgMmrV2));
        assert!(with_v1.allows(MmrProfile::LegacyRootV1));
        assert!(!with_v1.allows(MmrProfile::LegacyOvbV2));
        assert!(!with_v1.allows(MmrProfile::LegacyWormgraphV1));

        let with_ovb = MmrProfilePolicy::default().with_legacy_ovb_v2();
        assert!(with_ovb.allows(MmrProfile::LegacyOvbV2));
        assert!(!with_ovb.allows(MmrProfile::LegacyRootV1));
        assert!(!with_ovb.allows(MmrProfile::LegacyWormgraphV1));

        let with_wg = MmrProfilePolicy::default().with_legacy_wormgraph_v1();
        assert!(with_wg.allows(MmrProfile::LegacyWormgraphV1));
        assert!(!with_wg.allows(MmrProfile::LegacyRootV1));
        assert!(!with_wg.allows(MmrProfile::LegacyOvbV2));
    }

    #[test]
    fn mmr_profile_identifiers_roundtrip() {
        for &profile in MmrProfile::ALL {
            assert_eq!(MmrProfile::from_u16(profile.as_u16()), Some(profile));
            assert_eq!(MmrProfile::from_str_id(profile.as_str()), Some(profile));
            assert_eq!(profile.to_string(), profile.as_str());
        }
        assert_eq!(MmrProfile::from_u16(0), None);
        assert_eq!(MmrProfile::from_u16(99), None);
        assert_eq!(MmrProfile::from_str_id("unknown-mmr"), None);
    }
}
