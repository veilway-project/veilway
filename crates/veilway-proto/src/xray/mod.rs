//! Xray-core as the desktop apps run it for legacy profiles ("Xray in the desktop apps"): the release and its pins, which profiles can connect (`profile`) and the document the child reads from standard input (`document`). No IO here.
pub mod document;
pub mod profile;

/// The release of Xray-core the apps and the node run.
pub const RELEASE: &str = "v26.12.22";

/// The SHA-256 of a target's archive as the release publishes it, and of the `xray` executable the archive holds. A target without a pair is not installed.
pub struct Pin {
	pub target: &'static str,
	pub archive: &'static str,
	pub executable: &'static str,
}

// Linux: the archive values are from the installer's pins (scripts/veilway.sh) and the executables from the node's (engine/xray.rs). macOS and Windows: the archive values are the `.dgst` files of the release, each checked against its archive, and the executables are the `xray` or `xray.exe` entry of that archive, hashed as delivered.
pub const PINS: [Pin; 6] = [
	Pin {target: "linux-64", archive: "70d9c5eaee8950b117c1a00ee118ae1e65d3bfd4217c7447a4b37b0cb9d7d34e", executable: "1c5640ac2686869b34620ced0677c46482279bd371fb290dc4bade4a5fec7fcd"},
	Pin {target: "linux-arm64-v8a", archive: "8285bb6947cd549abdee391ec022860bdf1230a410b4fc57bd2ecbedbe9c4bd6", executable: "8c93d7893cbd54510232fa30c3e0a53282b1b531bc949f077976f86ee473bd42"},
	Pin {target: "macos-64", archive: "feb840618e02b5df981a920f19b00222c5ff939dfde8e56ac2f7b2cf5a91e6da", executable: "139ea095c50636b6a6e15a06d0370adf1840a30be0dfc0d9962e248ad095e2c3"},
	Pin {target: "macos-arm64-v8a", archive: "c3557df4142391c5d10e9f05ef35bd7ed5ea0bb6e6d847eeb03ec350db2f130d", executable: "382a6da7ba6f36ae88bc2e44bc72d2cf2d22c5f8d18e5f7473bc8121b214afad"},
	Pin {target: "windows-64", archive: "911102b2e68f91e38c44a54081657c25c586a1f4119a809b68e24c2e382a369d", executable: "ae822a90c80378365c4656b6606b3f226d36aa7cd4c1255c37fb8f031fcab3eb"},
	Pin {target: "windows-arm64-v8a", archive: "7617ed02a0cbe8c1257d042b3adc0ce480df148fbd60dce72259341e606811db", executable: "5e77064687a93750903f51d5c2686bc6f3530014fd5c09696f50020a35c82977"},
];

pub fn pin(target: &str) -> Option<&'static Pin> {PINS.iter().find(|pin| pin.target == target)}

#[cfg(test)]
mod tests {
	use super::*;

	#[test]
	fn pins_are_lowercase_sha256_and_targets_are_distinct() {
		for pin in &PINS {
			assert!(pin.archive.len() == 64 && pin.executable.len() == 64, "{}", pin.target);
			assert!(pin.archive.bytes().chain(pin.executable.bytes()).all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase()), "{}", pin.target);
		}
		assert_eq!(PINS.iter().filter(|pin| pin.target == "linux-64").count(), 1);
		assert!(pin("freebsd-64").is_none());
	}
}
