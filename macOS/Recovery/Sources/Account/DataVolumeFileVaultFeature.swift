/// Whether the recovery account may turn on APFS FileVault encryption for the
/// startup container's Data volume while it is created (issue #423).
///
/// Clean-room analysis of recoveryOS and the fork's hardware record point at the
/// startup volume needing to read as an *unlockable FileVault volume*, not just
/// an APFS volume owner, for Boot Recovery Authentication to offer it once macOS
/// is gone. Enabling encryption with the Disk crypto user succeeds on hardware
/// only while a macOS owner still exists (non-zero SEP `kuid`); the ownerless
/// post-removal state refuses the new KEK (`0xe00002d8` / diskutil `-69596`).
/// The recovery account is made while macOS is still installed, which is the SEP
/// state that accepts the request, so the enable step belongs there.
///
/// This is unproven on hardware and changes a Mac's crypto state, so keep it off
/// until the A/B in macOS/docs/data-volume-filevault.md passes on real hardware.
public enum DataVolumeFileVaultFeature {
  public static let isEnabled = false
}
