# FileVault on the recovery account's Data volume (issue #423, off by default)

This documents a candidate fix for the [#423](https://github.com/aurora-silicon/aurora-installer/issues/423) Recovery Assistant lockout: after Aurora's Remove macOS deletes the macOS container, recoveryOS offers only "Your Mac has no volumes to recover" (Erase Mac), locking the owner out of Recovery and future startup-security changes.

The change is gated by `DataVolumeFileVaultFeature.isEnabled` and is `false`. It has not been built with the Swift toolchain, linted, or run on a Mac. Do not enable it until the hardware A/B below passes. The release trust configuration, catalog verification and host restrictions are untouched.

## Why this is the lever

Clean-room analysis of recoveryOS 26.6.2 (kept private, no Apple material in this tree) and the fork's hardware record point at the same conclusion: Boot Recovery Authentication offers an internal system volume only when that volume reads as an **unlockable FileVault volume**, not merely when it has an APFS volume owner. Aurora's finalized Data volume is `Encryption=true` but `FileVault=false`, and a finalized Open Directory owner with complete Preboot metadata (J700AP, 2026-12-13) was still not offered. macOS satisfies the prompt only because its own System volume carries users plus a recovery key; deleting it empties the choices.

The Personal Recovery Key path this gate was first built around is blocked at the source: Apple's LocalAuthentication refuses a recovery-key add on a non-boot volume ("not supported on remote volume"), and five PRK enrollment paths failed on hardware (#423). So the remaining lever is to make the Data volume an actual FileVault volume.

## Why the ordering matters

The SEP accepts a new FileVault KEK (`FV_NEW_KEK`) only in some states. The fork's hardware A/B on a J293AP is decisive:

- **Ownerless, after macOS is removed** (`diskutil`-wiped, SEP `kuid` zero, no volume owner): `diskutil apfs encryptVolume … -user disk` is refused with `0xe00002d8` / diskutil `-69596`, and `SecureTokenSupport` fails the same way. The KEK cannot be created.
- **While a macOS owner still exists** (non-zero `kuid`): the same `encryptVolume … -user disk` exits 0 and cleans up. The record's own conclusion: an owner-first flow that keeps an existing macOS owner while authorizing the Aurora recovery owner "runs where the SEP accepted FV_NEW_KEK".

Turning FileVault on *after* the recovery account is finalized is refused both ways (#423): `encryptVolume -user <owner>` gives `-69556` (a recovery-type crypto user is required first) and `-user disk` gives `-69484` (an Open Directory user already exists).

The recovery account in the alongside flow is created while macOS is still installed. That is exactly the SEP state that accepts the KEK, and it is before any Open Directory user exists. So the enable step belongs at account creation, with the Disk crypto user, before the account is made — the same order the recovery-first branch's `aurora-fresh-owner keybag` uses (implemented there, replay-tested, not yet run on hardware).

## The change

All steps are no-ops unless `DataVolumeFileVaultFeature.isEnabled` is set.

- `DataVolumeFileVault.ensureEncrypted` runs `diskutil apfs encryptVolume <device> -user disk -stdinpassphrase` with the recovery account's password, once, when the Data volume is not yet encrypted and no APFS user exists. It is called from `RecoveryAccountCore.prepare` in the new-account branch, before the Open Directory account is created.
- `DataVolumeFileVault.unlockIfNeeded` runs `diskutil apfs unlockVolume <dataUUID> -user disk -stdinpassphrase` when the volume is locked, at the start of `prepare` and `finalize`, so a pass after a restart can continue. Upstream Recovery never unlocks an encrypted non-boot Data volume on its own.

The secure-token recovery owner then adopts the already-encrypted volume through the existing `finalize` path, which should leave the volume `FileVault=true`.

## What is not changed here, and must follow

- `MacOSRemoval.requireRecoveryReady` still requires a FileVault **recovery-key** crypto user (`hasRecoveryKey`) on the Data volume. A Disk-user + secure-token owner does not create one, so Remove macOS would still refuse. Whether Recovery needs a recovery-key user in addition to `FileVault=true`, or only `FileVault=true`, is the open question the disassembly could not settle instruction-by-instruction. Resolve it before relaxing that gate; it is a separate contract change with its own review.
- `MacOSRemovalFeature.isEnabled` stays `false`.

## Validation still required (none done on a Mac)

1. Build the `RecoveryAccountCore` target and the app/helper; run the Swift tests in debug and release; `xcrun swift-format lint --strict --recursive` the package. None of this ran in the authoring environment (no Swift toolchain).
2. Hardware A/B on a spare Apple silicon Mac with macOS kept until after the account is made, never a production Mac:
   - Create the recovery account with the feature on; confirm `diskutil apfs list` reports `Encryption` and `FileVault` true for the Data volume and the recovery owner is a secure-token volume owner.
   - Only then remove macOS and check whether recoveryOS offers the volume (not just "Erase Mac"), and whether the recovery owner's password unlocks it.
   - This changes the Mac (it encrypts a volume) and is unproven, so a DFU restore must be ready.
