import Foundation

/// Turns on APFS FileVault encryption for the startup container's Data volume
/// while the recovery account is created, and unlocks it on a later pass, so the
/// volume can read as an unlockable FileVault volume for Boot Recovery
/// Authentication after macOS is removed (issue #423).
///
/// This mirrors the proven-in-tree fresh-owner keybag steps
/// (`FreshOwner.ensureDataVolumeKeybag` / `unlockDataIfNeeded` on the
/// recovery-first branch) with the Disk crypto user at the recovery account's
/// password, but drives them through `AccountNativeCommand` in the alongside
/// account flow. Every entry point is a no-op unless
/// `DataVolumeFileVaultFeature.isEnabled` is set, so default behaviour is
/// unchanged.
enum DataVolumeFileVault {
  struct State {
    let device: String
    let encrypted: Bool
    let locked: Bool
  }

  /// Reads the Data volume's device identifier and crypto flags from
  /// `diskutil apfs list -plist` (the same keys the fresh-owner path reads).
  static func state(_ target: RecoveryAccountTarget) throws -> State {
    let data = try AccountNativeCommand.checked(
      "/usr/sbin/diskutil", ["apfs", "list", "-plist"])
    guard
      let listing = try PropertyListSerialization.propertyList(from: data, format: nil)
        as? [String: Any],
      let containers = listing["Containers"] as? [[String: Any]]
    else {
      throw AccountSetupFailure("The startup container’s APFS volume state couldn’t be read.")
    }
    let matches = containers.flatMap { $0["Volumes"] as? [[String: Any]] ?? [] }
      .filter { ($0["APFSVolumeUUID"] as? String)?.uppercased() == target.dataUUID.uppercased() }
    guard matches.count == 1, let volume = matches.first,
      let device = volume["DeviceIdentifier"] as? String,
      device.range(of: #"\Adisk[0-9]+s[0-9]+\z"#, options: .regularExpression) != nil
    else {
      throw AccountSetupFailure("The startup container’s Data volume state couldn’t be read.")
    }
    func flag(_ key: String) -> Bool {
      if let value = volume[key] as? Bool { return value }
      if let value = volume[key] as? NSNumber { return value.boolValue }
      return false
    }
    return State(device: device, encrypted: flag("Encryption"), locked: flag("Locked"))
  }

  /// Unlocks the Data volume through the Disk crypto user when it is locked, so
  /// a pass after a restart can continue. No-op when the feature is off or the
  /// volume is already unlocked.
  static func unlockIfNeeded(
    _ target: RecoveryAccountTarget, password: Data, log: (String) -> Void = { _ in }
  ) throws {
    guard DataVolumeFileVaultFeature.isEnabled else { return }
    let current = try state(target)
    guard current.locked else { return }
    var input = password
    input.append(10)
    let result = try AccountNativeCommand.run(
      "/usr/sbin/diskutil",
      ["apfs", "unlockVolume", target.dataUUID, "-user", "disk", "-stdinpassphrase"],
      input: input, timeout: 90)
    guard result.status == 0 else {
      throw AccountSetupFailure(
        "The startup container’s encrypted Data volume didn’t unlock with this account’s password. Nothing was changed."
      )
    }
    log("Unlocked the startup container’s encrypted Data volume for this account.")
  }

  /// Enables APFS encryption on the Data volume with the Disk crypto user at the
  /// recovery account's password, before any Open Directory user exists. Must be
  /// called while a macOS owner is still present (non-zero SEP `kuid`); the
  /// ownerless state refuses the new KEK. No-op when the feature is off or the
  /// volume is already encrypted.
  static func ensureEncrypted(
    _ target: RecoveryAccountTarget, password: Data, log: (String) -> Void = { _ in }
  ) throws {
    guard DataVolumeFileVaultFeature.isEnabled else { return }
    let initial = try state(target)
    guard !initial.encrypted else { return }
    var input = password
    input.append(10)
    let result = try AccountNativeCommand.run(
      "/usr/sbin/diskutil",
      ["apfs", "encryptVolume", initial.device, "-user", "disk", "-stdinpassphrase"],
      input: input, timeout: 90)
    guard result.status == 0 else {
      let detail = String(decoding: result.output, as: UTF8.self)
        .trimmingCharacters(in: .whitespacesAndNewlines)
      throw AccountSetupFailure(
        "The startup container’s Data volume couldn’t be encrypted for FileVault"
          + (detail.isEmpty ? "." : ": \(detail).")
          + " No account or ownership change was made.")
    }
    var settled = try state(target)
    var remaining = 25
    while !settled.encrypted, remaining > 0 {
      remaining -= 1
      Thread.sleep(forTimeInterval: 0.2)
      settled = try state(target)
    }
    guard settled.encrypted else {
      throw AccountSetupFailure(
        "The startup container’s Data volume didn’t report encryption after the request. No account or ownership change was made."
      )
    }
    log("Enabled APFS encryption on the startup container’s Data volume.")
  }
}
