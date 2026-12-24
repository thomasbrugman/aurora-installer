import Foundation
import RecoveryAuthorization

/// `aura create-recovery-key [--dry-run]` and Utilities → Create Recovery Key…:
/// adds Apple's FileVault Personal Recovery Key crypto user to this
/// installation's startup Data volume so Recovery Assistant can list the
/// standalone startup container after macOS is removed.
extension RecoveryActions {
  /// Enrolls the key with the recovery account's password. The generated key
  /// is returned once so the caller can show it; it is never logged or saved.
  static func createRecoveryKey(password: Data) throws -> RecoveryKeyEnrollment.Outcome {
    try recoveryOnly()
    _ = try installed()
    try requireEnrollmentEnvironment()
    let owner = try wholeDiskOwner()
    let target = try accountTarget()
    let before = try RecoveryAccountInstaller.users(target)
    if RecoveryKeyEnrollment.alreadyEnrolled(usersPlist: ["Users": before]) {
      return .alreadyPresent
    }
    try verifyOwnerPassword(owner, password)
    let current = try RecoveryAccountInstaller.users(target)
    if RecoveryKeyEnrollment.alreadyEnrolled(usersPlist: ["Users": current]) {
      return .alreadyPresent
    }
    let info = try disk(target.dataUUID)
    guard let device = info["DeviceIdentifier"] as? String,
      device.range(of: "\\Adisk[0-9]+s[0-9]+\\z", options: .regularExpression) != nil,
      (info["VolumeUUID"] as? String)?.uppercased() == target.dataUUID,
      (info["APFSVolumeGroupID"] as? String)?.uppercased() == target.groupUUID,
      (info["APFSContainerReference"] as? String)?.isEmpty == false
    else {
      throw RecoveryFailure(
        message:
          "This installation’s Data volume couldn’t be identified safely. No recovery key was created."
      )
    }
    guard !password.isEmpty else {
      throw RecoveryFailure(
        message: "Enter the recovery account’s password to create a recovery key.")
    }
    var buffer = [CChar](repeating: 0, count: 128)
    let status: Int32 = buffer.withUnsafeMutableBufferPointer { storage in
      device.withCString { name in
        password.withUnsafeBytes { secret in
          aurora_apfs_generate_personal_recovery_key(
            name, secret.bindMemory(to: UInt8.self).baseAddress, secret.count,
            storage.baseAddress, storage.count)
        }
      }
    }
    let raw =
      buffer.withUnsafeBufferPointer { storage in
        storage.baseAddress.map { String(cString: $0) } ?? ""
      }.trimmingCharacters(in: .whitespacesAndNewlines)
    buffer.withUnsafeMutableBytes { aurora_account_wipe($0.baseAddress, $0.count) }
    guard !raw.isEmpty else {
      throw RecoveryFailure(
        message:
          "Apple’s APFS framework could not add a Personal Recovery Key to this installation’s Data volume (error \(status)). Nothing was changed. Open Window → Installer Log for details."
      )
    }
    let printable = raw.unicodeScalars.allSatisfy { $0.value >= 32 && $0.value != 127 }
    guard printable else {
      throw RecoveryFailure(
        message:
          "A recovery key was generated but its format could not be shown safely. Do not remove macOS; open Window → Installer Log."
      )
    }
    let formatted = RecoveryKeyEnrollment.format(raw)
    let key = formatted ?? raw
    var warning: String? = nil
    if status != 0 {
      warning =
        "Apple’s APFS framework reported error \(status) after generating the key. Save the key and open Window → Installer Log."
    } else if formatted == nil {
      warning =
        "Apple returned an unexpected recovery key format. Save every character shown above."
    }
    let after: [[String: Any]]
    do { after = try RecoveryAccountInstaller.users(target) } catch { after = [] }
    if !RecoveryKeyEnrollment.alreadyEnrolled(usersPlist: ["Users": after]) {
      warning = appendWarning(
        warning,
        "The key was generated, but APFS does not list it on the Data volume yet. Save the key and check again."
      )
    } else if status == 0 {
      do {
        let context = try RecoveryAccountInstaller.context(target, writable: true)
        _ = try AccountNativeCommand.checked(
          "/usr/sbin/diskutil",
          ["apfs", "updatePreboot", target.dataUUID, "-od", context.database.path],
          timeout: 90)
        InstallerLog.shared.append(
          "Recovery key: Personal Recovery Key enrolled on the Data volume.")
      } catch {
        warning = appendWarning(
          warning,
          "The key was generated, but Preboot metadata could not be refreshed (\(error.localizedDescription)). Save the key and open Window → Installer Log."
        )
      }
    }
    return .created(key: key, warning: warning)
  }

  private static func appendWarning(_ current: String?, _ addition: String) -> String {
    guard let current else { return addition }
    return current + " " + addition
  }

  /// The CLI path: prints the key once, or a dry-run status. No key is ever
  /// added to the Installer Log or written to disk.
  @discardableResult static func createRecoveryKey(dryRun: Bool) throws
    -> RecoveryKeyEnrollment.Outcome?
  {
    try recoveryOnly()
    _ = try installed()
    try requireEnrollmentEnvironment()
    let owner = try wholeDiskOwner()
    let target = try accountTarget()
    let users = try RecoveryAccountInstaller.users(target)
    if RecoveryKeyEnrollment.alreadyEnrolled(usersPlist: ["Users": users]) {
      print(
        "This installation already has a FileVault recovery key on its Data volume. Nothing was changed."
      )
      return .alreadyPresent
    }
    if dryRun {
      print(
        "This installation’s startup container has no FileVault recovery key on its Data volume. Run `aura create-recovery-key` in this Recovery to create one."
      )
      return nil
    }
    var password = readSecret("Password for \(owner.username): ")
    defer { password.resetBytes(in: 0..<password.count) }
    let outcome = try createRecoveryKey(password: password)
    switch outcome {
    case .alreadyPresent:
      print(
        "This installation already has a FileVault recovery key on its Data volume. Nothing was changed."
      )
    case .created(let key, let warning):
      print(RecoveryKeyEnrollment.message(key: key, owner: owner.username))
      if let warning { print("\nWarning: " + warning) }
    }
    return outcome
  }
}
