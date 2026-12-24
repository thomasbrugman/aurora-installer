import Foundation

/// Enrollment of a FileVault Personal Recovery Key on this installation's
/// startup Data volume. A `PersonalRecovery` (or `iCloudRecovery`) crypto user
/// must exist before macOS is removed, so Recovery Assistant's Boot Recovery
/// Authentication does not hide the standalone startup container.
enum RecoveryKeyEnrollment {
  /// `fdesetup validaterecovery` accepts six groups of four letters or digits,
  /// separated by hyphens.
  static let groupLength = 4
  static let groupCount = 6

  /// What the enrollment action did. The key is returned only when it was
  /// created now, so callers can show it once without ever reading it back.
  /// `warning` is set when the key exists but a follow-up (such as Preboot
  /// refresh) did not finish; the key must still be shown and saved.
  enum Outcome: Equatable {
    case created(key: String, warning: String?)
    case alreadyPresent
  }

  /// Normalizes a generated key for display and checks that it has the
  /// documented `xxxx-xxxx-xxxx-xxxx-xxxx-xxxx` form. Returns nil for anything
  /// else. The key is shown once and is never logged or written to disk.
  static func format(_ raw: String) -> String? {
    let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
    guard !trimmed.isEmpty, trimmed.count <= 64 else { return nil }
    let compact = trimmed.replacingOccurrences(of: "-", with: "").uppercased()
    let expected = groupLength * groupCount
    guard compact.count == expected,
      compact.unicodeScalars.allSatisfy({
        (48...57).contains($0.value) || (65...90).contains($0.value)
      })
    else { return nil }
    let characters = Array(compact)
    return stride(from: 0, to: expected, by: groupLength).map {
      String(characters[$0..<($0 + groupLength)])
    }.joined(separator: "-")
  }

  /// True when `diskutil apfs listUsers -plist` already reports a FileVault
  /// recovery key (PersonalRecovery or iCloudRecovery) on the Data volume.
  static func alreadyEnrolled(usersPlist: [String: Any]) -> Bool {
    MacOSRemoval.hasRecoveryKey(usersPlist: usersPlist)
  }

  /// What the owner is told once a key exists. The key is shown once and is
  /// never stored by the installer or Recovery.
  static func message(key: String, owner: String) -> String {
    """
    Personal Recovery Key for \(owner)’s Aurora startup container:
    \(key)

    Write this key down and keep it somewhere safe. It won’t be shown again.
    """
  }
}
