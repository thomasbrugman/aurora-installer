import Foundation

@main struct RecoveryKeyEnrollmentCheck {
  static func main() {
    let canonical = "ABCD-EFGH-IJKL-MNOP-QRST-UVWX"
    precondition(RecoveryKeyEnrollment.format(canonical) == canonical)
    precondition(RecoveryKeyEnrollment.format("abcd-efgh-ijkl-mnop-qrst-uvwx") == canonical)
    precondition(RecoveryKeyEnrollment.format("  ABCDEFGHIJKLMNOPQRSTUVWX \n") == canonical)
    precondition(RecoveryKeyEnrollment.format("ABCD-EFGH-IJKL-MNOP-QRST-UVWX") == canonical)
    for bad in [
      "", "ABCD-EFGH-IJKL-MNOP-QRST-UVW", "ABCD-EFGH-IJKL-MNOP-QRST-UVWXY",
      "ABCD-EFGH-IJKL-MNOP-QRST-UVW!", "ABCD EFGH IJKL MNOP QRST UVWX",
      "ABCD-EFGH-IJKL-MNOP-QRST-UVW\nX", "ABCD-EFGH-IJKL-MNOP-QRST-UVWÉ",
    ] {
      precondition(RecoveryKeyEnrollment.format(bad) == nil, bad)
    }

    let ownerOnly: [String: Any] = [
      "Users": [
        [
          "APFSCryptoUserUUID": "99999999-1111-4222-8333-444444444444",
          "APFSCryptoUserType": "LocalOpenDirectory", "VolumeOwner": true,
        ]
      ]
    ]
    precondition(!RecoveryKeyEnrollment.alreadyEnrolled(usersPlist: ownerOnly))
    precondition(!RecoveryKeyEnrollment.alreadyEnrolled(usersPlist: [:]))
    for kind in ["PersonalRecovery", "iCloudRecovery"] {
      let users: [String: Any] = [
        "Users": [
          [
            "APFSCryptoUserUUID": "99999999-1111-4222-8333-444444444444",
            "APFSCryptoUserType": "LocalOpenDirectory", "VolumeOwner": true,
          ],
          [
            "APFSCryptoUserUUID": "EBC6C064-0000-11AA-AA11-00306543ECAC",
            "APFSCryptoUserType": kind, "VolumeOwner": false,
          ],
        ]
      ]
      precondition(RecoveryKeyEnrollment.alreadyEnrolled(usersPlist: users), kind)
    }

    let message = RecoveryKeyEnrollment.message(key: canonical, owner: "aurora")
    precondition(message.contains(canonical))
    precondition(message.contains("aurora"))
    precondition(message.contains("shown again"))
    print(
      "PASS recovery key enrollment: key format normalization and refusal; already-present PersonalRecovery/iCloudRecovery detection; one-time owner message"
    )
  }
}
