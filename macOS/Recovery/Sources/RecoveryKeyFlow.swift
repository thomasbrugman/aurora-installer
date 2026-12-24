import AppKit

/// Utilities → Create Recovery Key…: asks for the recovery account's password,
/// enrolls a FileVault Personal Recovery Key on this installation's startup
/// Data volume, and shows the generated key once. The key is never logged or
/// saved by the installer.
final class RecoveryKeyFlow {
  private(set) var running = false

  func start() {
    guard !running else { return }
    if RecoveryActions.isPreview {
      inform(
        "Create Recovery Key (preview)",
        "This preview doesn’t read or change disks. In Recovery, this asks for the recovery account’s password, adds a Personal Recovery Key to this installation’s Data volume, and shows the key once so you can write it down."
      )
      return
    }
    let alert = NSAlert()
    alert.alertStyle = .informational
    alert.messageText = "Create a Personal Recovery Key?"
    alert.informativeText =
      "Enter the recovery account’s password. The key will be shown once, so have somewhere to write it down."
    let width: CGFloat = 320
    let field = NSSecureTextField(frame: NSRect(x: 0, y: 0, width: width, height: 24))
    field.placeholderString = "Recovery account password"
    alert.accessoryView = field
    // Cancel is the default button: Return never changes the volume.
    alert.addButton(withTitle: "Cancel")
    alert.addButton(withTitle: "Create Recovery Key")
    alert.window.initialFirstResponder = field
    let response = alert.runModal()
    var password = Data(field.stringValue.utf8)
    field.stringValue = ""
    guard response == .alertSecondButtonReturn else {
      password.resetBytes(in: 0..<password.count)
      return
    }
    running = true
    InstallerLog.shared.append("Recovery key: creating a Personal Recovery Key.")
    DispatchQueue.global(qos: .userInitiated).async {
      let outcome = Result { try RecoveryActions.createRecoveryKey(password: password) }
      password.resetBytes(in: 0..<password.count)
      DispatchQueue.main.async {
        self.running = false
        switch outcome {
        case .success(.created(let key, let warning)):
          InstallerLog.shared.append("Recovery key: Personal Recovery Key enrolled.")
          self.show(key, warning: warning)
        case .success(.alreadyPresent):
          self.inform(
            "Recovery key already exists",
            "This installation already has a FileVault recovery key on its Data volume. Nothing was changed."
          )
        case .failure(let error):
          InstallerLog.shared.append(
            "Recovery key failed: " + error.localizedDescription, level: .error)
          self.inform("Recovery key wasn’t created", error.localizedDescription)
        }
      }
    }
  }

  /// Shows the key once. Never write it to the Installer Log or a file.
  private func show(_ key: String, warning: String?) {
    let alert = NSAlert()
    alert.alertStyle = warning == nil ? .informational : .warning
    alert.messageText = "Write down your Personal Recovery Key"
    alert.informativeText =
      "This key unlocks this Aurora startup container in Recovery. Keep it somewhere safe; it won’t be shown again."
      + (warning.map { "\n\n" + $0 } ?? "")
    let field = NSTextField(labelWithString: key)
    field.isSelectable = true
    field.alignment = .center
    field.font = NSFont.monospacedSystemFont(ofSize: 18, weight: .semibold)
    field.frame = NSRect(x: 0, y: 0, width: 340, height: 30)
    alert.accessoryView = field
    alert.addButton(withTitle: "I wrote it down")
    alert.runModal()
  }

  private func inform(_ title: String, _ message: String) {
    let alert = NSAlert()
    alert.messageText = title
    alert.informativeText = message
    alert.runModal()
  }
}
