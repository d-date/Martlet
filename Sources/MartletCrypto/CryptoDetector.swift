import MartletCatalogers
import MartletModel

/// What one detector found in one file.
public struct CryptoDetection: Sendable, Equatable {
  /// One asset per finding; the scan folds equal IDs together.
  public var assets: [CryptoAsset]
  /// Problems with this file, such as a committed private key or a certificate that does not parse.
  public var diagnostics: [Diagnostic]

  public init(assets: [CryptoAsset] = [], diagnostics: [Diagnostic] = []) {
    self.assets = assets
    self.diagnostics = diagnostics
  }
}

/// Finds cryptographic assets in one kind of file. A detector reads only the file it is given and never
/// throws: input it cannot parse is reported as a diagnostic.
public protocol CryptoDetector: Sendable {
  /// Shown by `martlet ecosystems`: `swift`, `go`, `certificate`.
  var name: String { get }
  func accepts(_ path: RelativePath) -> Bool
  func detect(_ file: InputFile) -> CryptoDetection
}

public enum CryptoDetectorRegistry {
  public static let all: [any CryptoDetector] =
    [SwiftCryptoDetector()] + TokenCryptoDetector.all.map { $0 as any CryptoDetector } + [CertificateDetector()]
}
