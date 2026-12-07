import MartletCatalogers
import MartletModel
import SwiftParser

/// Finds cryptographic API use in Swift source files using the full AST.
public struct SwiftCryptoDetector: CryptoDetector {
    public let name = "swift"

    public init() {}

    public func accepts(_ path: RelativePath) -> Bool { path.lastComponent.hasSuffix(".swift") }

    public func detect(_ file: InputFile) -> CryptoDetection {
        // Like the token detectors, read invalid UTF-8 as replacement characters instead of skipping the file.
        let source = String(decoding: file.data, as: UTF8.self)
        let tree = Parser.parse(source: source)
        let walker = SwiftASTWalker(path: file.path, source: source, tree: tree)
        return walker.buildDetection()
    }
}
