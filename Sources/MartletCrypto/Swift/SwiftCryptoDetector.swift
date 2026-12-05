import MartletCatalogers
import MartletModel
import SwiftParser

/// Finds cryptographic API use in Swift source files using the full AST.
public struct SwiftCryptoDetector: CryptoDetector {
    public let name = "swift"

    public init() {}

    public func accepts(_ path: RelativePath) -> Bool { path.lastComponent.hasSuffix(".swift") }

    public func detect(_ file: InputFile) -> CryptoDetection {
        guard let source = String(data: file.data, encoding: .utf8) else {
            return CryptoDetection()
        }
        let tree = Parser.parse(source: source)
        let walker = SwiftASTWalker(path: file.path, source: source, tree: tree)
        return walker.buildDetection()
    }
}
