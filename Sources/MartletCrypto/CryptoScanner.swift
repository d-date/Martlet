import Foundation
import MartletCatalogers
import MartletModel

/// Runs the crypto detectors over a walk's files, folds the results into one inventory, and
/// returns diagnostics in stable order.
public struct CryptoScanner: Sendable {
  /// Source files larger than this are skipped with a note; executables and blobs generally exceed it.
  public static let maxFileBytes = 4 * 1024 * 1024

  /// Scan `files` from `fileSystem`, using `detectors` (injectable for tests). Files are processed
  /// concurrently: `CryptoInventory.insert` is commutative, so the inventory is order-independent, and
  /// diagnostics are sorted before returning.
  public static func scan<FS: ReadOnlyFileSystem>(
    files: [RelativePath],
    fileSystem: FS,
    detectors: [any CryptoDetector] = CryptoDetectorRegistry.all
  ) async -> (inventory: CryptoInventory, diagnostics: [Diagnostic]) {
    typealias PerFile = (CryptoInventory, [Diagnostic])
    let interesting = files.filter { path in detectors.contains { $0.accepts(path) } }
    let results: [PerFile] = await withTaskGroup(of: PerFile.self) { group in
      for path in interesting {
        group.addTask { Self.processFile(path, fileSystem: fileSystem, detectors: detectors) }
      }
      var all: [PerFile] = []
      for await r in group { all.append(r) }
      return all
    }
    var inventory = CryptoInventory()
    var diagnostics: [Diagnostic] = []
    for (inv, diags) in results {
      inventory.formUnion(inv)
      diagnostics.append(contentsOf: diags)
    }
    // Stable sort so equal input → equal output regardless of task scheduling.
    diagnostics.sort { ($0.source?.string ?? "", $0.message) < ($1.source?.string ?? "", $1.message) }
    return (inventory, diagnostics)
  }

  private static func processFile<FS: ReadOnlyFileSystem>(
    _ path: RelativePath, fileSystem: FS, detectors: [any CryptoDetector]
  ) -> (CryptoInventory, [Diagnostic]) {
    let accepting = detectors.filter { $0.accepts(path) }
    guard !accepting.isEmpty else { return (CryptoInventory(), []) }
    let data: Data
    do { data = try fileSystem.readRegularFile(path, maxBytes: maxFileBytes) } catch {
      // An over-limit file is expected (blobs, executables): a note, not a read failure.
      if (error as? FileSystemError)?.isTooLarge == true {
        return (
          CryptoInventory(),
          [.skipped("larger than \(maxFileBytes / (1024 * 1024)) MiB", severity: .note, source: path)])
      }
      return (CryptoInventory(), [.skipped(plainDescription(error), severity: .warning, source: path)])
    }
    let file = InputFile(path: path, data: data)
    var inventory = CryptoInventory()
    var diags: [Diagnostic] = []
    for d in accepting {
      let r = d.detect(file)
      for a in r.assets { inventory.insert(a) }
      diags.append(contentsOf: r.diagnostics)
    }
    return (inventory, diags)
  }
}
