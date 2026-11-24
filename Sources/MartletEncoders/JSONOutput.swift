import Foundation

/// Shared encoder settings so every format serializes identically across platforms.
public func encodeJSON<T: Encodable>(_ value: T) throws -> Data {
  let encoder = JSONEncoder()
  encoder.outputFormatting = [.sortedKeys, .prettyPrinted, .withoutEscapingSlashes]
  encoder.dateEncodingStrategy = .custom { date, encoder in
    let formatter = ISO8601DateFormatter()
    formatter.formatOptions = [.withInternetDateTime]
    formatter.timeZone = TimeZone(identifier: "UTC")
    var container = encoder.singleValueContainer()
    try container.encode(formatter.string(from: date))
  }
  var data = try encoder.encode(value)
  data.append(0x0A)
  return data
}
