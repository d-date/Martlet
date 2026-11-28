import Foundation

/// Shared encoder settings so every format serializes identically across platforms.
public func encodeJSON<T: Encodable>(_ value: T) throws -> Data {
  let encoder = JSONEncoder()
  encoder.outputFormatting = [.sortedKeys, .prettyPrinted, .withoutEscapingSlashes]
  encoder.dateEncodingStrategy = .custom { date, encoder in
    var container = encoder.singleValueContainer()
    try container.encode(encodedDate(date))
  }
  var data = try encoder.encode(value)
  data.append(0x0A)
  return data
}

/// How every format writes a date: UTC, to the second.
func encodedDate(_ date: Date) -> String {
  let formatter = ISO8601DateFormatter()
  formatter.formatOptions = [.withInternetDateTime]
  formatter.timeZone = TimeZone(identifier: "UTC")
  return formatter.string(from: date)
}
