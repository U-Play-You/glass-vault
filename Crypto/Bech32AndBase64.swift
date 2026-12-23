import Foundation

// MARK: - Canonical Unpadded Base64 (RFC 4648 / age format)

extension Data {
    init?(base64RawEncoded: String) {
        if base64RawEncoded.contains("=") || base64RawEncoded.contains("\n") || base64RawEncoded.contains("\r") {
            return nil
        }
        var str = base64RawEncoded
        switch base64RawEncoded.count % 4 {
        case 0:
            break
        case 2:
            str += "=="
        case 3:
            str += "="
        default:
            return nil
        }
        guard let data = Data(base64Encoded: str) else {
            return nil
        }
        self = data
    }

    /// Strict canonical unpadded base64 decoder (rejects non-zero trailing pad bits, whitespace, `=`).
    init?(canonicalBase64RawEncoded str: String) {
        guard let data = Data(base64RawEncoded: str), data.base64RawEncodedString() == str else {
            return nil
        }
        self = data
    }

    func base64RawEncodedData(wrap: Bool = false) -> Data {
        var options: Data.Base64EncodingOptions = []
        if wrap {
            options = [.lineLength64Characters, .endLineWithLineFeed]
        }
        var s = base64EncodedData(options: options)
        if let pi = s.firstIndex(of: UInt8(ascii: "=")) {
            s = Data(s[s.startIndex..<pi])
        }
        return s
    }

    func base64RawEncodedString(wrap: Bool = false) -> String {
        String(decoding: base64RawEncodedData(wrap: wrap), as: UTF8.self)
    }
}

// MARK: - Bech32 (BIP-173, strict case & bounds validation)

struct Bech32Codec: Sendable {
    private static let gen: [UInt32] = [0x3b6a_57b2, 0x2650_8e6d, 0x1ea1_19fa, 0x3d42_33dd, 0x2a14_62b3]
    private static let encCharset: [UInt8] = Array("qpzry9x8gf2tvdw0s3jn54khce6mua7l".utf8)
    private static let decCharset: [Int8] = [
        -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1,
        -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1,
        -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1,
        15, -1, 10, 17, 21, 20, 26, 30,  7,  5, -1, -1, -1, -1, -1, -1,
        -1, 29, -1, 24, 13, 25,  9,  8, 23, -1, 18, 22, 31, 27, 19, -1,
         1,  0,  3, 16, 11, 28, 12, 14,  6,  4,  2, -1, -1, -1, -1, -1,
        -1, 29, -1, 24, 13, 25,  9,  8, 23, -1, 18, 22, 31, 27, 19, -1,
         1,  0,  3, 16, 11, 28, 12, 14,  6,  4,  2, -1, -1, -1, -1, -1,
    ]

    enum DecodingError: LocalizedError, Equatable {
        case emptyString
        case nonPrintableCharacter
        case invalidCase
        case noChecksumMarker
        case incorrectHrpSize
        case incorrectChecksumSize
        case invalidCharacter
        case checksumMismatch
        case bitsConversionFailed

        var errorDescription: String? {
            switch self {
            case .emptyString: return "Bech32 input is empty"
            case .nonPrintableCharacter: return "Non-printable character in Bech32 input"
            case .invalidCase: return "Bech32 input mixes upper and lower case"
            case .noChecksumMarker: return "Bech32 delimiter '1' not found"
            case .incorrectHrpSize: return "Bech32 HRP is empty"
            case .incorrectChecksumSize: return "Bech32 checksum is too short"
            case .invalidCharacter: return "Invalid Bech32 data character"
            case .checksumMismatch: return "Bech32 checksum mismatch"
            case .bitsConversionFailed: return "Bech32 bit conversion failed"
            }
        }
    }

    private static func convertBits(from: Int, to: Int, pad: Bool, data: Data) throws -> Data {
        var acc = 0
        var bits = 0
        let maxv = (1 << to) - 1
        let maxAcc = (1 << (from + to - 1)) - 1
        var out = Data()
        out.reserveCapacity((data.count * from + to - 1) / to)
        for byte in data {
            acc = ((acc << from) | Int(byte)) & maxAcc
            bits += from
            while bits >= to {
                bits -= to
                out.append(UInt8((acc >> bits) & maxv))
            }
        }
        if pad {
            if bits != 0 {
                out.append(UInt8((acc << (to - bits)) & maxv))
            }
        } else if bits >= from || ((acc << (to - bits)) & maxv) != 0 {
            throw DecodingError.bitsConversionFailed
        }
        return out
    }

    private static func polymod(_ values: Data) -> UInt32 {
        var chk: UInt32 = 1
        for v in values {
            let top = chk >> 25
            chk = ((chk & 0x01ff_ffff) << 5) ^ UInt32(v)
            for i in 0..<5 {
                if ((top >> UInt32(i)) & 1) != 0 {
                    chk ^= gen[i]
                }
            }
        }
        return chk
    }

    private static func expandHRP(_ hrpLower: [UInt8]) -> Data {
        var result = Data(repeating: 0, count: hrpLower.count * 2 + 1)
        for (i, c) in hrpLower.enumerated() {
            result[i] = c >> 5
            result[i + hrpLower.count + 1] = c & 0x1f
        }
        result[hrpLower.count] = 0
        return result
    }

    private static func createChecksum(hrpLower: [UInt8], values: Data) -> Data {
        var enc = expandHRP(hrpLower)
        enc.append(values)
        enc.append(Data(repeating: 0, count: 6))
        let mod = polymod(enc) ^ 1
        var ret = Data(repeating: 0, count: 6)
        for i in 0..<6 {
            ret[i] = UInt8((mod >> UInt32(5 * (5 - i))) & 31)
        }
        return ret
    }

    static func encode(hrp: String, data: Data) -> String {
        guard !hrp.isEmpty else { return "" }
        let isUpper = hrp.utf8.contains(where: { $0 >= 65 && $0 <= 90 })
        let lowerHRP = hrp.lowercased()
        let hrpBytes = Array(lowerHRP.utf8)
        let values = (try? convertBits(from: 8, to: 5, pad: true, data: data)) ?? Data()
        let checksum = createChecksum(hrpLower: hrpBytes, values: values)

        var out = Data(hrpBytes)
        out.append(UInt8(ascii: "1"))
        for v in values {
            out.append(encCharset[Int(v)])
        }
        for c in checksum {
            out.append(encCharset[Int(c)])
        }
        let encoded = String(decoding: out, as: UTF8.self)
        return isUpper ? encoded.uppercased() : encoded
    }

    static func decode(_ str: String) throws -> (hrp: String, data: Data) {
        let bytes = Array(str.utf8)
        guard !bytes.isEmpty else { throw DecodingError.emptyString }

        var hasLower = false
        var hasUpper = false
        for c in bytes {
            if c < 33 || c > 126 {
                throw DecodingError.nonPrintableCharacter
            }
            if c >= 97 && c <= 122 { hasLower = true }
            if c >= 65 && c <= 90 { hasUpper = true }
        }
        if hasLower && hasUpper {
            throw DecodingError.invalidCase
        }

        guard let sepIdx = bytes.lastIndex(of: UInt8(ascii: "1")) else {
            throw DecodingError.noChecksumMarker
        }
        guard sepIdx >= 1 else {
            throw DecodingError.incorrectHrpSize
        }
        guard sepIdx + 7 <= bytes.count else {
            throw DecodingError.incorrectChecksumSize
        }

        let vSize = bytes.count - 1 - sepIdx
        var values = Data(repeating: 0, count: vSize)
        for i in 0..<vSize {
            let c = Int(bytes[sepIdx + 1 + i])
            guard c < decCharset.count else { throw DecodingError.invalidCharacter }
            let dec = decCharset[c]
            if dec == -1 { throw DecodingError.invalidCharacter }
            values[i] = UInt8(dec)
        }

        let hrpOriginal = String(decoding: bytes[0..<sepIdx], as: UTF8.self)
        let hrpLowerBytes = Array(hrpOriginal.lowercased().utf8)
        var checkData = expandHRP(hrpLowerBytes)
        checkData.append(values)
        guard polymod(checkData) == 1 else {
            throw DecodingError.checksumMismatch
        }

        let payload5 = Data(values[0..<(vSize - 6)])
        let payload8 = try convertBits(from: 5, to: 8, pad: false, data: payload5)
        return (hrpOriginal, payload8)
    }
}
