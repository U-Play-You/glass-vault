import CryptoKit
import Foundation

// MARK: - OpenSSH Binary Reader & Writer (strict bounds-checked)

enum OpenSSHCodecError: LocalizedError {
    case unexpectedEOF
    case chunkTooLarge(Int)
    case invalidUTF8
    case invalidFormat(String)

    var errorDescription: String? {
        switch self {
        case .unexpectedEOF: return "Unexpected EOF reading OpenSSH binary data"
        case .chunkTooLarge(let n): return "OpenSSH chunk exceeds limit: \(n)"
        case .invalidUTF8: return "Invalid UTF-8 string in OpenSSH blob"
        case .invalidFormat(let m): return "Invalid OpenSSH format: \(m)"
        }
    }
}

final class OpenSSHReader {
    private let data: Data
    private var offset: Int
    private let maxChunkSize: Int

    init(data: Data, maxChunkSize: Int = VaultLimits.maxSSHAgentPacketBytes) {
        self.data = data
        self.offset = data.startIndex
        self.maxChunkSize = maxChunkSize
    }

    var remainingCount: Int {
        data.endIndex - offset
    }

    func readUInt8() throws -> UInt8 {
        guard offset < data.endIndex else { throw OpenSSHCodecError.unexpectedEOF }
        let b = data[offset]
        offset += 1
        return b
    }

    func readBool() throws -> Bool {
        (try readUInt8()) != 0
    }

    func readUInt32() throws -> UInt32 {
        guard remainingCount >= 4 else { throw OpenSSHCodecError.unexpectedEOF }
        let b0 = UInt32(data[offset])
        let b1 = UInt32(data[offset + 1])
        let b2 = UInt32(data[offset + 2])
        let b3 = UInt32(data[offset + 3])
        offset += 4
        return (b0 << 24) | (b1 << 16) | (b2 << 8) | b3
    }

    func readData() throws -> Data {
        let len = Int(try readUInt32())
        guard len >= 0, len <= maxChunkSize else { throw OpenSSHCodecError.chunkTooLarge(len) }
        guard remainingCount >= len else { throw OpenSSHCodecError.unexpectedEOF }
        let slice = Data(data[offset..<(offset + len)])
        offset += len
        return slice
    }

    func readString() throws -> String {
        let raw = try readData()
        guard let str = String(data: raw, encoding: .utf8) else {
            throw OpenSSHCodecError.invalidUTF8
        }
        return str
    }

    func readSubReader() throws -> OpenSSHReader {
        OpenSSHReader(data: try readData(), maxChunkSize: maxChunkSize)
    }
}

struct OpenSSHWriter {
    private(set) var data = Data()

    mutating func writeUInt8(_ value: UInt8) {
        data.append(value)
    }

    mutating func writeUInt32(_ value: UInt32) {
        var be = value.bigEndian
        withUnsafeBytes(of: &be) { data.append(contentsOf: $0) }
    }

    mutating func writeData(_ bytes: Data) {
        writeUInt32(UInt32(bytes.count))
        data.append(bytes)
    }

    mutating func writeString(_ str: String) {
        writeData(Data(str.utf8))
    }

    /// Encodes a fixed-width unsigned big-endian integer (e.g. ECDSA r/s) as RFC 4251 SSH mpint.
    mutating func writeMPInt(fromUnsignedBigEndian bytes: Data) {
        guard let firstNonZero = bytes.firstIndex(where: { $0 != 0x00 }) else {
            writeData(Data())
            return
        }
        let trimmed = Data(bytes[firstNonZero...])
        if let first = trimmed.first, first >= 0x80 {
            var prefixed = Data([0x00])
            prefixed.append(trimmed)
            writeData(prefixed)
        } else {
            writeData(trimmed)
        }
    }

    static func framePacket(_ payload: Data) -> Data {
        var w = OpenSSHWriter()
        w.writeData(payload)
        return w.data
    }
}

// MARK: - draft-ietf-sshm-composite-sigs-01 / RFC 10073 Composite Message Representative

enum CompositeSSH {
    enum mldsa87P384 {
        static let prefix = Data("CompositeAlgorithmSignatures2025".utf8) // 32 bytes
        static let label = Data("COMPSIG-MLDSA87-ECDSA-P384-SHA512".utf8) // 33 bytes

        /// M' = Prefix || Label || len(ctx) || ctx || SHA512(M)
        static func messageRepresentative(for message: Data, context: Data = Data()) -> Data {
            precondition(context.count <= 255, "composite context must fit in 1 byte")
            var out = Data()
            out.reserveCapacity(prefix.count + label.count + 1 + context.count + 64)
            out.append(prefix)
            out.append(label)
            out.append(UInt8(context.count))
            out.append(context)
            out.append(Data(SHA512.hash(data: message)))
            return out
        }
    }
}

// MARK: - Pure Hardware Secure Enclave + OpenSSH Roadmap Algorithms (5 Algorithms Only)

enum AlgorithmCategory: String, Codable, CaseIterable, Sendable {
    case productionOpenSSH = "现网 OpenSSH 兼容"
    case pqHybrid = "OpenSSH 后量子复合签名"
    case pqPure = "IETF SSHM 纯后量子格密码"
}

enum KeyAlgorithm: String, Codable, CaseIterable, Identifiable, Sendable {
    case ecdsaP384 = "ecdsa-p384"
    case ecdsaP256 = "ecdsa-p256"
    case mldsa87P384 = "mldsa87-p384"
    case mldsa87 = "mldsa-87"
    case mldsa65 = "mldsa-65"

    var id: String { rawValue }

    var category: AlgorithmCategory {
        switch self {
        case .ecdsaP384, .ecdsaP256: return .productionOpenSSH
        case .mldsa87P384: return .pqHybrid
        case .mldsa87, .mldsa65: return .pqPure
        }
    }

    var displayName: String {
        switch self {
        case .ecdsaP384: return "ECDSA P-384"
        case .ecdsaP256: return "ECDSA P-256"
        case .mldsa87P384: return "ML-DSA-87 + ECDSA P-384"
        case .mldsa87: return "ML-DSA-87"
        case .mldsa65: return "ML-DSA-65"
        }
    }

    var shortBadge: String {
        switch self {
        case .ecdsaP384: return "P-384"
        case .ecdsaP256: return "P-256"
        case .mldsa87P384: return "MLDSA87+P384"
        case .mldsa87: return "ML-DSA-87"
        case .mldsa65: return "ML-DSA-65"
        }
    }

    var defaultSSHIdentifier: String {
        switch self {
        case .ecdsaP384: return "ecdsa-sha2-nistp384"
        case .ecdsaP256: return "ecdsa-sha2-nistp256"
        case .mldsa87P384: return "ssh-mldsa87-p384"
        case .mldsa87: return "ssh-mldsa-87"
        case .mldsa65: return "ssh-mldsa-65"
        }
    }

    var openSSHCompatibleToday: Bool {
        switch self {
        case .ecdsaP384, .ecdsaP256: return true
        case .mldsa87P384, .mldsa87, .mldsa65: return false
        }
    }

    var isLegacy: Bool { self == .ecdsaP256 }
    var isHybrid: Bool { self == .mldsa87P384 }
}

// MARK: - OpenSSH Wire Codec & Full Cryptographic Self-Verifier

enum SSHWireCodec {
    /// RFC 4251 §6 strict SSH algorithm identifier validator (L-09, R2-L03).
    /// Distinguishes standard names (`[a-z0-9.-_]+`, no `@`) from vendor-extension names (`<local>@<domain>`).
    static func isValidSSHAlgorithmName(_ name: String) -> Bool {
        guard !name.isEmpty, name.count <= 64 else { return false }
        let parts = name.split(separator: "@", omittingEmptySubsequences: false)
        guard parts.count == 1 || parts.count == 2 else { return false }

        let local = parts[0]
        guard !local.isEmpty else { return false }
        for b in local.utf8 {
            let ok = (b >= 0x30 && b <= 0x39) // 0-9
                || (b >= 0x61 && b <= 0x7A) // a-z
                || b == 0x2D // -
                || b == 0x2E // .
                || b == 0x5F // _
            if !ok { return false }
        }

        if parts.count == 2 {
            let domain = parts[1]
            guard !domain.isEmpty, !domain.hasPrefix("."), !domain.hasSuffix(".") else { return false }
            let labels = domain.split(separator: ".", omittingEmptySubsequences: false)
            guard labels.count >= 2 else { return false }
            for label in labels {
                guard !label.isEmpty, !label.hasPrefix("-"), !label.hasSuffix("-") else { return false }
                for b in label.utf8 {
                    let ok = (b >= 0x30 && b <= 0x39)
                        || (b >= 0x61 && b <= 0x7A)
                        || b == 0x2D
                    if !ok { return false }
                }
            }
        }
        return true
    }

    /// Rejects CR, LF, NUL, and ASCII control characters so a single key always formats as 1 line (L-09).
    static func sanitizeSingleLineText(_ s: String) -> String {
        String(s.unicodeScalars.filter { scalar in
            let v = scalar.value
            return v >= 0x20 && v != 0x7F
        }).trimmingCharacters(in: .whitespaces)
    }

    static func effectiveIdentifier(for record: VaultKeyRecord) -> String {
        if let custom = record.wireIdentifierOverride?.trimmingCharacters(in: .whitespacesAndNewlines),
           isValidSSHAlgorithmName(custom) {
            return custom
        }
        return record.algorithm.defaultSSHIdentifier
    }

    static func publicKeyBlob(for record: VaultKeyRecord) -> Data {
        let algID = effectiveIdentifier(for: record)
        var w = OpenSSHWriter()
        w.writeString(algID)

        switch record.algorithm {
        case .ecdsaP256:
            w.writeString("nistp256")
            w.writeData(record.publicKeyPrimary)

        case .ecdsaP384:
            w.writeString("nistp384")
            w.writeData(record.publicKeyPrimary)

        case .mldsa65, .mldsa87:
            w.writeData(record.publicKeyPrimary)

        case .mldsa87P384:
            // draft-ietf-sshm-composite-sigs-01:
            // string("ssh-mldsa87-p384") || string(byte[2592] mldsa_pk || string(Q))
            var inner = Data(record.publicKeyPrimary)
            if let q = record.publicKeySecondary {
                var qWriter = OpenSSHWriter()
                qWriter.writeData(q)
                inner.append(qWriter.data)
            }
            w.writeData(inner)
        }
        return w.data
    }

    static func comment(for record: VaultKeyRecord) -> String {
        if let c = record.comment {
            let clean = sanitizeSingleLineText(c)
            if !clean.isEmpty { return clean }
        }
        let safeName = sanitizeSingleLineText(record.name).replacingOccurrences(of: " ", with: "-")
        return "\(safeName.isEmpty ? "key" : safeName)@glassvault"
    }

    static func openSSHPublicKeyLine(for record: VaultKeyRecord) -> String {
        let algID = effectiveIdentifier(for: record)
        let blobB64 = publicKeyBlob(for: record).base64EncodedString()
        return "\(algID) \(blobB64) \(comment(for: record))"
    }

    static func sha256Fingerprint(for record: VaultKeyRecord) -> String {
        sha256Fingerprint(ofBlob: publicKeyBlob(for: record))
    }

    static func sha256Fingerprint(ofBlob blob: Data) -> String {
        let digest = Data(SHA256.hash(data: blob))
        return "SHA256:\(digest.base64RawEncodedString())"
    }

    static func signatureBlob(for record: VaultKeyRecord, rawSignature: Data) -> Data {
        let algID = effectiveIdentifier(for: record)
        var w = OpenSSHWriter()
        w.writeString(algID)

        switch record.algorithm {
        case .ecdsaP256, .ecdsaP384:
            let half = rawSignature.count / 2
            var inner = OpenSSHWriter()
            inner.writeMPInt(fromUnsignedBigEndian: Data(rawSignature.prefix(half)))
            inner.writeMPInt(fromUnsignedBigEndian: Data(rawSignature.suffix(half)))
            w.writeData(inner.data)

        case .mldsa65, .mldsa87:
            w.writeData(rawSignature)

        case .mldsa87P384:
            let pqSig = Data(rawSignature.prefix(4627))
            let ecdsaRaw = Data(rawSignature.dropFirst(4627))
            var inner = Data(pqSig)
            var rsWriter = OpenSSHWriter()
            rsWriter.writeMPInt(fromUnsignedBigEndian: Data(ecdsaRaw.prefix(48)))
            rsWriter.writeMPInt(fromUnsignedBigEndian: Data(ecdsaRaw.suffix(48)))
            inner.append(rsWriter.data)
            w.writeData(inner)
        }
        return w.data
    }

    /// Full cryptographic verification of an OpenSSH signature blob against `record` and `data`.
    static func verify(signatureBlob: Data, for data: Data, record: VaultKeyRecord) -> Bool {
        do {
            let reader = OpenSSHReader(data: signatureBlob)
            let algID = try reader.readString()
            guard algID == effectiveIdentifier(for: record) else { return false }
            let sigPayload = try reader.readData()
            guard reader.remainingCount == 0 else { return false }

            switch record.algorithm {
            case .ecdsaP256:
                let raw = try decodeECDSAMPIntPair(sigPayload, componentLength: 32)
                let pub = try P256.Signing.PublicKey(x963Representation: record.publicKeyPrimary)
                let sig = try P256.Signing.ECDSASignature(rawRepresentation: raw)
                return pub.isValidSignature(sig, for: data)

            case .ecdsaP384:
                let raw = try decodeECDSAMPIntPair(sigPayload, componentLength: 48)
                let pub = try P384.Signing.PublicKey(x963Representation: record.publicKeyPrimary)
                let sig = try P384.Signing.ECDSASignature(rawRepresentation: raw)
                return pub.isValidSignature(sig, for: data)

            case .mldsa65:
                guard #available(macOS 26.0, *) else { return false }
                let pub = try MLDSA65.PublicKey(rawRepresentation: record.publicKeyPrimary)
                return pub.isValidSignature(sigPayload, for: data)

            case .mldsa87:
                guard #available(macOS 26.0, *) else { return false }
                let pub = try MLDSA87.PublicKey(rawRepresentation: record.publicKeyPrimary)
                return pub.isValidSignature(sigPayload, for: data)

            case .mldsa87P384:
                // draft-ietf-sshm-composite-sigs-01 / RFC 10073 (M-01 fix):
                // M' uses SHA-512 pre-hash, ML-DSA-87 signs M' with context=Label,
                // and ECDSA P-384 signs M' with SHA-384 (`ecdsa-with-SHA384`).
                guard #available(macOS 26.0, *),
                      let secPubData = record.publicKeySecondary,
                      sigPayload.count > 4627 else { return false }
                let mPrime = CompositeSSH.mldsa87P384.messageRepresentative(for: data)
                let label = CompositeSSH.mldsa87P384.label
                let pqSig = Data(sigPayload.prefix(4627))
                let ecdsaPart = Data(sigPayload.dropFirst(4627))

                let pqOK = try MLDSA87.PublicKey(rawRepresentation: record.publicKeyPrimary)
                    .isValidSignature(pqSig, for: mPrime, context: label)
                let rawRS = try decodeECDSAMPIntPair(ecdsaPart, componentLength: 48)
                let clOK = try P384.Signing.PublicKey(x963Representation: secPubData)
                    .isValidSignature(try P384.Signing.ECDSASignature(rawRepresentation: rawRS), for: SHA384.hash(data: mPrime))
                return pqOK && clOK
            }
        } catch {
            return false
        }
    }

    static func decodeECDSAMPIntPair(_ payload: Data, componentLength: Int) throws -> Data {
        let r = OpenSSHReader(data: payload)
        let rBytes = try r.readData()
        let sBytes = try r.readData()
        guard r.remainingCount == 0 else {
            throw OpenSSHCodecError.invalidFormat("trailing bytes in ECDSA signature")
        }
        return try strictPositiveMPInt(rBytes, fixedWidth: componentLength)
            + strictPositiveMPInt(sBytes, fixedWidth: componentLength)
    }

    /// Strict RFC 4251 §5 positive non-zero mpint decoder (L-01).
    /// Rejects zero, negative integers (`MSB >= 0x80`), redundant leading zeros, and width overflow.
    static func strictPositiveMPInt(_ mpint: Data, fixedWidth: Int) throws -> Data {
        guard !mpint.isEmpty else {
            throw OpenSSHCodecError.invalidFormat("mpint must be positive (non-zero)")
        }
        let first = mpint[mpint.startIndex]
        if first >= 0x80 {
            throw OpenSSHCodecError.invalidFormat("negative mpint rejected")
        }
        var bytes = mpint
        if first == 0x00 {
            guard bytes.count >= 2 else {
                throw OpenSSHCodecError.invalidFormat("non-minimal zero mpint")
            }
            let second = bytes[bytes.index(after: bytes.startIndex)]
            guard second >= 0x80 else {
                throw OpenSSHCodecError.invalidFormat("redundant leading zero in mpint")
            }
            bytes.removeFirst()
        }
        guard bytes.count <= fixedWidth else {
            throw OpenSSHCodecError.invalidFormat("mpint exceeds \(fixedWidth) bytes")
        }
        if bytes.count < fixedWidth {
            return Data(repeating: 0, count: fixedWidth - bytes.count) + bytes
        }
        return bytes
    }
}
