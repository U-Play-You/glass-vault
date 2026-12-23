import CryptoKit
import Foundation

// MARK: - Magpie-Aligned Deterministic Secret Redaction Engine
//
// Ported 1:1 from `yetone/magpie` (`internal/redact`: `redact.go`, `scrub.go`,
// `fieldvalue.go`, `ids.go`, `crypto.go`, `har.go`, `doclink.go`, `json.go`, `known.go`)
// running in `Scrub` mode (`Options{Secrets: true}`).
//
// Core design principles aligned with `yetone/magpie`:
// 1. ZERO blind high-entropy random-string guessing: unprefixed hashes, MD5/SHA1/SHA256
//    digests, 32-hex Cloudflare Zone/Account/Plan IDs, R2 32-hex Access Key IDs,
//    RFC 4122 UUIDs, base62 resource IDs, ARNs, emails, and prose stay untouched.
// 2. Vendor-prefixed & mathematically self-proving credentials match anywhere (subject
//    to token boundary guards): PEM private keys, `sk-*` (with `notASlug`), `*_sk_*`,
//    `ark-*`, GitHub `gh[pousr]_*` / `github_pat_*`, GitLab `glpat-*`, Google `AIza*`
//    and OAuth `ya29.*` / `1//0*`, AWS `AKIA*` / `ASIA*` and SSO `aoaAAAA*` / `aorAAAA*`,
//    Slack `xox*`, Stripe `(sk|rk)_live_*`, HF `hf_*`, Groq `gsk_*`, xAI `xai-*`,
//    npm `npm_*`, PyPI `pypi-*`, DigitalOcean `dop_v1_*`, SendGrid `SG.*`, Cloudflare
//    `cf(ut|at|k|oat)_*` / Origin CA `v1.0-*` / Tunnel `eyJhIjoi*`, 3-part JWTs,
//    `AGE-SECRET-KEY-1*` / `AGE-PLUGIN-SE-1*`, and checksum/curve-verified wallet keys
//    (Bitcoin WIF, BIP32 `xprv`, Solana ed25519 seed+pubkey & `[u8; 64]` keyfile,
//    Stellar CRC16 seed, NEAR, Sui, Aptos, Nostr, Zcash, contextual EVM hex, BIP-39 seeds).
// 3. Unprefixed secrets match strictly by credential context: `SecretName` / `SecretHeader`
//    fields, HTTP headers (`Authorization`, `Proxy-Authorization`, `Cookie`, `Set-Cookie`,
//    `X-Auth-Key`, `*-Token`, `*-Secret`, `*-Key`), URL `user:password@host` (`hiddenInURL`),
//    HAR `cookies`/`headers`/`queryString`/`params`/`query` arrays, and CJK `密码`/`密钥`/`令牌`.
// 4. Strict false-positive guards (`fieldAt`, `noIDs`, `noDocLinks`): exempts UUIDs & hex IDs
//    outside true credential fields, `cua-driver` `s0000002a:14` element tokens, file paths,
//    `file.go:L12-40` line ranges, semver ranges, RFC 3339 timestamps, code identifiers,
//    empty `KEY1= KEY2=val` assignments (`nextField`), `data:...;base64,...` URLs, and
//    collaboration doc share links (Feishu/Lark, Google Docs, Notion, Yuque, etc.).

enum MagpieRedactor {
    static let replacement = "[REDACTED]"
    static let replacementBytes = Array(replacement.utf8)
    static let minKnownBytes = 8

    struct SecretSpan: Equatable, Sendable {
        var start: Int
        var end: Int
        var kind: String
    }

    // MARK: - Character Classification Tables

    private static let isAlnumTable: [Bool] = {
        var t = [Bool](repeating: false, count: 256)
        for b in UInt8(ascii: "0")...UInt8(ascii: "9") { t[Int(b)] = true }
        for b in UInt8(ascii: "A")...UInt8(ascii: "Z") { t[Int(b)] = true }
        for b in UInt8(ascii: "a")...UInt8(ascii: "z") { t[Int(b)] = true }
        return t
    }()

    private static let isTokenTable: [Bool] = {
        var t = isAlnumTable
        t[Int(UInt8(ascii: "_"))] = true
        t[Int(UInt8(ascii: "-"))] = true
        return t
    }()

    private static let isSecretCharTable: [Bool] = {
        var t = [Bool](repeating: false, count: 256)
        for b in "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_-./+=~!@#%^&*".utf8 {
            t[Int(b)] = true
        }
        return t
    }()

    @inline(__always)
    static func isAlnum(_ b: UInt8) -> Bool { isAlnumTable[Int(b)] }

    @inline(__always)
    static func isTokenByte(_ b: UInt8) -> Bool { isTokenTable[Int(b)] }

    @inline(__always)
    static func isWordByte(_ b: UInt8) -> Bool { isAlnumTable[Int(b)] || b == UInt8(ascii: "_") }

    @inline(__always)
    static func isSecretByte(_ b: UInt8) -> Bool { isSecretCharTable[Int(b)] }

    @inline(__always)
    private static func isHexByte(_ b: UInt8) -> Bool {
        (b >= UInt8(ascii: "0") && b <= UInt8(ascii: "9"))
            || (b >= UInt8(ascii: "a") && b <= UInt8(ascii: "f"))
            || (b >= UInt8(ascii: "A") && b <= UInt8(ascii: "F"))
    }

    @inline(__always)
    private static func isHexOrHyphen(_ b: UInt8) -> Bool {
        b == UInt8(ascii: "-") || isHexByte(b)
    }

    @inline(__always)
    private static func isASCIILetter(_ b: UInt8) -> Bool {
        (b >= UInt8(ascii: "a") && b <= UInt8(ascii: "z"))
            || (b >= UInt8(ascii: "A") && b <= UInt8(ascii: "Z"))
    }

    @inline(__always)
    private static func isASCIIDigit(_ b: UInt8) -> Bool {
        b >= UInt8(ascii: "0") && b <= UInt8(ascii: "9")
    }

    @inline(__always)
    private static func isJSONSpace(_ b: UInt8) -> Bool {
        b == UInt8(ascii: " ") || b == UInt8(ascii: "\t") || b == UInt8(ascii: "\n") || b == UInt8(ascii: "\r")
    }

    // MARK: - Field & Header Name Classifiers (`scrub.go` & `ids.go`)

    /// Port of `redact.SecretName` (`scrub.go:41-128`).
    static func isSecretName(_ name: String) -> Bool {
        guard name.utf8.count >= 3 else { return false }
        let n = name.lowercased()
        if n.hasSuffix("tokens") || n.hasSuffix("token_count") || n.hasSuffix("token-count") {
            return false
        }
        if n == "key" || hasPrefixedKey(n) {
            return true
        }
        if n == "pass" || n.hasSuffix("_pass") || n.hasSuffix("-pass")
            || n.contains("password") || n.contains("passwd") || n.contains("passphrase") {
            return true
        }
        if n.contains("token") { return true }
        if n.contains("secret") { return true }
        if n.contains("cookie") { return true }
        if n.contains("authorization") || n.contains("authorisation") { return true }
        if n.contains("credential") { return true }
        return false
    }

    private static func hasPrefixedKey(_ lowerName: String) -> Bool {
        let bytes = Array(lowerName.utf8)
        let keyBytes: [UInt8] = [UInt8(ascii: "k"), UInt8(ascii: "e"), UInt8(ascii: "y")]
        var off = 0
        while off + 3 <= bytes.count {
            guard let found = findSubslice(bytes, from: off, needle: keyBytes) else {
                return false
            }
            var p = found
            if p > 0 && (bytes[p - 1] == UInt8(ascii: "_") || bytes[p - 1] == UInt8(ascii: "-")) {
                p -= 1
            }
            let pre = String(decoding: bytes[0..<p], as: UTF8.self)
            if pre.hasSuffix("api") || pre.hasSuffix("access") || pre.hasSuffix("private") || pre.hasSuffix("priv") {
                return true
            }
            off = found + 3
        }
        return false
    }

    private static let headerKeyNotSecret: Set<String> = [
        "idempotency", "cache", "public", "sort", "partition",
    ]

    private static let headerExactSecretWords: Set<String> = [
        "authorization", "authorisation", "auth", "cookie", "token", "secret",
        "password", "passwd", "pass", "credential", "credentials", "signature",
        "apikey", "csrf", "xsrf",
    ]

    private static let headerSecretSuffixes: [String] = [
        "token", "secret", "cookie", "apikey", "password",
    ]

    /// Port of `redact.SecretHeader` (`scrub.go:254-285`).
    static func isSecretHeader(_ name: String) -> Bool {
        let n = name.lowercased()
        let words = n.split { $0 == "-" || $0 == "_" || $0 == "." }.map(String.init)
        var kept: [String] = []
        for (i, w) in words.enumerated() {
            if headerExactSecretWords.contains(w) {
                return true
            }
            if w == "key" {
                if i == 0 || !headerKeyNotSecret.contains(words[i - 1]) {
                    return true
                }
            }
            if w == "tokens" {
                continue
            }
            for suffix in headerSecretSuffixes where w.hasSuffix(suffix) {
                return true
            }
            kept.append(w)
        }
        return isSecretName(kept.joined(separator: "-"))
    }

    /// Port of `nameWords` (`ids.go:284-309`): splits camelCase, snake_case, kebab-case, dot.case into lowercase words.
    static func nameWords(_ name: String) -> [String] {
        let bytes = Array(name.utf8)
        var out: [String] = []
        var cur: [UInt8] = []
        func flush() {
            if !cur.isEmpty {
                out.append(String(decoding: cur, as: UTF8.self))
                cur.removeAll(keepingCapacity: true)
            }
        }
        for i in 0..<bytes.count {
            let c = bytes[i]
            if c == UInt8(ascii: "_") || c == UInt8(ascii: "-") || c == UInt8(ascii: ".") {
                flush()
            } else if c >= UInt8(ascii: "A") && c <= UInt8(ascii: "Z") {
                if i > 0 && bytes[i - 1] >= UInt8(ascii: "a") && bytes[i - 1] <= UInt8(ascii: "z") {
                    flush()
                }
                cur.append(c + (UInt8(ascii: "a") - UInt8(ascii: "A")))
            } else if c >= UInt8(ascii: "0") && c <= UInt8(ascii: "9") || (c >= UInt8(ascii: "a") && c <= UInt8(ascii: "z")) {
                cur.append(c)
            } else {
                flush()
            }
        }
        flush()
        return out
    }

    private static let nonCredentialWords: Set<String> = [
        "page", "next", "cursor", "continuation", "csrf", "xsrf", "trace", "request",
        "idempotency", "sync", "nonce", "hash", "digest", "checksum", "sha", "fingerprint",
        "etag", "cache", "commit", "object", "blob", "file", "content", "revision", "rev",
        "partition", "shard", "bucket", "dedup", "dedupe", "lookup", "row", "sort",
    ]

    private static let metadataSuffixWords: Set<String> = [
        "type", "types", "kind", "mode", "source", "format", "alg", "algorithm",
        "endpoint", "url", "uri", "path", "dir", "at", "on", "in", "exp", "ttl",
        "count", "limit", "remaining", "version", "arn", "scope", "scopes",
    ]

    /// Port of `credentialField` (`ids.go:218-241`) for structured JSON / env / CLI flag names.
    static func isCredentialFieldWords(_ words: [String], allowBareKey: Bool = false) -> Bool {
        if words.isEmpty { return false }
        if words == ["element", "token"] { return false }
        if words.count == 1 && words[0] == "key" && !allowBareKey { return false }
        if let last = words.last {
            if last == "id" || last == "ids" || last == "uuid" || last == "guid" {
                return false
            }
            if metadataSuffixWords.contains(last) {
                return false
            }
        }
        for w in words where nonCredentialWords.contains(w) {
            return false
        }
        return true
    }

    static func isCredentialFieldName(
        _ name: String,
        allowBareKey: Bool = false,
        allowAccessKeyIDForNonHex: Bool = false,
        value: String? = nil
    ) -> Bool {
        let words = nameWords(name)
        if allowAccessKeyIDForNonHex,
           words.count >= 3,
           words[words.count - 3] == "access",
           words[words.count - 2] == "key",
           words[words.count - 1] == "id" {
            if let v = value {
                return !isIDShaped(v) && secretValue(v)
            }
            return false
        }
        if isCredentialFieldWords(words, allowBareKey: allowBareKey) {
            return true
        }
        return false
    }

    static func isSecretFlagName(_ flagName: String) -> Bool {
        var stripped = flagName
        while stripped.hasPrefix("-") { stripped.removeFirst() }
        guard !stripped.isEmpty else { return false }
        let words = nameWords(stripped)
        if let last = words.last, ["file", "path", "dir", "url", "endpoint", "type", "mode", "count", "limit"].contains(last) {
            return false
        }
        let lower = stripped.lowercased()
        if lower == "auth" || lower == "bearer" {
            return true
        }
        if lower == "key" {
            return false
        }
        return (isSecretName(stripped) || isSecretHeader(stripped))
            && isCredentialFieldName(stripped, allowBareKey: false, allowAccessKeyIDForNonHex: true)
    }

    // MARK: - Value & Context Validators (`redact.go` & `fieldvalue.go`)

    static func notAVariable(_ v: String) -> Bool {
        guard let first = v.utf8.first else { return false }
        if first == UInt8(ascii: "$") || first == UInt8(ascii: "%") || first == UInt8(ascii: "{")
            || first == UInt8(ascii: "<") || first == UInt8(ascii: "[") || first == UInt8(ascii: "*") {
            return false
        }
        for b in v.utf8 {
            if b != UInt8(ascii: "*") && b != UInt8(ascii: "x") && b != UInt8(ascii: "X") && b != UInt8(ascii: ".") {
                return true
            }
        }
        return false
    }

    static func secretValue(_ v: String) -> Bool {
        if !notAVariable(v) || v.hasPrefix("process.env") || v.hasPrefix("os.") {
            return false
        }
        var hasDigit = false
        var hasLetter = false
        for b in v.utf8 {
            if isASCIIDigit(b) { hasDigit = true }
            else if isASCIILetter(b) { hasLetter = true }
            if hasDigit && hasLetter { return true }
        }
        return false
    }

    static func keyValue(_ v: String) -> Bool {
        guard notAVariable(v) else { return false }
        var hasLetter = false
        var hasDigit = false
        for b in v.utf8 {
            if isASCIILetter(b) { hasLetter = true }
            else if isASCIIDigit(b) { hasDigit = true }
        }
        return hasLetter && (hasDigit || v.utf8.count >= 16)
    }

    /// Port of `notASlug` (`redact.go:672-687`): distinguishes `sk-...` keys from `sk-hynix-third-quarter-profit`.
    static func notASlug(_ v: String) -> Bool {
        for b in v.utf8 where b >= UInt8(ascii: "A") && b <= UInt8(ascii: "Z") {
            return true
        }
        let body = v.hasPrefix("sk-") ? Substring(v.dropFirst(3)) : Substring(v)
        let allHexOrSep = body.utf8.allSatisfy { b in
            b == UInt8(ascii: "-") || b == UInt8(ascii: "_")
                || (b >= UInt8(ascii: "0") && b <= UInt8(ascii: "9"))
                || (b >= UInt8(ascii: "a") && b <= UInt8(ascii: "f"))
        }
        if allHexOrSep { return true }
        for seg in v.split(whereSeparator: { $0 == "-" || $0 == "_" }) where seg.utf8.count >= 16 {
            return true
        }
        return false
    }

    /// Port of `headerValue` (`redact.go:694-716`).
    static func headerValue(_ raw: String) -> Bool {
        let v = raw.trimmingCharacters(in: .whitespaces)
        guard !v.isEmpty, notAVariable(v) else { return false }
        let fields = v.split(whereSeparator: \.isWhitespace).map(String.init)
        let hasNonLetter: (String) -> Bool = { s in
            s.utf8.contains { !isASCIILetter($0) }
        }
        if fields.count == 1 || (fields.count == 2 && !hasNonLetter(fields[0])) {
            let cred = fields[fields.count - 1]
            return cred.utf8.count >= 8 && notAVariable(cred) && hasNonLetter(cred)
        }
        for rawKV in v.split(separator: ";", omittingEmptySubsequences: false) {
            let kv = rawKV.trimmingCharacters(in: .whitespaces)
            if kv.isEmpty { continue }
            guard let eq = kv.firstIndex(of: "=") else { return false }
            let name = kv[..<eq]
            if name.isEmpty || name.contains(" ") || name.contains("\t") {
                return false
            }
        }
        return v.contains("=")
    }

    /// Port of `dataURL` (`json.go:60-85`).
    static func isDataURL(_ s: String) -> Bool {
        let bytes = Array(s.utf8)
        let pre = Array("data:".utf8)
        guard bytes.count > pre.count, bytes.starts(with: pre) else { return false }
        var comma = -1
        for i in pre.count..<bytes.count {
            let c = bytes[i]
            if c == UInt8(ascii: ",") {
                comma = i
                break
            }
            let okMedia = isAlnum(c) || "!#$&^_.+-/;=".utf8.contains(c)
            if !okMedia { return false }
        }
        guard comma >= pre.count + 7 else { return false }
        let header = String(decoding: bytes[pre.count..<comma], as: UTF8.self)
        guard header.hasSuffix(";base64") else { return false }
        for i in (comma + 1)..<bytes.count {
            let c = bytes[i]
            let okB64 = isAlnum(c) || c == UInt8(ascii: "+") || c == UInt8(ascii: "/")
                || c == UInt8(ascii: "=") || c == UInt8(ascii: "-") || c == UInt8(ascii: "_")
            if !okB64 { return false }
        }
        return true
    }

    private static let versionRangeRe = try! NSRegularExpression(
        pattern: #"^(?:[~^]|[<>=!~]=?|==)?[vV]?\d+(?:\.\d+)+(?:[-+._]?(?:(?i:alpha|beta|rc|pre|preview|post|dev|canary|next|nightly|snapshot|release|final|ga|stable|build|incubating)\d*|[abcmABCM]\d+|\d+))*$"#
    )

    static func versionValue(_ v: String) -> Bool {
        matchesWhole(versionRangeRe, v)
    }

    private static let stampRe = try! NSRegularExpression(
        pattern: #"^\d{4}-\d{1,2}-\d{1,2}[Tt]\d{1,2}(?::\d{1,2}){0,2}(?:\.\d+)?(?:[Zz]|[+-]\d{2}:?\d{2})?$"#
    )

    static func timestampValue(_ v: String) -> Bool {
        matchesWhole(stampRe, v)
    }

    private static let lineRefRe = try! NSRegularExpression(
        pattern: #"^L?\d+(?:[-–:]L?\d+)*[.,;:]?$"#
    )

    static func lineRef(_ v: String) -> Bool {
        matchesWhole(lineRefRe, v)
    }

    private static let pathRoots: Set<String> = [
        "Users", "home", "tmp", "private", "var", "etc", "run", "opt", "usr", "mnt",
        "Volumes", "root", "srv", "data", "workspace", "workspaces", "app",
        "Applications", "Library", "System", "proc", "dev", "sys", "nix",
    ]

    /// Port of `pathValue` (`fieldvalue.go:181-203`).
    static func pathValue(_ v: String) -> Bool {
        if v.utf8.contains(UInt8(ascii: "+")) || v.utf8.contains(UInt8(ascii: "=")) {
            return false
        }
        for p in ["~/", "./", "../"] where v.hasPrefix(p) && v.utf8.count > p.utf8.count {
            return true
        }
        guard v.hasPrefix("/") else { return false }
        let restAfterSlash = v.dropFirst()
        guard let slash = restAfterSlash.firstIndex(of: "/") else { return false }
        let first = String(restAfterSlash[..<slash])
        let tail = restAfterSlash[restAfterSlash.index(after: slash)...]
        return !tail.isEmpty && pathRoots.contains(first)
    }

    private static let secretWords: Set<String> = [
        "token", "tokens", "secret", "secrets", "password", "passwords",
        "passwd", "pwd", "key", "keys", "apikey", "credential", "credentials",
    ]

    private static let identRe = try! NSRegularExpression(
        pattern: #"^[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)*$"#
    )

    private static let identPathRe = try! NSRegularExpression(
        pattern: #"^[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z0-9_]+)*$"#
    )

    /// Port of `namesASecret` (`fieldvalue.go:221-242`).
    static func namesASecret(_ v: String) -> Bool {
        guard matchesWhole(identRe, v), let first = v.utf8.first else { return false }
        let startsLower = first >= UInt8(ascii: "a") && first <= UInt8(ascii: "z")
        if !startsLower && !v.utf8.contains(UInt8(ascii: "_")) && !v.utf8.contains(UInt8(ascii: ".")) {
            return false
        }
        return hasMultiWordSecretIdentifier(v)
    }

    /// Also catches PascalCase enum literals like `AccessToken`, `RefreshToken`, `IdToken` under metadata fields.
    private static func hasMultiWordSecretIdentifier(_ v: String) -> Bool {
        var words = 0
        var named = false
        for var w in identWords(v) {
            guard w.utf8.contains(where: isASCIILetter) else { continue }
            words += 1
            if let digitIdx = w.firstIndex(where: { $0.isASCII && $0.isNumber }) {
                w = String(w[..<digitIdx])
            }
            if secretWords.contains(w.lowercased()) {
                named = true
            }
        }
        return words >= 2 && named
    }

    private static func identWords(_ v: String) -> [String] {
        var out: [String] = []
        for part in v.split(whereSeparator: { $0 == "_" || $0 == "." }) {
            let bytes = Array(part.utf8)
            var start = 0
            if bytes.count > 1 {
                for i in 1..<bytes.count {
                    if bytes[i] >= UInt8(ascii: "A") && bytes[i] <= UInt8(ascii: "Z")
                        && bytes[i - 1] >= UInt8(ascii: "a") && bytes[i - 1] <= UInt8(ascii: "z") {
                        out.append(String(decoding: bytes[start..<i], as: UTF8.self))
                        start = i
                    }
                }
            }
            out.append(String(decoding: bytes[start..<bytes.count], as: UTF8.self))
        }
        return out
    }

    private static let sourceExt: Set<String> = [
        "go", "ts", "tsx", "mts", "cts", "js", "jsx", "mjs", "cjs",
        "py", "pyi", "rb", "rs", "java", "kt", "kts", "swift",
        "c", "h", "cc", "cpp", "cxx", "hpp", "hh", "m", "mm",
        "cs", "fs", "php", "scala", "dart", "lua", "zig", "nim",
        "ex", "exs", "erl", "hs", "ml", "clj", "r", "jl",
        "sh", "bash", "zsh", "fish", "ps1", "vue", "svelte", "astro",
        "md", "mdx", "rst", "sql", "proto", "graphql", "gradle",
        "html", "css", "scss", "less", "json", "jsonc", "yaml", "yml",
        "toml", "xml", "tf", "ipynb",
    ]

    private static func fileField(_ bytes: [UInt8], _ a: Int) -> Bool {
        var i = a
        while i > 0 && isQuoteSpaceOrBackslash(bytes[i - 1]) { i -= 1 }
        guard i > 0, bytes[i - 1] == UInt8(ascii: ":") || bytes[i - 1] == UInt8(ascii: "=") else {
            return false
        }
        i -= 1
        while i > 0 && isQuoteSpaceOrBackslash(bytes[i - 1]) { i -= 1 }
        let end = i
        while i > 0 && (isAlnum(bytes[i - 1]) || bytes[i - 1] == UInt8(ascii: "_")
                        || bytes[i - 1] == UInt8(ascii: ".") || bytes[i - 1] == UInt8(ascii: "-")) {
            i -= 1
        }
        guard i < end else { return false }
        if i > 0 && (bytes[i - 1] == UInt8(ascii: "/") || bytes[i - 1] == UInt8(ascii: "\\")) {
            return true
        }
        let name = String(decoding: bytes[i..<end], as: UTF8.self)
        guard let dot = name.lastIndex(of: "."), dot > name.startIndex else { return false }
        let ext = name[name.index(after: dot)...].lowercased()
        return sourceExt.contains(ext)
    }

    private static let skillSlugRe = try! NSRegularExpression(pattern: #"^[a-z0-9]+(?:-[a-z0-9]+)+$"#)

    private static func skillName(_ bytes: [UInt8], _ a: Int, _ b: Int) -> Bool {
        guard a >= 2, bytes[a - 1] == UInt8(ascii: ":") else { return false }
        let val = String(decoding: bytes[a..<b], as: UTF8.self)
        guard matchesWhole(skillSlugRe, val), !notASlug(val) else { return false }
        var i = a - 1
        while i > 0 {
            let c = bytes[i - 1]
            let ok = (c >= UInt8(ascii: "a") && c <= UInt8(ascii: "z")) || isASCIIDigit(c) || c == UInt8(ascii: "-")
            if !ok { break }
            i -= 1
        }
        guard i < a - 1 else { return false }
        if i > 0 && (isAlnum(bytes[i - 1]) || bytes[i - 1] == UInt8(ascii: "_") || bytes[i - 1] == UInt8(ascii: ".")) {
            return false
        }
        let left = String(decoding: bytes[i..<(a - 1)], as: UTF8.self)
        return matchesWhole(skillSlugRe, left)
    }

    private static func notCode(_ bytes: [UInt8], _ a: Int, _ b: Int) -> Bool {
        let val = String(decoding: bytes[a..<b], as: UTF8.self)
        if !matchesWhole(identPathRe, val) {
            return true
        }
        var r = b
        while r < bytes.count && (bytes[r] == UInt8(ascii: " ") || bytes[r] == UInt8(ascii: "\t")) { r += 1 }
        if r < bytes.count && bytes[r] == UInt8(ascii: "(") {
            return false
        }
        if a > 0 && (bytes[a - 1] == UInt8(ascii: "\"") || bytes[a - 1] == UInt8(ascii: "'")) {
            return true
        }
        var l = a
        while l > 0 && (bytes[l - 1] == UInt8(ascii: " ") || bytes[l - 1] == UInt8(ascii: "\t")) { l -= 1 }
        if l == 0 || bytes[l - 1] != UInt8(ascii: ":") {
            return true
        }
        if r >= bytes.count { return true }
        return !";,)}]|?&<>".utf8.contains(bytes[r])
    }

    private static func notAPlainKey(_ bytes: [UInt8], _ a: Int) -> Bool {
        var i = a
        while i > 0 && "\"' \t:=".utf8.contains(bytes[i - 1]) { i -= 1 }
        let end = i
        while i > 0 && (isAlnum(bytes[i - 1]) || bytes[i - 1] == UInt8(ascii: "_")
                        || bytes[i - 1] == UInt8(ascii: ".") || bytes[i - 1] == UInt8(ascii: "-")) {
            i -= 1
        }
        let name = String(decoding: bytes[i..<end], as: UTF8.self).lowercased()
        return !name.hasSuffix("sort_key") && !name.hasSuffix("cache_key")
            && !name.hasSuffix("prompt_cache_key") && !name.hasSuffix("public_key")
    }

    private static func fieldAt(_ bytes: [UInt8], _ a: Int, _ b: Int) -> Bool {
        guard a < b, notCode(bytes, a, b) else { return false }
        if bytes[a] == UInt8(ascii: "=") { return false }
        let v = String(decoding: bytes[a..<b], as: UTF8.self)
        return !fileField(bytes, a) && !lineRef(v) && !pathValue(v)
            && !namesASecret(v) && !skillName(bytes, a, b)
            && !versionValue(v) && !timestampValue(v)
    }

    private static func namedSecretAt(_ bytes: [UInt8], _ a: Int, _ b: Int) -> Bool {
        notAPlainKey(bytes, a) && notCode(bytes, a, b) && fieldAt(bytes, a, b)
    }

    private static let keySeparators: [String] = ["为", "為", "是", "：", ":", "=", "は", "는"]
    private static let quantityUnits: [String] = [
        "位", "比特", "字节", "字節", "个", "個", "次", "秒", "毫秒", "分钟", "分鐘",
        "小时", "小時", "天", "年", "bit", "byte", "ms", "sec", "min",
        "ビット", "バイト", "비트", "바이트",
    ]

    private static func keyAt(_ bytes: [UInt8], _ a: Int, _ b: Int) -> Bool {
        let v = String(decoding: bytes[a..<b], as: UTF8.self)
        if pathValue(v) || versionValue(v) || timestampValue(v) {
            return false
        }
        if keyValue(v) {
            return true
        }
        if v.utf8.count < 6 || !v.utf8.allSatisfy(isASCIIDigit) {
            return false
        }
        let beforeRaw = String(decoding: bytes[0..<a], as: UTF8.self)
        let before = beforeRaw.trimmingCharacters(in: CharacterSet(charactersIn: " \t\"'“「\\"))
        let afterRaw = String(decoding: bytes[b..<bytes.count], as: UTF8.self)
        let after = afterRaw.drop { $0 == " " || $0 == "\t" }
        let hasSep = keySeparators.contains { before.hasSuffix($0) }
        let hasUnit = quantityUnits.contains { after.hasPrefix($0) }
        return hasSep && !hasUnit
    }

    /// Port of `hiddenInURL` (`redact.go:636-659`).
    private static func hiddenInURL(_ bytes: [UInt8], _ a: Int, _ b: Int) -> Bool {
        guard a > 0, bytes[a - 1] == UInt8(ascii: ":") else { return true }
        let pw = String(decoding: bytes[a..<b], as: UTF8.self)
        let prefix = String(decoding: bytes[0..<a], as: UTF8.self)
        guard let slashes = prefix.range(of: "//", options: .backwards) else { return true }
        let userStart = prefix.utf8.distance(from: prefix.startIndex, to: slashes.upperBound)
        if userStart <= a - 1 {
            let user = String(decoding: bytes[userStart..<(a - 1)], as: UTF8.self)
            if user == pw { return false }
        }
        var end = b + 1
        while end < bytes.count && !" \t\r\n\"'<>`\\)]}".utf8.contains(bytes[end]) {
            end += 1
        }
        guard b + 1 <= end else { return true }
        let rest = String(decoding: bytes[(b + 1)..<end], as: UTF8.self)
        for part in rest.split(whereSeparator: { "/:.?#&=;,@".contains($0) }) where part == pw {
            return false
        }
        return true
    }

    private static let nextFieldRe = try! NSRegularExpression(
        pattern: #"^(?:[A-Z_][A-Z0-9_]*|[a-z_][a-z0-9_-]*|--?[A-Za-z][A-Za-z0-9_-]*)=[^=]"#
    )

    private static func isNextField(_ bytes: [UInt8], _ a: Int, _ b: Int) -> Bool {
        guard a > 0, bytes[a - 1] == UInt8(ascii: " ") || bytes[a - 1] == UInt8(ascii: "\t") else {
            return false
        }
        let val = String(decoding: bytes[a..<b], as: UTF8.self)
        return firstMatch(nextFieldRe, val) != nil
    }

    // MARK: - Crypto Wallet & Encryption Identity Validators (`crypto.go`)

    private static let b58Alphabet = Array("123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz".utf8)
    private static let b58Index: [Int8] = {
        var t = [Int8](repeating: -1, count: 256)
        for (i, ch) in b58Alphabet.enumerated() { t[Int(ch)] = Int8(i) }
        return t
    }()

    static func decodeBase58(_ s: String) -> [UInt8]? {
        var out: [UInt8] = []
        for ch in s.utf8 {
            let val = Int(b58Index[Int(ch)])
            if val < 0 { return nil }
            var carry = val
            for idx in out.indices.reversed() {
                carry += Int(out[idx]) * 58
                out[idx] = UInt8(carry & 0xFF)
                carry >>= 8
            }
            while carry > 0 {
                out.insert(UInt8(carry & 0xFF), at: 0)
                carry >>= 8
            }
        }
        var zeros = 0
        for ch in s.utf8 {
            if ch == UInt8(ascii: "1") { zeros += 1 } else { break }
        }
        return [UInt8](repeating: 0, count: zeros) + out
    }

    static func decodeBase58Check(_ s: String) -> [UInt8]? {
        guard let b = decodeBase58(s), b.count >= 5 else { return nil }
        let payload = Array(b[0..<(b.count - 4)])
        let sum = Array(b[(b.count - 4)..<b.count])
        let h1 = SHA256.hash(data: Data(payload))
        let h2 = SHA256.hash(data: Data(h1))
        guard Array(h2.prefix(4)) == sum else { return nil }
        return payload
    }

    static func isWIFKey(_ v: String) -> Bool {
        let len = v.utf8.count
        guard len == 51 || len == 52, let p = decodeBase58Check(v) else { return false }
        return p.count == 33 || (p.count == 34 && p[33] == 1)
    }

    static func isBIP32Key(_ v: String) -> Bool {
        decodeBase58Check(v)?.count == 78
    }

    private static func isEd25519SeedAndPublic(_ bytes: [UInt8]) -> Bool {
        guard bytes.count == 64 else { return false }
        guard let priv = try? Curve25519.Signing.PrivateKey(rawRepresentation: Data(bytes[0..<32])) else {
            return false
        }
        return Array(priv.publicKey.rawRepresentation) == Array(bytes[32..<64])
    }

    static func isSolanaKey(_ v: String) -> Bool {
        let len = v.utf8.count
        guard (85...88).contains(len), let b = decodeBase58(v) else { return false }
        return isEd25519SeedAndPublic(b)
    }

    static func isSolanaKeypair(_ v: String) -> Bool {
        let trimmed = v.trimmingCharacters(in: CharacterSet(charactersIn: "[] \t\r\n"))
        let parts = trimmed.split(separator: ",", omittingEmptySubsequences: false)
        guard parts.count == 64 else { return false }
        var b = [UInt8]()
        b.reserveCapacity(64)
        for p in parts {
            guard let n = Int(p.trimmingCharacters(in: .whitespacesAndNewlines)), (0...255).contains(n) else {
                return false
            }
            b.append(UInt8(n))
        }
        return isEd25519SeedAndPublic(b)
    }

    static func isStellarSeed(_ v: String) -> Bool {
        let bytes = Array(v.utf8)
        guard bytes.count == 56, bytes[0] == UInt8(ascii: "S") else { return false }
        var bitBuf: UInt32 = 0
        var bits = 0
        var decoded: [UInt8] = []
        decoded.reserveCapacity(35)
        for ch in bytes {
            let val: UInt32
            if ch >= UInt8(ascii: "A") && ch <= UInt8(ascii: "Z") {
                val = UInt32(ch - UInt8(ascii: "A"))
            } else if ch >= UInt8(ascii: "2") && ch <= UInt8(ascii: "7") {
                val = UInt32(ch - UInt8(ascii: "2")) + 26
            } else {
                return false
            }
            bitBuf = (bitBuf << 5) | val
            bits += 5
            if bits >= 8 {
                bits -= 8
                decoded.append(UInt8((bitBuf >> bits) & 0xFF))
            }
        }
        guard decoded.count == 35, decoded[0] == UInt8(18 << 3) else { return false }
        let crc = crc16XModem(decoded[0..<33])
        return decoded[33] == UInt8(crc & 0xFF) && decoded[34] == UInt8((crc >> 8) & 0xFF)
    }

    private static func crc16XModem(_ slice: ArraySlice<UInt8>) -> UInt16 {
        var c: UInt16 = 0
        for x in slice {
            c ^= UInt16(x) << 8
            for _ in 0..<8 {
                if (c & 0x8000) != 0 {
                    c = (c << 1) ^ 0x1021
                } else {
                    c <<= 1
                }
            }
        }
        return c
    }

    private static let walletKeyCues: [String] = [
        "priv", "secret", "signer", "signing", "deployer", "wallet", "pk",
        "私钥", "私鑰", "秘密鍵", "개인키", "비밀키",
    ]
    private static let notWalletKeyWords: [String] = [
        "hash", "sha", "digest", "sum", "pub", "addr", "tx", "fingerprint", "id",
    ]

    private static func walletKeyAt(_ bytes: [UInt8], _ a: Int, _ b: Int) -> Bool {
        _ = b
        var start = max(0, a - 48)
        if let nl = bytes[start..<a].lastIndex(of: UInt8(ascii: "\n")) {
            start = nl + 1
        }
        let beforeBytes = bytes[start..<a].map { c -> UInt8 in
            (c >= UInt8(ascii: "A") && c <= UInt8(ascii: "Z")) ? (c + 32) : c
        }
        var bestCue = -1
        var bestEnd = 0
        for cueStr in walletKeyCues {
            let cueBytes = Array(cueStr.utf8)
            var i = 0
            while let found = findSubslice(beforeBytes, from: i, needle: cueBytes) {
                let nextI = found + cueBytes.count
                if cueStr == "pk" {
                    let prevLetter = found > 0 && isASCIILetter(beforeBytes[found - 1])
                    let nextLetter = nextI < beforeBytes.count && isASCIILetter(beforeBytes[nextI])
                    if prevLetter || nextLetter {
                        i = nextI
                        continue
                    }
                }
                if found > bestCue {
                    bestCue = found
                    bestEnd = nextI
                }
                i = nextI
            }
        }
        guard bestCue >= 0 else { return false }
        let between = String(decoding: beforeBytes[bestEnd..<beforeBytes.count], as: UTF8.self)
        for w in notWalletKeyWords {
            if w == "id" {
                let trimmed = between.drop { $0 == "_" || $0 == "-" || $0 == " " }
                if trimmed.hasPrefix("id") {
                    if trimmed.utf8.count == 2 { return false }
                    let third = Array(trimmed.utf8)[2]
                    if !isASCIILetter(third) { return false }
                }
                continue
            }
            if between.contains(w) { return false }
        }
        return true
    }

    private static let phraseLengths: [Int] = [25, 24, 21, 18, 15, 12]

    private static func seedPhraseAt(_ bytes: [UInt8], _ a: Int, _ b: Int) -> (Int, Int, Bool) {
        var bestA = 0
        var bestN = 0
        var bestEnd = 0
        var runA = -1
        var runN = 0
        var ends: [Int] = []
        var i = a
        while i < b {
            while i < b && (bytes[i] == UInt8(ascii: " ") || bytes[i] == UInt8(ascii: "\t")) { i += 1 }
            var j = i
            while j < b && bytes[j] != UInt8(ascii: " ") && bytes[j] != UInt8(ascii: "\t") { j += 1 }
            if i == j { break }
            let word = String(decoding: bytes[i..<j], as: UTF8.self).lowercased()
            if bip39Words.contains(word) {
                if runA < 0 {
                    runA = i
                    runN = 0
                    ends.removeAll(keepingCapacity: true)
                }
                runN += 1
                ends.append(j)
                if runN > bestN {
                    bestA = runA
                    bestN = runN
                    bestEnd = j
                    for len in phraseLengths where runN >= len {
                        bestEnd = ends[len - 1]
                        break
                    }
                }
            } else {
                runA = -1
            }
            i = j
        }
        guard bestN >= 12 else { return (0, 0, false) }
        return (bestA, bestEnd, true)
    }

    // MARK: - ID & Collaboration Document Link Exemptions (`ids.go` & `doclink.go`)

    private static let uuidRe = try! NSRegularExpression(
        pattern: #"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"#
    )

    static func isUUID(_ s: String) -> Bool {
        s.utf8.count == 36 && matchesWhole(uuidRe, s)
    }

    static func isDigestShaped(_ v: String) -> Bool {
        let bytes = Array(v.utf8)
        guard bytes.count >= 16 && bytes.count < 32 else { return false }
        var lower = 0
        var upper = 0
        var digits = 0
        for c in bytes {
            if c >= UInt8(ascii: "0") && c <= UInt8(ascii: "9") { digits += 1 }
            else if c >= UInt8(ascii: "a") && c <= UInt8(ascii: "f") { lower += 1 }
            else if c >= UInt8(ascii: "A") && c <= UInt8(ascii: "F") { upper += 1 }
            else { return false }
        }
        let letters = lower + upper
        let minEach = max(3, bytes.count / 8)
        return (lower == 0 || upper == 0) && letters >= minEach && digits >= minEach
    }

    static func isIDShaped(_ v: String) -> Bool {
        if isUUID(v) { return true }
        let bytes = Array(v.utf8)
        if bytes.count >= 32 && bytes.allSatisfy(isHexByte) {
            return true
        }
        return isDigestShaped(v)
    }

    private static func fieldWords(_ bytes: [UInt8], _ at: Int) -> [String] {
        var i = at
        while i > 0 && isQuoteSpaceOrBackslash(bytes[i - 1]) { i -= 1 }
        guard i > 0, bytes[i - 1] == UInt8(ascii: ":") || bytes[i - 1] == UInt8(ascii: "=") else {
            return []
        }
        i -= 1
        while i > 0 && isQuoteSpaceOrBackslash(bytes[i - 1]) { i -= 1 }
        var j = i
        while j > 0 && (isAlnum(bytes[j - 1]) || bytes[j - 1] == UInt8(ascii: "_")
                        || bytes[j - 1] == UInt8(ascii: ".") || bytes[j - 1] == UInt8(ascii: "-")) {
            j -= 1
        }
        guard j < i else { return [] }
        return nameWords(String(decoding: bytes[j..<i], as: UTF8.self))
    }

    private static func keyPhrase(_ bytes: [UInt8], _ at: Int) -> Bool {
        let start = max(0, at - 24)
        let beforeLower = String(decoding: bytes[start..<at], as: UTF8.self).lowercased()
        guard let keyRange = beforeLower.range(of: "key", options: .backwards) else { return false }
        let prefix = beforeLower[..<keyRange.lowerBound].trimmingCharacters(in: CharacterSet(charactersIn: " "))
        for w in ["api", "access", "secret", "private", "signing", "license", "licence"] {
            if prefix.hasSuffix(w) {
                if prefix.utf8.count == w.utf8.count { return true }
                let idx = prefix.utf8.count - w.utf8.count - 1
                if !isWordByte(Array(prefix.utf8)[idx]) { return true }
            }
        }
        return false
    }

    private static func credentialFieldAt(_ bytes: [UInt8], _ at: Int) -> Bool {
        let words = fieldWords(bytes, at)
        if words.count == 1 && words[0] == "key" && keyPhrase(bytes, at) {
            return true
        }
        if (words.count < 2 && (words.isEmpty || words[0] == "key")) || words == ["element", "token"] {
            return false
        }
        return isCredentialFieldWords(words, allowBareKey: false)
    }

    private static func isElementToken(_ bytes: [UInt8], _ a: Int, _ b: Int) -> Bool {
        guard b - a >= 9, bytes[a] == UInt8(ascii: "s") else { return false }
        if a > 0 && isWordByte(bytes[a - 1]) { return false }
        for k in (a + 1)..<(a + 9) {
            let c = bytes[k]
            let lowerHex = isASCIIDigit(c) || (c >= UInt8(ascii: "a") && c <= UInt8(ascii: "f"))
            if !lowerHex { return false }
        }
        var end = a + 9
        if end < bytes.count && bytes[end] == UInt8(ascii: ":") {
            var i = end + 1
            while i < bytes.count && isASCIIDigit(bytes[i]) { i += 1 }
            if i == end + 1 { return false }
            end = i
        }
        if (b != a + 9 && b != end) || (end < bytes.count && isWordByte(bytes[end])) {
            return false
        }
        return end > a + 9 || fieldWords(bytes, a) == ["element", "token"]
    }

    private static func idAround(_ bytes: [UInt8], _ a: Int, _ b: Int) -> (Int, Int, Bool) {
        if isElementToken(bytes, a, b) {
            return (a, b, true)
        }
        var l = a
        var r = b
        while l > 0 && isHexOrHyphen(bytes[l - 1]) { l -= 1 }
        while r < bytes.count && isHexOrHyphen(bytes[r]) { r += 1 }
        while l < r && bytes[l] == UInt8(ascii: "-") { l += 1 }
        while r > l && bytes[r - 1] == UInt8(ascii: "-") { r -= 1 }
        guard a >= l, b <= r, l < r else { return (0, 0, false) }
        for k in l..<r where !isHexOrHyphen(bytes[k]) {
            return (0, 0, false)
        }
        let candidate = String(decoding: bytes[l..<r], as: UTF8.self)
        guard isIDShaped(candidate) else { return (0, 0, false) }
        if isDigestShaped(candidate) {
            if (l > 0 && isWordByte(bytes[l - 1])) || (r < bytes.count && isWordByte(bytes[r])) {
                return (0, 0, false)
            }
        }
        return (l, r, true)
    }

    private static func filterNoIDs(_ bytes: [UInt8], _ spans: [SecretSpan]) -> [SecretSpan] {
        spans.filter { f in
            let (l, r, ok) = idAround(bytes, f.start, f.end)
            if !ok { return true }
            if f.start > l || f.end < r {
                return false // Never mask a partial piece of an ID
            }
            switch f.kind {
            case "PASSWORD", "API_KEY", "TOKEN", "PRIVATE_KEY", "WALLET_KEY":
                return true
            case "SECRET":
                let slice = String(decoding: bytes[l..<r], as: UTF8.self)
                if isDigestShaped(slice) && fieldWords(bytes, l).isEmpty {
                    return true
                }
                return credentialFieldAt(bytes, l)
            default:
                return false
            }
        }
    }

    private static let docHosts: [String] = [
        "feishu.cn", "larksuite.com", "larkoffice.com",
        "docs.google.com", "drive.google.com", "sheets.google.com", "slides.google.com", "docs.googleusercontent.com",
        "notion.so", "notion.site", "yuque.com", "shimo.im", "docs.qq.com", "kdocs.cn", "wps.cn",
    ]

    private static let apiPathSegments: Set<String> = [
        "open-apis", "api", "apis", "hook", "hooks", "webhook", "webhooks",
        "callback", "oauth", "oauth2", "token", "auth",
    ]

    private static func isDocURLExempt(_ bytes: [UInt8], _ a: Int, _ b: Int) -> Bool {
        var start = a
        var end = b
        let isStop: (UInt8) -> Bool = { c in c >= 0x80 || " \t\r\n\"'`<>()[]{}|\\^".utf8.contains(c) }
        let isTrail: (UInt8) -> Bool = { c in c < 0x80 && ".,;:!?".utf8.contains(c) }
        while start > 0 && !isStop(bytes[start - 1]) { start -= 1 }
        while end < bytes.count && !isStop(bytes[end]) { end += 1 }
        while end > b && isTrail(bytes[end - 1]) { end -= 1 }
        guard start < end else { return false }
        let u = String(decoding: bytes[start..<end], as: UTF8.self)
        guard let schemeRange = u.range(of: "://") else { return false }
        let hostOffset = u.utf8.distance(from: u.startIndex, to: schemeRange.upperBound)
        let afterScheme = Array(bytes[(start + hostOffset)..<end])
        guard let tailIdx = afterScheme.firstIndex(where: { $0 == UInt8(ascii: "/") || $0 == UInt8(ascii: "?") || $0 == UInt8(ascii: "#") }) else {
            return false
        }
        var host = String(decoding: afterScheme[0..<tailIdx], as: UTF8.self)
        if let at = host.lastIndex(of: "@") { host = String(host[host.index(after: at)...]) }
        if let colon = host.firstIndex(of: ":") { host = String(host[..<colon]) }
        let hLower = host.lowercased().trimmingCharacters(in: CharacterSet(charactersIn: "."))
        let isDoc = docHosts.contains { hLower == $0 || hLower.hasSuffix("." + $0) }
        let isAPIHost = hLower.hasPrefix("open.") || hLower.hasPrefix("api.") || hLower.contains(".api.")
        if !isDoc || isAPIHost { return false }

        var pathPos = start + hostOffset + tailIdx
        if bytes[pathPos] != UInt8(ascii: "/") { pathPos += 1 }
        if a < pathPos { return false }

        let qPos = bytes[start..<end].firstIndex(of: UInt8(ascii: "?"))
        let fPos = bytes[start..<end].firstIndex(of: UInt8(ascii: "#"))
        var regionEnd = end
        if let qPos { regionEnd = min(regionEnd, qPos) }
        if let fPos { regionEnd = min(regionEnd, fPos) }

        if a < regionEnd {
            let pathStr = String(decoding: bytes[pathPos..<regionEnd], as: UTF8.self).lowercased()
            let hasAPISeg = pathStr.split(separator: "/").contains { apiPathSegments.contains(String($0)) }
            return b <= regionEnd && !hasAPISeg
        }
        if let fPos, a >= fPos {
            if let eq = bytes[fPos..<a].lastIndex(of: UInt8(ascii: "=")) {
                var k = fPos + 1
                if let amp = bytes[k..<a].lastIndex(of: UInt8(ascii: "&")) { k = amp + 1 }
                let paramName = String(decoding: bytes[k..<eq], as: UTF8.self)
                return k < eq && !isDocCredentialQuery(paramName) && b <= end
            }
            return b <= end
        }
        guard let qPos else { return false }
        var k = a
        while k > qPos + 1 && bytes[k - 1] != UInt8(ascii: "&") { k -= 1 }
        var paramEnd = end
        if let amp = bytes[k..<end].firstIndex(of: UInt8(ascii: "&")) { paramEnd = amp }
        guard let eq = bytes[k..<paramEnd].firstIndex(of: UInt8(ascii: "=")) else { return false }
        let valStart = eq + 1
        let paramName = String(decoding: bytes[k..<eq], as: UTF8.self)
        return a >= valStart && b <= paramEnd && !isDocCredentialQuery(paramName)
    }

    private static func isDocCredentialQuery(_ name: String) -> Bool {
        name.lowercased() != "token" && isSecretName(name)
    }

    private static func filterNoDocLinks(_ bytes: [UInt8], _ spans: [SecretSpan]) -> [SecretSpan] {
        spans.filter { f in
            if f.kind != "SECRET" { return true }
            return !isDocURLExempt(bytes, f.start, f.end)
        }
    }

    // MARK: - HAR / StorageState / Postman Array Scanner (`har.go`)

    private static let harArraySpecs: [(name: String, judgeHeader: Bool?, judgeAll: Bool)] = [
        ("cookies", nil, true),
        ("headers", true, false),
        ("header", true, false),
        ("queryString", false, false),
        ("params", false, false),
        ("query", false, false),
    ]

    private static func harSpans(_ bytes: [UInt8]) -> [SecretSpan] {
        let valueNeedle = Array("value".utf8)
        guard findSubslice(bytes, from: 0, needle: valueNeedle) != nil else { return [] }
        var found: [SecretSpan] = []
        for spec in harArraySpecs {
            let needle = Array(spec.name.utf8)
            var off = 0
            while let idx = findSubslice(bytes, from: off, needle: needle) {
                off = idx + needle.count
                found.append(contentsOf: scanHarArray(bytes, a: idx, b: idx + needle.count, spec: spec))
            }
        }
        return found
    }

    private static func scanHarArray(
        _ bytes: [UInt8],
        a: Int,
        b: Int,
        spec: (name: String, judgeHeader: Bool?, judgeAll: Bool)
    ) -> [SecretSpan] {
        var esc = false
        if a >= 2 && bytes[a - 1] == UInt8(ascii: "\"") && bytes[a - 2] == UInt8(ascii: "\\") {
            esc = true
        } else if a >= 1 && bytes[a - 1] == UInt8(ascii: "\"") {
            esc = false
        } else {
            return []
        }
        var i = b
        if esc {
            guard i + 1 < bytes.count, bytes[i] == UInt8(ascii: "\\"), bytes[i + 1] == UInt8(ascii: "\"") else { return [] }
            i += 2
        } else {
            guard i < bytes.count, bytes[i] == UInt8(ascii: "\"") else { return [] }
            i += 1
        }
        i = harSkipSpace(bytes, i)
        guard i < bytes.count, bytes[i] == UInt8(ascii: ":") else { return [] }
        i = harSkipSpace(bytes, i + 1)
        guard i < bytes.count, bytes[i] == UInt8(ascii: "[") else { return [] }
        i += 1

        var found: [SecretSpan] = []
        var entryName = ""
        var va = -1
        var vb = -1
        var depth = 1
        var curKey = ""

        func acceptsEntry() -> Bool {
            guard va >= 0 && vb - va >= 8 else { return false }
            let val = String(decoding: bytes[va..<vb], as: UTF8.self)
            guard notAVariable(val) else { return false }
            if spec.judgeAll { return true }
            if spec.judgeHeader == true { return isSecretHeader(entryName) }
            return isSecretName(entryName)
        }

        while i < bytes.count && depth > 0 {
            if let (qa, qb, next) = harReadString(bytes, i, esc: esc) {
                let j = harSkipSpace(bytes, next)
                if j < bytes.count && bytes[j] == UInt8(ascii: ":") {
                    if depth == 2 {
                        curKey = String(decoding: bytes[qa..<qb], as: UTF8.self)
                    }
                    i = j + 1
                    continue
                }
                if depth == 2 {
                    if curKey == "name" || curKey == "key" {
                        entryName = String(decoding: bytes[qa..<qb], as: UTF8.self)
                    } else if curKey == "value" {
                        va = qa
                        vb = qb
                    }
                }
                curKey = ""
                i = next
                continue
            }
            let c = bytes[i]
            if c == UInt8(ascii: "{") || c == UInt8(ascii: "[") {
                depth += 1
                if depth == 2 {
                    entryName = ""
                    va = -1
                    vb = -1
                    curKey = ""
                }
            } else if c == UInt8(ascii: "}") || c == UInt8(ascii: "]") {
                if depth == 2 && acceptsEntry() {
                    found.append(SecretSpan(start: va, end: vb, kind: "SECRET"))
                }
                depth -= 1
            } else if c == UInt8(ascii: ",") {
                curKey = ""
            }
            i += 1
        }
        if depth == 2 && acceptsEntry() {
            found.append(SecretSpan(start: va, end: vb, kind: "SECRET"))
        }
        return found
    }

    private static func harSkipSpace(_ bytes: [UInt8], _ start: Int) -> Int {
        var i = start
        while i < bytes.count {
            let c = bytes[i]
            if isJSONSpace(c) {
                i += 1
            } else if c == UInt8(ascii: "\\") && i + 1 < bytes.count
                        && (bytes[i + 1] == UInt8(ascii: "n") || bytes[i + 1] == UInt8(ascii: "r") || bytes[i + 1] == UInt8(ascii: "t")) {
                i += 2
            } else {
                break
            }
        }
        return i
    }

    private static func harReadString(_ bytes: [UInt8], _ i: Int, esc: Bool) -> (Int, Int, Int)? {
        let a: Int
        if esc {
            guard i + 1 < bytes.count, bytes[i] == UInt8(ascii: "\\"), bytes[i + 1] == UInt8(ascii: "\"") else { return nil }
            a = i + 2
        } else {
            guard i < bytes.count, bytes[i] == UInt8(ascii: "\"") else { return nil }
            a = i + 1
        }
        var j = a
        while j < bytes.count {
            if bytes[j] != UInt8(ascii: "\"") {
                if bytes[j] == UInt8(ascii: "\n") { return nil }
                j += 1
                continue
            }
            var bs = 0
            var k = j - 1
            while k >= a && bytes[k] == UInt8(ascii: "\\") {
                bs += 1
                k -= 1
            }
            if esc && bs % 2 == 1 && ((bs - 1) / 2) % 2 == 0 {
                return (a, j - 1, j + 1)
            }
            if !esc && bs % 2 == 0 {
                return (a, j, j + 1)
            }
            j += 1
        }
        return nil
    }

    // MARK: - Rule Definitions (`redact.go` + `crypto.go`)

    private enum BoundKind {
        case none
        case alnum
        case token
    }

    private struct CompiledRule: @unchecked Sendable {
        let kind: String
        let regex: NSRegularExpression
        let markers: [[UInt8]]
        let foldMarkers: [[UInt8]]
        let bound: BoundKind
        let isFieldRule: Bool
        let minB58Run: Int
        let minB32Run: Int
        let requiresAssignChar: Bool
        let okValue: (@Sendable (String) -> Bool)?
        let atContext: (@Sendable ([UInt8], Int, Int) -> Bool)?
        let fixContext: (@Sendable ([UInt8], Int, Int) -> (Int, Int, Bool))?
    }

    private static let quotePat = #"(?:\\?["'])?"#
    private static let secretChPat = #"[A-Za-z0-9_\-./+=~!@#%^&*]"#
    private static let secretNamesPat = #"password|passwd|passphrase|secret|token|api[_-]?key|access[_-]?key|private[_-]?key|priv[_-]?key|credential"#
    private static let cjkPasswordNamesPat = #"密码|密碼|口令|PIN码|PIN碼|PIN 码|安全码|安全碼|パスワード|暗証番号|비밀번호|암호|비번"#
    private static let cjkKeyNamesPat = #"密钥|密鑰|秘钥|秘鑰|私钥|私鑰|金钥|金鑰|令牌|权杖|權杖|授权码|授權碼|秘密鍵|トークン|シークレット|APIキー|アクセスキー|토큰|비밀키|API 키|API키"#

    private static let compiledRules: [CompiledRule] = {
        func rule(
            _ kind: String,
            _ pattern: String,
            options: NSRegularExpression.Options = [],
            markers: [String] = [],
            fold: [String] = [],
            bound: BoundKind = .none,
            field: Bool = false,
            minB58: Int = 0,
            minB32: Int = 0,
            needsAssign: Bool = false,
            ok: (@Sendable (String) -> Bool)? = nil,
            at: (@Sendable ([UInt8], Int, Int) -> Bool)? = nil,
            fix: (@Sendable ([UInt8], Int, Int) -> (Int, Int, Bool))? = nil
        ) -> CompiledRule {
            CompiledRule(
                kind: kind,
                regex: try! NSRegularExpression(pattern: pattern, options: options),
                markers: markers.map { Array($0.utf8) },
                foldMarkers: fold.map { Array($0.lowercased().utf8) },
                bound: bound,
                isFieldRule: field,
                minB58Run: minB58,
                minB32Run: minB32,
                requiresAssignChar: needsAssign,
                okValue: ok,
                atContext: at,
                fixContext: fix
            )
        }

        return [
            // 1. PEM Private Keys
            rule("PRIVATE_KEY", #"-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?-----[\s\S]+?-----END (?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?-----"#,
                 markers: ["PRIVATE KEY"]),

            // 2. Vendor API Keys & OAuth / Cloud / Registry Tokens
            rule("API_KEY", #"sk-(?:ant-|proj-|or-|svcacct-|admin-)?[A-Za-z0-9_-]{20,}"#,
                 markers: ["sk-"], bound: .token, ok: { notASlug($0) }),
            rule("API_KEY", #"[a-z]{2,4}_sk_[A-Za-z0-9_-]{20,}"#,
                 markers: ["_sk_"], bound: .token, ok: { secretValue($0) }),
            rule("API_KEY", #"ark-[A-Za-z0-9][A-Za-z0-9_-]{15,}"#,
                 markers: ["ark-"], bound: .token, ok: { secretValue($0) }),
            rule("API_KEY", #"(?:gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{40,}|glpat-[A-Za-z0-9_-]{20,})"#,
                 markers: ["gh", "github_pat_", "glpat-"], bound: .token),
            rule("API_KEY", #"AIza[0-9A-Za-z_-]{35}"#,
                 markers: ["AIza"], bound: .token),
            rule("TOKEN", #"ya29\.[A-Za-z0-9_.-]{19,}[A-Za-z0-9_-]"#,
                 markers: ["ya29."], bound: .token),
            rule("TOKEN", #"(?:^|[^A-Za-z0-9_:/.-])(1//0[A-Za-z0-9_-]{20,})"#,
                 markers: ["1//0"], bound: .token),
            rule("TOKEN", #"ao[ar]A{4}[A-Za-z0-9_-]{40,}(?::[A-Za-z0-9+/=]{20,})?"#,
                 markers: ["aoaAAAA", "aorAAAA"], bound: .token),
            rule("API_KEY", #"xox[abposr]-[0-9A-Za-z-]{10,}"#,
                 markers: ["xox"], bound: .token),
            rule("API_KEY", #"(?:sk|rk)_live_[0-9A-Za-z]{20,}"#,
                 markers: ["_live_"], bound: .token),
            rule("API_KEY", #"(?:AKIA|ASIA)[0-9A-Z]{16}"#,
                 markers: ["AKIA", "ASIA"], bound: .alnum),
            rule("API_KEY", #"(?:hf_[A-Za-z0-9]{30,}|gsk_[A-Za-z0-9]{40,}|xai-[A-Za-z0-9]{40,}|npm_[A-Za-z0-9]{36}|pypi-[A-Za-z0-9_-]{50,}|dop_v1_[a-f0-9]{64}|SG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43})"#,
                 markers: ["hf_", "gsk_", "xai-", "npm_", "pypi-", "dop_v1_", "SG."], bound: .token),

            // 3. Cloudflare Tokens, Origin CA Keys, Tunnel Tokens & X-Auth-Key Headers
            rule("API_KEY", #"cf(?:ut|at|k|oat)_[A-Za-z0-9_-]{40,}"#,
                 markers: ["cfut_", "cfat_", "cfk_", "cfoat_"], bound: .token),
            rule("API_KEY", #"v1\.0-[A-Za-z0-9]{16,}-[A-Za-z0-9]{40,}"#,
                 markers: ["v1.0-"], bound: .token),
            rule("TOKEN", #"eyJhIjoi[A-Za-z0-9+/_-]{40,}={0,2}"#,
                 markers: ["eyJhIjoi"], bound: .token),
            rule("SECRET", #"x-auth-(?:user-service-)?key["']?[ \t]*[:=][ \t]*["']?([A-Za-z0-9._-]{16,})"#,
                 options: [.caseInsensitive], fold: ["x-auth-"], ok: { notAVariable($0) }),

            // 4. Three-Part JWTs
            rule("TOKEN", #"eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}"#,
                 markers: ["eyJ"], bound: .token),

            // 5. URL Passwords (`user:password@host` / `:password@host`)
            rule("PASSWORD", #"[A-Za-z][A-Za-z0-9+.-]*://[^\s:@/?#"'<>]*:([^\s/?#"'<>]{3,})@"#,
                 markers: ["://"], ok: { notAVariable($0) }, at: { hiddenInURL($0, $1, $2) }),

            // 6. `.env` / Config / Code Secret Assignments
            rule("SECRET", "[A-Za-z0-9_.-]*(?:\(secretNamesPat))[A-Za-z0-9_.-]*\(quotePat)[ \\t]*[:=][ \\t]*\(quotePat)(\(secretChPat){8,})",
                 options: [.caseInsensitive], fold: ["pass", "secret", "token", "key", "credential"],
                 field: true, needsAssign: true, ok: { secretValue($0) }, at: { fieldAt($0, $1, $2) }),
            rule("SECRET", "(?:^|[^A-Za-z0-9_.-])[A-Za-z0-9_.-]*_(?:KEY|PASS)\(quotePat)[ \\t]*[:=][ \\t]*\(quotePat)(\(secretChPat){8,})",
                 markers: ["_KEY", "_PASS"], field: true, needsAssign: true,
                 ok: { secretValue($0) }, at: { namedSecretAt($0, $1, $2) }),

            // 7. HTTP `Authorization` / `Proxy-Authorization` / `Cookie` / `Set-Cookie` Headers
            rule("SECRET", #"^[ \t]*(?:[<>][ \t]*)?(?:proxy-)?(?:authorization|cookie)[ \t]*:[ \t]*(\S[^\r\n]{7,})"#,
                 options: [.caseInsensitive, .anchorsMatchLines], fold: ["authorization", "cookie"],
                 ok: { headerValue($0) }),
            rule("SECRET", #"(?:(?:^|\s)(?:-H|--header)[ \t]*=?[ \t]*\\?["']|\\?["'])(?:proxy-)?(?:authorization|cookie)(?:\\?["'])?[ \t]*:[ \t]*(?:\[[ \t]*)?(?:\\?["'])?(\S[^\r\n"'\\]{7,})"#,
                 options: [.caseInsensitive], fold: ["authorization", "cookie"],
                 ok: { headerValue($0) }),
            rule("SECRET", #"^[ \t]*(?:[<>][ \t]*)?set-cookie2?[ \t]*:[ \t]*[^=;\s]+[ \t]*=[ \t]*"?([^;\s"]{8,})"#,
                 options: [.caseInsensitive, .anchorsMatchLines], fold: ["cookie"],
                 ok: { notAVariable($0) }),
            rule("SECRET", #"\\?["']set-cookie2?\\?["'][ \t]*:[ \t]*(?:\[[ \t]*)?\\?["'][^=;\s"'\\]+=([^;\s"'\\]{8,})"#,
                 options: [.caseInsensitive], fold: ["cookie"],
                 ok: { notAVariable($0) }),

            // 8. Bare `"key": "..."` (>= 16 chars with letters + digits)
            rule("SECRET", "(?:^|[^A-Za-z0-9_.-])\(quotePat)key\(quotePat)[ \\t]*[:=][ \\t]*\(quotePat)(\(secretChPat){16,})",
                 options: [.caseInsensitive], fold: ["key"],
                 field: true, needsAssign: true, ok: { secretValue($0) }, at: { fieldAt($0, $1, $2) }),

            // 9. CJK Natural Language Passwords & Keys (`密码：…`, `密钥为 …`, `token 是 …`)
            rule("PASSWORD", "(?:\(cjkPasswordNamesPat))[ \\t]*(?:[:：=][ \\t]*|[为為是][ \\t]*[:：]?[ \\t]*|は[ \\t]*|는[ \\t]*)?(?:\\\\?[\"'“「])?(\(secretChPat){3,63}[A-Za-z0-9_\\-/+=~!@#%^&*])",
                 options: [.caseInsensitive],
                 fold: ["密码", "密碼", "口令", "pin", "安全码", "安全碼", "パスワード", "暗証番号", "비밀번호", "암호", "비번"],
                 field: true, ok: { notAVariable($0) }),
            rule("SECRET", "(?:\(cjkKeyNamesPat))[ \\t]*(?:[:：=][ \\t]*|[为為是][ \\t]*[:：]?[ \\t]*|は[ \\t]*|는[ \\t]*)?(?:\\\\?[\"'“「])?(\(secretChPat){3,63}[A-Za-z0-9_\\-/+=~!@#%^&*])",
                 options: [.caseInsensitive],
                 fold: ["密钥", "密鑰", "秘钥", "秘鑰", "私钥", "私鑰", "金钥", "金鑰", "令牌", "权杖", "權杖", "授权码", "授權碼", "秘密鍵", "トークン", "シークレット", "apiキー", "アクセスキー", "토큰", "비밀키", "api 키", "api키"],
                 field: true, at: { keyAt($0, $1, $2) }),
            rule("SECRET", "(?:\(secretNamesPat)|pwd|api[ ]key|access[ ]key|secret[ ]key|key|\\bpin(?:[ ]?code)?)\(quotePat)[ \\t]*(?:[为為是][ \\t]*[:：]?|：)[ \\t]*(?:\\\\?[\"'“「])?(\(secretChPat){3,}[A-Za-z0-9_\\-/+=~!@#%^&*])",
                 options: [.caseInsensitive], fold: ["为", "為", "是", "："],
                 field: true, at: { keyAt($0, $1, $2) }),

            // 10. Crypto Wallet & Encryption Private Keys (`crypto.go`)
            rule("WALLET_KEY", #"0x[0-9a-f]{56,64}|[0-9a-f]{64}"#,
                 options: [.caseInsensitive],
                 fold: ["priv", "secret", "signer", "signing", "deployer", "wallet", "pk", "私钥", "私鑰", "秘密鍵", "개인키", "비밀키"],
                 bound: .alnum, at: { walletKeyAt($0, $1, $2) }),
            rule("WIF_KEY", #"[1-9A-HJ-NP-Za-km-z]{51,}"#,
                 bound: .alnum, minB58: 51, ok: { isWIFKey($0) }),
            rule("BIP32_KEY", #"[xyztuvYZUV]prv[1-9A-HJ-NP-Za-km-z]{107}"#,
                 markers: ["prv"], bound: .alnum, ok: { isBIP32Key($0) }),
            rule("SOLANA_KEY", #"[1-9A-HJ-NP-Za-km-z]{85,}"#,
                 bound: .alnum, minB58: 85, ok: { isSolanaKey($0) }),
            rule("SOLANA_KEYPAIR", #"\[\s*\d{1,3}(?:\s*,\s*\d{1,3}){63}\s*\]"#,
                 markers: ["["], ok: { isSolanaKeypair($0) }),
            rule("NEAR_KEY", #"ed25519:[1-9A-HJ-NP-Za-km-z]{86,88}"#,
                 markers: ["ed25519:"], bound: .alnum),
            rule("SUI_KEY", #"suiprivkey1[0-9a-z]{58}"#,
                 markers: ["suiprivkey1"], bound: .alnum),
            rule("APTOS_KEY", #"(?:ed25519|secp256k1)-priv-0x[0-9a-fA-F]{64}"#,
                 markers: ["-priv-0x"], bound: .alnum),
            rule("STELLAR_KEY", #"S[A-Z2-7]{55}"#,
                 bound: .alnum, minB32: 56, ok: { isStellarSeed($0) }),
            rule("NOSTR_KEY", #"nsec1[02-9ac-hj-np-z]{58}"#,
                 markers: ["nsec1"], bound: .alnum),
            rule("AGE_KEY", #"(?:AGE-SECRET-KEY-1[0-9A-Z]{58}|AGE-PLUGIN-SE-1[0-9A-Z]{20,})"#,
                 markers: ["AGE-SECRET-KEY-", "AGE-PLUGIN-SE-"], bound: .alnum),
            rule("ZCASH_KEY", #"secret-extended-key-(?:main|test)1[0-9a-z]{150,320}"#,
                 markers: ["secret-extended-key-"], bound: .alnum),
            rule("SEED_PHRASE", #"(?:seed|mnemonic|phrase|recovery|助记词|助記詞|シード|ニーモニック|시드|니모닉)[^.\n]{0,24}?(?:\n[ \t]*)?\b([a-z]{3,8}(?:[ \t]+[a-z]{3,8}){11,40})\b"#,
                 options: [.caseInsensitive],
                 fold: ["seed", "mnemonic", "phrase", "recovery", "助记词", "助記詞", "シード", "ニーモニック", "시드", "니모닉"],
                 fix: { seedPhraseAt($0, $1, $2) }),
        ]
    }()

    // MARK: - Span Discovery & Core Scrubbing

    static func findSecretSpans(in text: String) -> [SecretSpan] {
        let bytes = Array(text.utf8)
        guard bytes.count >= 3 else { return [] }

        let hasAssign = bytes.contains(UInt8(ascii: ":")) || bytes.contains(UInt8(ascii: "="))
        var lowerBytesCache: [UInt8]? = nil
        func lowerBytes() -> [UInt8] {
            if let lowerBytesCache { return lowerBytesCache }
            let lowered = Array(text.lowercased().utf8)
            lowerBytesCache = lowered
            return lowered
        }

        let isPureASCII = bytes.allSatisfy { $0 < 0x80 }
        var found: [SecretSpan] = []

        for r in compiledRules {
            if r.requiresAssignChar && !hasAssign { continue }
            if !r.markers.isEmpty && !containsAnySubslice(bytes, needles: r.markers) { continue }
            if r.minB58Run > 0 {
                let maxB58 = (r.minB58Run == 51) ? 52 : 88
                if !hasBoundedBase58Run(bytes, minLen: r.minB58Run, maxLen: maxB58) { continue }
            }
            if r.minB32Run > 0 && !hasBoundedBase32Run(bytes, exactLen: r.minB32Run) { continue }
            if !r.foldMarkers.isEmpty && !containsAnySubslice(lowerBytes(), needles: r.foldMarkers) { continue }

            let matches = collectRegexMatches(
                regex: r.regex,
                in: text,
                bytes: bytes,
                isPureASCII: isPureASCII,
                isFieldRule: r.isFieldRule
            )
            for (rawA, rawB) in matches {
                var a = rawA
                var b = rawB
                var okFn = r.okValue
                if let fix = r.fixContext {
                    let (fa, fb, good) = fix(bytes, a, b)
                    if !good { continue }
                    a = fa
                    b = fb
                    okFn = nil
                }
                guard a < b else { continue }
                if !passesBound(r.bound, bytes: bytes, a: a, b: b) { continue }
                if let okFn {
                    let val = String(decoding: bytes[a..<b], as: UTF8.self)
                    if !okFn(val) { continue }
                }
                if let atFn = r.atContext, !atFn(bytes, a, b) { continue }
                found.append(SecretSpan(start: a, end: b, kind: r.kind))
            }
        }

        found.append(contentsOf: harSpans(bytes))
        found = filterNoDocLinks(bytes, filterNoIDs(bytes, found))
        if found.isEmpty { return [] }

        // Sort: earliest start wins; on equal start, longest span wins (`redact.go:2142`)
        var indexed = Array(found.enumerated())
        indexed.sort { lhs, rhs in
            if lhs.element.start != rhs.element.start { return lhs.element.start < rhs.element.start }
            if lhs.element.end != rhs.element.end { return lhs.element.end > rhs.element.end }
            return lhs.offset < rhs.offset
        }
        var merged: [SecretSpan] = []
        var nextStart = 0
        for (_, sp) in indexed where sp.start >= nextStart {
            merged.append(sp)
            nextStart = sp.end
        }
        return merged
    }

    static func scrub(_ text: String) -> (output: String, redactedCount: Int) {
        let spans = findSecretSpans(in: text)
        guard !spans.isEmpty else { return (text, 0) }
        let bytes = Array(text.utf8)
        var out: [UInt8] = []
        out.reserveCapacity(bytes.count)
        var last = 0
        var count = 0
        for sp in spans where sp.start >= last && sp.end <= bytes.count {
            let currentVal = String(decoding: bytes[sp.start..<sp.end], as: UTF8.self)
            if currentVal == replacement { continue }
            out.append(contentsOf: bytes[last..<sp.start])
            out.append(contentsOf: replacementBytes)
            last = sp.end
            count += 1
        }
        guard count > 0 else { return (text, 0) }
        out.append(contentsOf: bytes[last..<bytes.count])
        return (String(decoding: out, as: UTF8.self), count)
    }

    /// Port of `redact.ScrubHeader` (`scrub.go:238-244`).
    static func scrubHeader(name: String, value: String) -> (output: String, redactedCount: Int) {
        let trimmed = value.trimmingCharacters(in: .whitespaces)
        let lower = trimmed.lowercased()
        if trimmed == replacement { return (value, 0) }
        if isSecretHeader(name) || lower.hasPrefix("bearer ") || lower.hasPrefix("basic ") {
            return (replacement, 1)
        }
        return scrub(value)
    }

    static func scrubHeaderLine(_ line: String) -> (output: String, redactedCount: Int) {
        guard let colon = line.firstIndex(of: ":") else {
            let lower = line.trimmingCharacters(in: .whitespaces).lowercased()
            if lower.hasPrefix("bearer ") || lower.hasPrefix("basic ") {
                return (replacement, 1)
            }
            return scrub(line)
        }
        let name = line[..<colon].trimmingCharacters(in: .whitespaces)
        let val = String(line[line.index(after: colon)...]).trimmingCharacters(in: .whitespaces)
        let (scrubbedVal, n) = scrubHeader(name: name, value: val)
        if n == 0 { return (line, 0) }
        return ("\(name): \(scrubbedVal)", n)
    }

    /// Scrubs a URL or arbitrary text, also masking query/fragment parameters whose key satisfies `SecretName`
    /// (unless exempt as a document/collaboration share link in `doclink.go`).
    static func scrubURLOrText(_ text: String) -> (output: String, redactedCount: Int) {
        var (cur, count) = scrub(text)
        guard cur.contains("://"), (cur.contains("?") || cur.contains("#")) else {
            return (cur, count)
        }
        let bytes = Array(cur.utf8)
        let sepIdx = bytes.firstIndex { $0 == UInt8(ascii: "?") || $0 == UInt8(ascii: "#") }
        guard let sepIdx else { return (cur, count) }

        var edits: [(Int, Int)] = []
        let isParamBoundary: (UInt8) -> Bool = { b in
            b == UInt8(ascii: "&")
                || b == UInt8(ascii: "#")
                || b == UInt8(ascii: "?")
                || b == UInt8(ascii: " ")
                || b == UInt8(ascii: "\t")
                || b == UInt8(ascii: "\r")
                || b == UInt8(ascii: "\n")
                || b == UInt8(ascii: "\"")
                || b == UInt8(ascii: "'")
                || b == UInt8(ascii: "<")
                || b == UInt8(ascii: ">")
        }
        var i = sepIdx + 1
        while i < bytes.count {
            if isParamBoundary(bytes[i]) {
                i += 1
                continue
            }
            var paramEnd = i
            while paramEnd < bytes.count && !isParamBoundary(bytes[paramEnd]) {
                paramEnd += 1
            }
            if let eq = bytes[i..<paramEnd].firstIndex(of: UInt8(ascii: "=")) {
                let key = String(decoding: bytes[i..<eq], as: UTF8.self)
                let valStart = eq + 1
                let val = String(decoding: bytes[valStart..<paramEnd], as: UTF8.self)
                if valStart < paramEnd,
                   val != replacement,
                   notAVariable(val),
                   (isSecretName(key) || isSecretHeader(key)),
                   isCredentialFieldName(key, allowBareKey: true, allowAccessKeyIDForNonHex: true, value: val),
                   !isDocURLExempt(bytes, valStart, paramEnd) {
                    edits.append((valStart, paramEnd))
                }
            }
            i = (paramEnd > i) ? paramEnd : (i + 1)
        }
        guard !edits.isEmpty else { return (cur, count) }
        var out: [UInt8] = []
        var last = 0
        for (a, b) in edits {
            out.append(contentsOf: bytes[last..<a])
            out.append(contentsOf: replacementBytes)
            last = b
            count += 1
        }
        out.append(contentsOf: bytes[last..<bytes.count])
        cur = String(decoding: out, as: UTF8.self)
        return (cur, count)
    }

    // MARK: - Zero-AST Byte-Preserving JSON & SSE Scrubber (`scrub.go:ScrubJSON` & `json.go:walkerNoPath`)

    static func scrubJSONOrText(_ text: String) -> (output: String, redactedCount: Int) {
        let data = Data(text.utf8)
        let (outData, count) = scrubJSONData(data)
        if count == 0 { return (text, 0) }
        return (String(decoding: outData, as: UTF8.self), count)
    }

    static func scrubJSONData(_ body: Data) -> (output: Data, redactedCount: Int) {
        let bytes = Array(body)
        if let (jsonOut, n) = walkJSONNoPath(bytes) {
            return (n == 0 ? body : Data(jsonOut), n)
        }
        // SSE `data: {...}` lines or truncated/plain text (`scrub.go:294-315`)
        guard let str = String(data: body, encoding: .utf8) else {
            return (body, 0)
        }
        var outLines: [String] = []
        var totalCount = 0
        var pos = str.startIndex
        while pos < str.endIndex {
            let nl = str[pos...].firstIndex(of: "\n")
            let lineEnd = nl.map { str.index(after: $0) } ?? str.endIndex
            let line = String(str[pos..<lineEnd])
            pos = lineEnd

            if line.hasPrefix("data:") {
                let afterData = line.dropFirst(5)
                let trimmed = afterData.trimmingCharacters(in: .whitespacesAndNewlines)
                if !trimmed.isEmpty, let (jsonBytes, n) = walkJSONNoPath(Array(trimmed.utf8)) {
                    if n > 0 {
                        var suffix = ""
                        if line.hasSuffix("\r\n") { suffix = "\r\n" }
                        else if line.hasSuffix("\n") { suffix = "\n" }
                        outLines.append("data: " + String(decoding: jsonBytes, as: UTF8.self) + suffix)
                        totalCount += n
                    } else {
                        outLines.append(line)
                    }
                    continue
                }
            }
            let (scrubbedLine, n) = scrubQuotedJSONLineOrPlainText(line)
            outLines.append(scrubbedLine)
            totalCount += n
        }
        if totalCount == 0 { return (body, 0) }
        return (Data(outLines.joined().utf8), totalCount)
    }

    private static let cutJSONPairRe = try! NSRegularExpression(
        pattern: #""([^"\\\r\n]{3,64})"[ \t]*:[ \t]*"([^"\\\r\n]{1,})""#
    )

    /// Finds additional spans for quoted JSON `"secret_key": "plain_value"` pairs on partial/line-oriented streams.
    private static func quotedJSONSecretValueSpans(in text: String, bytes: [UInt8], isPureASCII: Bool) -> [SecretSpan] {
        guard bytes.contains(UInt8(ascii: "\"")), bytes.contains(UInt8(ascii: ":")) else { return [] }
        let nsLen = (text as NSString).length
        let matches = cutJSONPairRe.matches(in: text, range: NSRange(location: 0, length: nsLen))
        guard !matches.isEmpty else { return [] }
        let ns = text as NSString
        var out: [SecretSpan] = []
        for m in matches where m.numberOfRanges >= 3 {
            let kr = m.range(at: 1)
            let vr = m.range(at: 2)
            guard kr.location != NSNotFound, vr.location != NSNotFound else { continue }
            let key = ns.substring(with: kr)
            let val = ns.substring(with: vr)
            guard shouldScrubNamedJSONField(key: key, value: val) else { continue }
            if isPureASCII {
                out.append(SecretSpan(start: vr.location, end: vr.location + vr.length, kind: "SECRET"))
            } else if let sr = Range(vr, in: text) {
                let a = text.utf8.distance(from: text.startIndex, to: sr.lowerBound)
                let b = text.utf8.distance(from: text.startIndex, to: sr.upperBound)
                out.append(SecretSpan(start: a, end: b, kind: "SECRET"))
            }
        }
        return out
    }

    /// Zero-copy-on-miss streaming scrubber for `StreamingSecretRedactor` Stage 2.
    /// `lookbehind` holds already-flushed trailing context bytes (never re-emitted) so split `"Password: " + "secret\n"`
    /// or `"\"api_key\": \"" + "plain-value\""` still matches across `read()` boundaries without delaying prompts.
    static func scrubWithLookbehind(lookbehind: [UInt8], input: [UInt8]) -> [UInt8]? {
        guard !input.isEmpty else { return nil }
        if lookbehind.isEmpty, let (jsonOut, n) = walkJSONNoPath(input) {
            return n == 0 ? nil : jsonOut
        }
        let combined: [UInt8]
        let prefixLen: Int
        if lookbehind.isEmpty {
            combined = input
            prefixLen = 0
        } else {
            combined = lookbehind + input
            prefixLen = lookbehind.count
        }
        guard let combinedStr = String(bytes: combined, encoding: .utf8) else {
            return nil
        }
        let isPureASCII = combined.allSatisfy { $0 < 0x80 }
        var spans = findSecretSpans(in: combinedStr)
        spans.append(contentsOf: quotedJSONSecretValueSpans(in: combinedStr, bytes: combined, isPureASCII: isPureASCII))
        guard !spans.isEmpty else { return nil }

        spans.sort { lhs, rhs in
            if lhs.start != rhs.start { return lhs.start < rhs.start }
            return lhs.end > rhs.end
        }
        var applicable: [SecretSpan] = []
        var nextPos = prefixLen
        for sp in spans {
            guard sp.end > prefixLen, sp.start >= nextPos, sp.end <= combined.count else { continue }
            let clampedStart = max(sp.start, prefixLen)
            guard clampedStart < sp.end else { continue }
            let val = String(decoding: combined[clampedStart..<sp.end], as: UTF8.self)
            if val == replacement { continue }
            applicable.append(SecretSpan(start: clampedStart, end: sp.end, kind: sp.kind))
            nextPos = sp.end
        }
        guard !applicable.isEmpty else { return nil }

        var out: [UInt8] = []
        out.reserveCapacity(input.count + 16)
        var cursor = prefixLen
        for sp in applicable {
            out.append(contentsOf: combined[cursor..<sp.start])
            out.append(contentsOf: replacementBytes)
            cursor = sp.end
        }
        out.append(contentsOf: combined[cursor..<combined.count])
        return out
    }

    /// Handles individual pretty-printed or truncated JSON lines (`"api_key": "plain-but-named",`) in addition to `scrub`.
    private static func scrubQuotedJSONLineOrPlainText(_ line: String) -> (String, Int) {
        var (cur, count) = scrub(line)
        guard cur.contains("\""), cur.contains(":") else { return (cur, count) }
        let ns = cur as NSString
        let matches = cutJSONPairRe.matches(in: cur, range: NSRange(location: 0, length: ns.length))
        guard !matches.isEmpty else { return (cur, count) }

        var working = cur
        var delta = 0
        for m in matches where m.numberOfRanges >= 3 {
            let keyRange = NSRange(location: m.range(at: 1).location + delta, length: m.range(at: 1).length)
            let valRange = NSRange(location: m.range(at: 2).location + delta, length: m.range(at: 2).length)
            let wns = working as NSString
            guard keyRange.location + keyRange.length <= wns.length,
                  valRange.location + valRange.length <= wns.length else { continue }
            let key = wns.substring(with: keyRange)
            let val = wns.substring(with: valRange)
            if shouldScrubNamedJSONField(key: key, value: val) {
                working = wns.replacingCharacters(in: valRange, with: replacement)
                delta += (replacement as NSString).length - valRange.length
                count += 1
            }
        }
        return (working, count)
    }

    private static func shouldScrubNamedJSONField(key: String, value: String) -> Bool {
        guard !key.isEmpty, !value.isEmpty, value != replacement else { return false }
        if isDataURL(value) { return false }
        guard notAVariable(value) || value.utf8.count == 1 else { return false }
        if value.hasPrefix("${") || value.hasPrefix("<") || value.hasPrefix("[REDACTED") { return false }
        if timestampValue(value) || pathValue(value) || versionValue(value) { return false }
        guard isSecretName(key) || isSecretHeader(key) else { return false }
        // In JSON, bare `"key"` is only a map/item key unless `secretValue` (>=16 chars with letters+digits) holds
        if key.lowercased() == "key" {
            return value.utf8.count >= 16 && secretValue(value) && !isIDShaped(value)
        }
        if isIDShaped(value) && !isCredentialFieldName(key, allowBareKey: false, allowAccessKeyIDForNonHex: false) {
            return false
        }
        return isCredentialFieldName(key, allowBareKey: false, allowAccessKeyIDForNonHex: true, value: value)
    }

    private static func walkJSONNoPath(_ bytes: [UInt8]) -> ([UInt8], Int)? {
        var out: [UInt8] = []
        var last = 0
        var redactions = 0

        func skipWS(_ idx: Int) -> Int {
            var i = idx
            while i < bytes.count && isJSONSpace(bytes[i]) { i += 1 }
            return i
        }

        func parseValue(_ startIdx: Int, currentKey: String, depth: Int) -> Int? {
            guard startIdx < bytes.count, depth <= 2048 else { return nil }
            switch bytes[startIdx] {
            case UInt8(ascii: "{"):
                var i = skipWS(startIdx + 1)
                if i < bytes.count && bytes[i] == UInt8(ascii: "}") { return i + 1 }
                while true {
                    guard i < bytes.count, bytes[i] == UInt8(ascii: "\""),
                          let (kEnd, kStr) = decodeJSONStringToken(bytes, at: i) else { return nil }
                    i = skipWS(kEnd)
                    guard i < bytes.count, bytes[i] == UInt8(ascii: ":") else { return nil }
                    guard let vEnd = parseValue(skipWS(i + 1), currentKey: kStr, depth: depth + 1) else { return nil }
                    i = skipWS(vEnd)
                    if i < bytes.count && bytes[i] == UInt8(ascii: ",") {
                        i = skipWS(i + 1)
                        continue
                    }
                    if i < bytes.count && bytes[i] == UInt8(ascii: "}") {
                        return i + 1
                    }
                    return nil
                }
            case UInt8(ascii: "["):
                var i = skipWS(startIdx + 1)
                if i < bytes.count && bytes[i] == UInt8(ascii: "]") { return i + 1 }
                while true {
                    guard let vEnd = parseValue(i, currentKey: currentKey, depth: depth + 1) else { return nil }
                    i = skipWS(vEnd)
                    if i < bytes.count && bytes[i] == UInt8(ascii: ",") {
                        i = skipWS(i + 1)
                        continue
                    }
                    if i < bytes.count && bytes[i] == UInt8(ascii: "]") {
                        return i + 1
                    }
                    return nil
                }
            case UInt8(ascii: "\""):
                guard let (sEnd, decoded) = decodeJSONStringToken(bytes, at: startIdx) else { return nil }
                let newStr: String
                let deltaCount: Int
                if isDataURL(decoded) {
                    newStr = decoded
                    deltaCount = 0
                } else if shouldScrubNamedJSONField(key: currentKey, value: decoded) {
                    newStr = replacement
                    deltaCount = 1
                } else {
                    let (scr, n) = scrub(decoded)
                    newStr = scr
                    deltaCount = n
                }
                if deltaCount > 0 && newStr != decoded {
                    if out.isEmpty { out.reserveCapacity(bytes.count + 64) }
                    out.append(contentsOf: bytes[last..<startIdx])
                    out.append(UInt8(ascii: "\""))
                    appendJSONEscaped(&out, newStr)
                    out.append(UInt8(ascii: "\""))
                    last = sEnd
                    redactions += deltaCount
                }
                return sEnd
            default:
                var j = startIdx
                while j < bytes.count {
                    let c = bytes[j]
                    if c == UInt8(ascii: ",") || c == UInt8(ascii: "]") || c == UInt8(ascii: "}") || isJSONSpace(c) {
                        break
                    }
                    j += 1
                }
                guard j > startIdx, isValidJSONBareLiteral(bytes[startIdx..<j]) else { return nil }
                return j
            }
        }

        let first = skipWS(0)
        guard first < bytes.count,
              (bytes[first] == UInt8(ascii: "{") || bytes[first] == UInt8(ascii: "[")),
              let endIdx = parseValue(first, currentKey: "", depth: 0),
              skipWS(endIdx) == bytes.count else {
            return nil
        }
        if last == 0 {
            return (bytes, 0)
        }
        out.append(contentsOf: bytes[last..<bytes.count])
        // Also run `harSpans` in case of `{"cookies":[{"name":"sid","value":"..."}]}`
        let har = harSpans(out)
        if !har.isEmpty {
            var harOut: [UInt8] = []
            var hLast = 0
            for sp in har where sp.start >= hLast && sp.end <= out.count {
                let v = String(decoding: out[sp.start..<sp.end], as: UTF8.self)
                if v == replacement { continue }
                harOut.append(contentsOf: out[hLast..<sp.start])
                harOut.append(contentsOf: replacementBytes)
                hLast = sp.end
                redactions += 1
            }
            if hLast > 0 {
                harOut.append(contentsOf: out[hLast..<out.count])
                out = harOut
            }
        }
        return (out, redactions)
    }

    private static func decodeJSONStringToken(_ bytes: [UInt8], at start: Int) -> (end: Int, value: String)? {
        guard start < bytes.count, bytes[start] == UInt8(ascii: "\"") else { return nil }
        var j = start + 1
        var hasEscape = false
        while j < bytes.count {
            let c = bytes[j]
            if c < 0x20 { return nil }
            if c == UInt8(ascii: "\\") {
                hasEscape = true
                j += 2
                continue
            }
            if c == UInt8(ascii: "\"") {
                let end = j + 1
                if !hasEscape {
                    return (end, String(decoding: bytes[(start + 1)..<j], as: UTF8.self))
                }
                let tokenData = Data(bytes[start..<end])
                guard let decoded = try? JSONDecoder().decode(String.self, from: tokenData) else {
                    return nil
                }
                return (end, decoded)
            }
            j += 1
        }
        return nil
    }

    private static func isValidJSONBareLiteral(_ slice: ArraySlice<UInt8>) -> Bool {
        let s = String(decoding: slice, as: UTF8.self)
        if s == "true" || s == "false" || s == "null" { return true }
        return (try? JSONSerialization.jsonObject(with: Data(slice), options: [.fragmentsAllowed])) != nil
    }

    private static func appendJSONEscaped(_ out: inout [UInt8], _ s: String) {
        let hex = Array("0123456789abcdef".utf8)
        for scalar in s.unicodeScalars {
            let v = scalar.value
            switch v {
            case 0x22: out.append(contentsOf: [UInt8(ascii: "\\"), UInt8(ascii: "\"")])
            case 0x5C: out.append(contentsOf: [UInt8(ascii: "\\"), UInt8(ascii: "\\")])
            case 0x08: out.append(contentsOf: [UInt8(ascii: "\\"), UInt8(ascii: "b")])
            case 0x0C: out.append(contentsOf: [UInt8(ascii: "\\"), UInt8(ascii: "f")])
            case 0x0A: out.append(contentsOf: [UInt8(ascii: "\\"), UInt8(ascii: "n")])
            case 0x0D: out.append(contentsOf: [UInt8(ascii: "\\"), UInt8(ascii: "r")])
            case 0x09: out.append(contentsOf: [UInt8(ascii: "\\"), UInt8(ascii: "t")])
            case 0x00..<0x20:
                out.append(contentsOf: [UInt8(ascii: "\\"), UInt8(ascii: "u"), UInt8(ascii: "0"), UInt8(ascii: "0")])
                out.append(hex[Int((v >> 4) & 0xF)])
                out.append(hex[Int(v & 0xF)])
            default:
                for b in String(scalar).utf8 { out.append(b) }
            }
        }
    }

    // MARK: - `.vlt` Known Secret Extraction (`known.go` Alignment)

    /// Extracts known secrets (`len >= minKnownBytes == 8`) from a `.vlt` snapshot using `magpie`'s exact rules.
    static func extractKnownSecrets(
        envVars: [(name: String, value: String)],
        files: [(relativePath: String, data: Data)],
        maxBytes: Int
    ) -> [Data] {
        var candidates = Set<Data>()

        func recordKnown(_ raw: String) {
            let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
                .trimmingCharacters(in: CharacterSet(charactersIn: "\"'"))
            guard trimmed.utf8.count >= minKnownBytes,
                  trimmed.utf8.count <= maxBytes,
                  notAVariable(trimmed),
                  !isDataURL(trimmed),
                  !pathValue(trimmed),
                  !versionValue(trimmed),
                  !timestampValue(trimmed) else {
                return
            }
            candidates.insert(Data(trimmed.utf8))
        }

        // 1. Environment variables
        for ev in envVars {
            let line = "\(ev.name)=\(ev.value)"
            let bytes = Array(line.utf8)
            for sp in findSecretSpans(in: line) {
                recordKnown(String(decoding: bytes[sp.start..<sp.end], as: UTF8.self))
            }
            if (isSecretName(ev.name) || isSecretHeader(ev.name)),
               isCredentialFieldName(ev.name, allowBareKey: false, allowAccessKeyIDForNonHex: true, value: ev.value) {
                if !isIDShaped(ev.value) || isCredentialFieldName(ev.name, allowBareKey: false, allowAccessKeyIDForNonHex: false) {
                    recordKnown(ev.value)
                }
            }
        }

        // 2. Snapshot config files
        for file in files where !file.data.isEmpty && file.data.count <= maxBytes {
            guard let text = String(data: file.data, encoding: .utf8) else { continue }
            let trimmedWhole = text.trimmingCharacters(in: .whitespacesAndNewlines)

            // Structured JSON: walk AST + HAR + Solana keypair (never fall through to line-by-line `:` splitting!)
            if let jsonObj = try? JSONSerialization.jsonObject(with: file.data) {
                collectKnownSecretsFromJSON(jsonObj, currentKey: nil, emit: recordKnown)
                let bytes = Array(text.utf8)
                for sp in harSpans(bytes) {
                    recordKnown(String(decoding: bytes[sp.start..<sp.end], as: UTF8.self))
                }
                if isSolanaKeypair(trimmedWhole) {
                    recordKnown(trimmedWhole)
                }
                continue
            }

            // Single-line raw credential token file (e.g. `~/.config/demo/token`, `~/.vault-token`)
            if !trimmedWhole.contains(where: \.isWhitespace),
               !trimmedWhole.contains("="),
               !trimmedWhole.lowercased().hasPrefix("http://"),
               !trimmedWhole.lowercased().hasPrefix("https://"),
               !isIDShaped(trimmedWhole),
               trimmedWhole.utf8.count >= minKnownBytes {
                recordKnown(trimmedWhole)
            }

            // Scoped `.npmrc` lines (`//registry.example.org/:_authToken=...`)
            for rawLine in text.split(whereSeparator: \.isNewline) {
                let line = rawLine.trimmingCharacters(in: .whitespaces)
                if line.hasPrefix("//"), let sep = line.firstIndex(of: "=") {
                    let key = line[..<sep].lowercased()
                    if key.contains(":_auth") || key.contains(":_password") {
                        recordKnown(String(line[line.index(after: sep)...]))
                    }
                }
            }

            // Full `magpie` rule scan across YAML / INI / TOML / dotenv / PEM / crypto files
            let bytes = Array(text.utf8)
            for sp in findSecretSpans(in: text) {
                recordKnown(String(decoding: bytes[sp.start..<sp.end], as: UTF8.self))
            }
        }

        return candidates.sorted { lhs, rhs in
            if lhs.count != rhs.count { return lhs.count > rhs.count }
            return lhs.lexicographicallyPrecedes(rhs)
        }
    }

    private static func collectKnownSecretsFromJSON(_ node: Any, currentKey: String?, emit: (String) -> Void) {
        if let dict = node as? [String: Any] {
            for (k, v) in dict {
                collectKnownSecretsFromJSON(v, currentKey: k, emit: emit)
            }
        } else if let arr = node as? [Any] {
            for item in arr {
                collectKnownSecretsFromJSON(item, currentKey: currentKey, emit: emit)
            }
        } else if let str = node as? String {
            guard !isDataURL(str) else { return }
            let bytes = Array(str.utf8)
            for sp in findSecretSpans(in: str) {
                emit(String(decoding: bytes[sp.start..<sp.end], as: UTF8.self))
            }
            if let key = currentKey, shouldScrubNamedJSONField(key: key, value: str) {
                emit(str)
            }
        }
    }

    // MARK: - Zero-Lag Streaming Split Point Helper

    private static let vendorStreamingPrefixes: [[UInt8]] = [
        "sk-", "ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_", "glpat-",
        "AIza", "ya29.", "1//0", "aoaA", "aorA", "xox", "sk_live_", "rk_live_",
        "AKIA", "ASIA", "hf_", "gsk_", "xai-", "npm_", "pypi-", "dop_v1_", "SG.",
        "cfut_", "cfat_", "cfk_", "cfoat_", "v1.0-", "eyJ", "ed25519:", "suiprivkey1",
        "ed25519-priv-0x", "secp256k1-priv-0x", "nsec1", "AGE-SECRET-KEY-", "AGE-PLUGIN-SE-",
        "secret-extended-key-", "0x",
    ].map { Array($0.utf8) }

    /// Computes how many leading bytes of `bytes` can be scrubbed & flushed immediately with ZERO lag
    /// for interactive prompts (e.g. `"Continue? [y/N]: "` or `"Password: "` returns `bytes.count`),
    /// while holding back an actively in-flight partial token or unclosed PEM private key block.
    static func streamingSafeFlushEnd(in bytes: [UInt8], lookbehind: [UInt8]) -> Int {
        guard !bytes.isEmpty else { return 0 }

        // 0. Hold back 1..3 trailing bytes if a multi-byte UTF-8 scalar was split mid-character by `read()`
        let utf8SafeCount = trimIncompleteTrailingUTF8(bytes)
        if utf8SafeCount == 0 { return 0 }
        let slice = (utf8SafeCount == bytes.count) ? bytes : Array(bytes[0..<utf8SafeCount])

        // 1. Check for an unclosed `-----BEGIN ... PRIVATE KEY` block (bounded to 32 KB)
        if slice.count <= 32_768 {
            let beginMarker = Array("-----BEGIN ".utf8)
            let endMarker = Array("-----END ".utf8)
            if let bPos = findLastSubslice(slice, needle: beginMarker) {
                let afterBegin = Array(slice[bPos..<slice.count])
                let hasEnd = findSubslice(afterBegin, from: 0, needle: endMarker) != nil
                    && afterBegin.suffix(16).contains(UInt8(ascii: "-"))
                if !hasEnd {
                    return bPos
                }
            }
        }

        // 2. Complete chunk ending in newline: flush up to `slice.count`!
        if slice.last == UInt8(ascii: "\n") {
            return slice.count
        }

        // 3. Inspect trailing unfinished non-whitespace token after the last `\n`
        let lineStart: Int
        if let lastNL = slice.lastIndex(of: UInt8(ascii: "\n")) {
            lineStart = lastNL + 1
        } else {
            lineStart = 0
        }

        // Interactive prompt fast-path: if the chunk does NOT end in a secret/URI token byte
        // (e.g., ends in `' '`, `':'`, `'?'`, `']'`, `'>'`, `'$'`), flush 100% immediately!
        let lastByte = slice[slice.count - 1]
        let isInFlightChar = isSecretByte(lastByte) || lastByte == UInt8(ascii: ":") || lastByte == UInt8(ascii: "@")
        if !isInFlightChar || lastByte == UInt8(ascii: ":") {
            return slice.count
        }

        // Walk back over the trailing in-flight token run (capped at 4096 bytes so huge non-secret streams never buffer)
        var tokStart = slice.count
        let minStop = max(lineStart, slice.count - 4096)
        while tokStart > minStop {
            let c = slice[tokStart - 1]
            if isJSONSpace(c) || c == UInt8(ascii: "\"") || c == UInt8(ascii: "'")
                || c == UInt8(ascii: ",") || c == UInt8(ascii: ";")
                || c == UInt8(ascii: "{") || c == UInt8(ascii: "}")
                || c == UInt8(ascii: "[") || c == UInt8(ascii: "]") {
                break
            }
            tokStart -= 1
        }
        let tokLen = slice.count - tokStart
        if tokLen == 0 || tokLen >= 4096 {
            return slice.count
        }

        let tokenSlice = Array(slice[tokStart..<slice.count])

        // Check if `tokenSlice` starts with or is a prefix of any vendor token prefix, or is an in-flight URL with `:`
        for pref in vendorStreamingPrefixes {
            let cmpLen = min(tokenSlice.count, pref.count)
            if cmpLen >= 2 && Array(tokenSlice[0..<cmpLen]) == Array(pref[0..<cmpLen]) {
                return tokStart
            }
        }
        if findSubslice(tokenSlice, from: 0, needle: Array("://".utf8)) != nil {
            return tokStart
        }
        if tokLen <= 88 && tokenSlice.allSatisfy({ b58Index[Int($0)] >= 0 }) {
            if tokStart > lineStart || !lookbehind.isEmpty {
                let ctxBytes: [UInt8] = (lineStart == 0 ? lookbehind : []) + Array(slice[lineStart..<tokStart])
                if ctxBytes.contains(UInt8(ascii: ":")) || ctxBytes.contains(UInt8(ascii: "=")) {
                    return tokStart
                }
            }
        }
        let lineCtx: [UInt8] = (lineStart == 0 ? lookbehind : []) + Array(slice[lineStart..<tokStart])
        if lineCtx.contains(UInt8(ascii: ":")) || lineCtx.contains(UInt8(ascii: "=")) {
            return tokStart
        }
        let lineCtxLower = String(decoding: lineCtx, as: UTF8.self).lowercased()
        for cue in ["bearer ", "basic ", "密码", "密碼", "口令", "密钥", "密鑰", "私钥", "令牌", "seed", "mnemonic", "助记词"] {
            if lineCtxLower.contains(cue) {
                return tokStart
            }
        }

        return slice.count
    }

    private static func trimIncompleteTrailingUTF8(_ bytes: [UInt8]) -> Int {
        let n = bytes.count
        guard n > 0, bytes[n - 1] >= 0x80 else { return n }
        let maxInspect = min(4, n)
        for back in 1...maxInspect {
            let idx = n - back
            let b = bytes[idx]
            if (b & 0xC0) == 0x80 {
                continue // UTF-8 continuation byte 10xxxxxx
            }
            let expectedLen: Int
            if (b & 0xE0) == 0xC0 { expectedLen = 2 }
            else if (b & 0xF0) == 0xE0 { expectedLen = 3 }
            else if (b & 0xF8) == 0xF0 { expectedLen = 4 }
            else { return n } // Invalid lead byte, leave binary stream as-is
            return back < expectedLen ? idx : n
        }
        return n
    }

    // MARK: - Low-Level Byte & Regex Helpers

    @inline(__always)
    private static func isQuoteSpaceOrBackslash(_ b: UInt8) -> Bool {
        b == UInt8(ascii: " ") || b == UInt8(ascii: "\t")
            || b == UInt8(ascii: "\"") || b == UInt8(ascii: "'") || b == UInt8(ascii: "\\")
    }

    private static func passesBound(_ bound: BoundKind, bytes: [UInt8], a: Int, b: Int) -> Bool {
        switch bound {
        case .none:
            return true
        case .alnum:
            if a > 0 && isAlnum(bytes[a - 1]) { return false }
            if b < bytes.count && isAlnum(bytes[b]) { return false }
            return true
        case .token:
            if a > 0 && isTokenByte(bytes[a - 1]) { return false }
            if b < bytes.count && isTokenByte(bytes[b]) { return false }
            return true
        }
    }

    private static func matchesWhole(_ re: NSRegularExpression, _ s: String) -> Bool {
        let len = (s as NSString).length
        guard let m = re.firstMatch(in: s, range: NSRange(location: 0, length: len)) else { return false }
        return m.range.location == 0 && m.range.length == len
    }

    private static func firstMatch(_ re: NSRegularExpression, _ s: String) -> NSTextCheckingResult? {
        re.firstMatch(in: s, range: NSRange(location: 0, length: (s as NSString).length))
    }

    private static func collectRegexMatches(
        regex: NSRegularExpression,
        in text: String,
        bytes: [UInt8],
        isPureASCII: Bool,
        isFieldRule: Bool
    ) -> [(Int, Int)] {
        if isPureASCII {
            return collectASCIIRegexMatches(regex: regex, in: text, bytes: bytes, isFieldRule: isFieldRule)
        }
        let nsLen = (text as NSString).length
        var out: [(Int, Int)] = []
        var searchStartUTF16 = 0
        while searchStartUTF16 < nsLen {
            let matches = regex.matches(in: text, range: NSRange(location: searchStartUTF16, length: nsLen - searchStartUTF16))
            var restartAtUTF16: Int? = nil
            for m in matches {
                let targetRange: NSRange
                if m.numberOfRanges > 1 && m.range(at: 1).location != NSNotFound {
                    targetRange = m.range(at: 1)
                } else {
                    targetRange = m.range(at: 0)
                }
                guard let swiftRange = Range(targetRange, in: text) else { continue }
                let a = text.utf8.distance(from: text.startIndex, to: swiftRange.lowerBound)
                let b = text.utf8.distance(from: text.startIndex, to: swiftRange.upperBound)
                if isFieldRule && targetRange.location > searchStartUTF16 && isNextField(bytes, a, b) {
                    restartAtUTF16 = targetRange.location
                    break
                }
                out.append((a, b))
            }
            if let restart = restartAtUTF16 {
                searchStartUTF16 = restart
            } else {
                break
            }
        }
        return out
    }

    private static func collectASCIIRegexMatches(
        regex: NSRegularExpression,
        in text: String,
        bytes: [UInt8],
        isFieldRule: Bool
    ) -> [(Int, Int)] {
        var out: [(Int, Int)] = []
        var at = 0
        while at < bytes.count {
            let matches = regex.matches(in: text, range: NSRange(location: at, length: bytes.count - at))
            var restartAt: Int? = nil
            for m in matches {
                let target: NSRange
                if m.numberOfRanges > 1 && m.range(at: 1).location != NSNotFound {
                    target = m.range(at: 1)
                } else {
                    target = m.range(at: 0)
                }
                let a = target.location
                let b = target.location + target.length
                if isFieldRule && a > at && isNextField(bytes, a, b) {
                    restartAt = a
                    break
                }
                out.append((a, b))
            }
            if let restart = restartAt {
                at = restart
            } else {
                break
            }
        }
        return out
    }

    private static func findSubslice(_ haystack: [UInt8], from start: Int, needle: [UInt8]) -> Int? {
        guard !needle.isEmpty, start >= 0, start + needle.count <= haystack.count else { return nil }
        let first = needle[0]
        let limit = haystack.count - needle.count
        var i = start
        while i <= limit {
            if haystack[i] == first {
                var match = true
                for k in 1..<needle.count where haystack[i + k] != needle[k] {
                    match = false
                    break
                }
                if match { return i }
            }
            i += 1
        }
        return nil
    }

    private static func findLastSubslice(_ haystack: [UInt8], needle: [UInt8]) -> Int? {
        guard !needle.isEmpty, needle.count <= haystack.count else { return nil }
        var i = haystack.count - needle.count
        while i >= 0 {
            if haystack[i] == needle[0] {
                var match = true
                for k in 1..<needle.count where haystack[i + k] != needle[k] {
                    match = false
                    break
                }
                if match { return i }
            }
            i -= 1
        }
        return nil
    }

    private static func containsAnySubslice(_ haystack: [UInt8], needles: [[UInt8]]) -> Bool {
        for needle in needles where findSubslice(haystack, from: 0, needle: needle) != nil {
            return true
        }
        return false
    }

    private static func hasBoundedBase58Run(_ bytes: [UInt8], minLen: Int, maxLen: Int) -> Bool {
        var i = 0
        while i < bytes.count {
            if b58Index[Int(bytes[i])] >= 0 {
                let start = i
                while i < bytes.count && b58Index[Int(bytes[i])] >= 0 { i += 1 }
                let runLen = i - start
                if runLen >= minLen && runLen <= maxLen {
                    let leftOK = (start == 0) || !isAlnum(bytes[start - 1])
                    let rightOK = (i == bytes.count) || !isAlnum(bytes[i])
                    if leftOK && rightOK { return true }
                }
            } else {
                i += 1
            }
        }
        return false
    }

    private static func hasBoundedBase32Run(_ bytes: [UInt8], exactLen: Int) -> Bool {
        var i = 0
        while i < bytes.count {
            let c = bytes[i]
            let isB32 = (c >= UInt8(ascii: "A") && c <= UInt8(ascii: "Z")) || (c >= UInt8(ascii: "2") && c <= UInt8(ascii: "7"))
            if isB32 {
                let start = i
                while i < bytes.count {
                    let x = bytes[i]
                    if (x >= UInt8(ascii: "A") && x <= UInt8(ascii: "Z")) || (x >= UInt8(ascii: "2") && x <= UInt8(ascii: "7")) {
                        i += 1
                    } else {
                        break
                    }
                }
                if i - start == exactLen && bytes[start] == UInt8(ascii: "S") {
                    let leftOK = (start == 0) || !isAlnum(bytes[start - 1])
                    let rightOK = (i == bytes.count) || !isAlnum(bytes[i])
                    if leftOK && rightOK { return true }
                }
            } else {
                i += 1
            }
        }
        return false
    }

    // MARK: - BIP-0039 English Wordlist (2,048 words, identical to `magpie/internal/redact/bip39english.txt`)

    private static let bip39Words: Set<String> = {
        let raw = """
        abandon ability able about above absent absorb abstract absurd abuse access accident account accuse achieve acid acoustic acquire across act action actor actress actual adapt add addict address adjust admit adult advance advice aerobic affair afford afraid again age agent agree ahead aim air airport aisle alarm album alcohol alert alien all alley allow almost alone alpha already also alter always amateur amazing among amount amused analyst anchor ancient anger angle angry animal ankle announce annual another answer antenna antique anxiety any apart apology appear apple approve april arch arctic area arena argue arm armed armor army around arrange arrest arrive arrow art artefact artist artwork ask aspect assault asset assist assume asthma athlete atom attack attend attitude attract auction audit august aunt author auto autumn average avocado avoid awake aware away awesome awful awkward axis
        baby bachelor bacon badge bag balance balcony ball bamboo banana banner bar barely bargain barrel base basic basket battle beach bean beauty because become beef before begin behave behind believe below belt bench benefit best betray better between beyond bicycle bid bike bind biology bird birth bitter black blade blame blanket blast bleak bless blind blood blossom blouse blue blur blush board boat body boil bomb bone bonus book boost border boring borrow boss bottom bounce box boy bracket brain brand brass brave bread breeze brick bridge brief bright bring brisk broccoli broken bronze broom brother brown brush bubble buddy budget buffalo build bulb bulk bullet bundle bunker burden burger burst bus business busy butter buyer buzz
        cabbage cabin cable cactus cage cake call calm camera camp can canal cancel candy cannon canoe canvas canyon capable capital captain car carbon card cargo carpet carry cart case cash casino castle casual cat catalog catch category cattle caught cause caution cave ceiling celery cement census century cereal certain chair chalk champion change chaos chapter charge chase chat cheap check cheese chef cherry chest chicken chief child chimney choice choose chronic chuckle chunk churn cigar cinnamon circle citizen city civil claim clap clarify claw clay clean clerk clever click client cliff climb clinic clip clock clog close cloth cloud clown club clump cluster clutch coach coast coconut code coffee coil coin collect color column combine come comfort comic common company concert conduct confirm congress connect consider control convince cook cool copper copy coral core corn correct cost cotton couch country couple course cousin cover coyote crack cradle craft cram crane crash crater crawl crazy cream credit creek crew cricket crime crisp critic crop cross crouch crowd crucial cruel cruise crumble crunch crush cry crystal cube culture cup cupboard curious current curtain curve cushion custom cute cycle
        dad damage damp dance danger daring dash daughter dawn day deal debate debris decade december decide decline decorate decrease deer defense define defy degree delay deliver demand demise denial dentist deny depart depend deposit depth deputy derive describe desert design desk despair destroy detail detect develop device devote diagram dial diamond diary dice diesel diet differ digital dignity dilemma dinner dinosaur direct dirt disagree discover disease dish dismiss disorder display distance divert divide divorce dizzy doctor document dog doll dolphin domain donate donkey donor door dose double dove draft dragon drama drastic draw dream dress drift drill drink drip drive drop drum dry duck dumb dune during dust dutch duty dwarf dynamic
        eager eagle early earn earth easily east easy echo ecology economy edge edit educate effort egg eight either elbow elder electric elegant element elephant elevator elite else embark embody embrace emerge emotion employ empower empty enable enact end endless endorse enemy energy enforce engage engine enhance enjoy enlist enough enrich enroll ensure enter entire entry envelope episode equal equip era erase erode erosion error erupt escape essay essence estate eternal ethics evidence evil evoke evolve exact example excess exchange excite exclude excuse execute exercise exhaust exhibit exile exist exit exotic expand expect expire explain expose express extend extra eye eyebrow
        fabric face faculty fade faint faith fall false fame family famous fan fancy fantasy farm fashion fat fatal father fatigue fault favorite feature february federal fee feed feel female fence festival fetch fever few fiber fiction field figure file film filter final find fine finger finish fire firm first fiscal fish fit fitness fix flag flame flash flat flavor flee flight flip float flock floor flower fluid flush fly foam focus fog foil fold follow food foot force forest forget fork fortune forum forward fossil foster found fox fragile frame frequent fresh friend fringe frog front frost frown frozen fruit fuel fun funny furnace fury future
        gadget gain galaxy gallery game gap garage garbage garden garlic garment gas gasp gate gather gauge gaze general genius genre gentle genuine gesture ghost giant gift giggle ginger giraffe girl give glad glance glare glass glide glimpse globe gloom glory glove glow glue goat goddess gold good goose gorilla gospel gossip govern gown grab grace grain grant grape grass gravity great green grid grief grit grocery group grow grunt guard guess guide guilt guitar gun gym
        habit hair half hammer hamster hand happy harbor hard harsh harvest hat have hawk hazard head health heart heavy hedgehog height hello helmet help hen hero hidden high hill hint hip hire history hobby hockey hold hole holiday hollow home honey hood hope horn horror horse hospital host hotel hour hover hub huge human humble humor hundred hungry hunt hurdle hurry hurt husband hybrid
        ice icon idea identify idle ignore ill illegal illness image imitate immense immune impact impose improve impulse inch include income increase index indicate indoor industry infant inflict inform inhale inherit initial inject injury inmate inner innocent input inquiry insane insect inside inspire install intact interest into invest invite involve iron island isolate issue item ivory
        jacket jaguar jar jazz jealous jeans jelly jewel job join joke journey joy judge juice jump jungle junior junk just
        kangaroo keen keep ketchup key kick kid kidney kind kingdom kiss kit kitchen kite kitten kiwi knee knife knock know
        lab label labor ladder lady lake lamp language laptop large later latin laugh laundry lava law lawn lawsuit layer lazy leader leaf learn leave lecture left leg legal legend leisure lemon lend length lens leopard lesson letter level liar liberty library license life lift light like limb limit link lion liquid list little live lizard load loan lobster local lock logic lonely long loop lottery loud lounge love loyal lucky luggage lumber lunar lunch luxury lyrics
        machine mad magic magnet maid mail main major make mammal man manage mandate mango mansion manual maple marble march margin marine market marriage mask mass master match material math matrix matter maximum maze meadow mean measure meat mechanic medal media melody melt member memory mention menu mercy merge merit merry mesh message metal method middle midnight milk million mimic mind minimum minor minute miracle mirror misery miss mistake mix mixed mixture mobile model modify mom moment monitor monkey monster month moon moral more morning mosquito mother motion motor mountain mouse move movie much muffin mule multiply muscle museum mushroom music must mutual myself mystery myth
        naive name napkin narrow nasty nation nature near neck need negative neglect neither nephew nerve nest net network neutral never news next nice night noble noise nominee noodle normal north nose notable note nothing notice novel now nuclear number nurse nut
        oak obey object oblige obscure observe obtain obvious occur ocean october odor off offer office often oil okay old olive olympic omit once one onion online only open opera opinion oppose option orange orbit orchard order ordinary organ orient original orphan ostrich other outdoor outer output outside oval oven over own owner oxygen oyster ozone
        pact paddle page pair palace palm panda panel panic panther paper parade parent park parrot party pass patch path patient patrol pattern pause pave payment peace peanut pear peasant pelican pen penalty pencil people pepper perfect permit person pet phone photo phrase physical piano picnic picture piece pig pigeon pill pilot pink pioneer pipe pistol pitch pizza place planet plastic plate play please pledge pluck plug plunge poem poet point polar pole police pond pony pool popular portion position possible post potato pottery poverty powder power practice praise predict prefer prepare present pretty prevent price pride primary print priority prison private prize problem process produce profit program project promote proof property prosper protect proud provide public pudding pull pulp pulse pumpkin punch pupil puppy purchase purity purpose purse push put puzzle pyramid
        quality quantum quarter question quick quit quiz quote
        rabbit raccoon race rack radar radio rail rain raise rally ramp ranch random range rapid rare rate rather raven raw razor ready real reason rebel rebuild recall receive recipe record recycle reduce reflect reform refuse region regret regular reject relax release relief rely remain remember remind remove render renew rent reopen repair repeat replace report require rescue resemble resist resource response result retire retreat return reunion reveal review reward rhythm rib ribbon rice rich ride ridge rifle right rigid ring riot ripple risk ritual rival river road roast robot robust rocket romance roof rookie room rose rotate rough round route royal rubber rude rug rule run runway rural
        sad saddle sadness safe sail salad salmon salon salt salute same sample sand satisfy satoshi sauce sausage save say scale scan scare scatter scene scheme school science scissors scorpion scout scrap screen script scrub sea search season seat second secret section security seed seek segment select sell seminar senior sense sentence series service session settle setup seven shadow shaft shallow share shed shell sheriff shield shift shine ship shiver shock shoe shoot shop short shoulder shove shrimp shrug shuffle shy sibling sick side siege sight sign silent silk silly silver similar simple since sing siren sister situate six size skate sketch ski skill skin skirt skull slab slam sleep slender slice slide slight slim slogan slot slow slush small smart smile smoke smooth snack snake snap sniff snow soap soccer social sock soda soft solar soldier solid solution solve someone song soon sorry sort soul sound soup source south space spare spatial spawn speak special speed spell spend sphere spice spider spike spin spirit split spoil sponsor spoon sport spot spray spread spring spy square squeeze squirrel stable stadium staff stage stairs stamp stand start state stay steak steel stem step stereo stick still sting stock stomach stone stool story stove strategy street strike strong struggle student stuff stumble style subject submit subway success such sudden suffer sugar suggest suit summer sun sunny sunset super supply supreme sure surface surge surprise surround survey suspect sustain swallow swamp swap swarm swear sweet swift swim swing switch sword symbol symptom syrup system
        table tackle tag tail talent talk tank tape target task taste tattoo taxi teach team tell ten tenant tennis tent term test text thank that theme then theory there they thing this thought three thrive throw thumb thunder ticket tide tiger tilt timber time tiny tip tired tissue title toast tobacco today toddler toe together toilet token tomato tomorrow tone tongue tonight tool tooth top topic topple torch tornado tortoise toss total tourist toward tower town toy track trade traffic tragic train transfer trap trash travel tray treat tree trend trial tribe trick trigger trim trip trophy trouble truck true truly trumpet trust truth try tube tuition tumble tuna tunnel turkey turn turtle twelve twenty twice twin twist two type typical
        ugly umbrella unable unaware uncle uncover under undo unfair unfold unhappy uniform unique unit universe unknown unlock until unusual unveil update upgrade uphold upon upper upset urban urge usage use used useful useless usual utility
        vacant vacuum vague valid valley valve van vanish vapor various vast vault vehicle velvet vendor venture venue verb verify version very vessel veteran viable vibrant vicious victory video view village vintage violin virtual virus visa visit visual vital vivid vocal voice void volcano volume vote voyage
        wage wagon wait walk wall walnut want warfare warm warrior wash wasp waste water wave way wealth weapon wear weasel weather web wedding weekend weird welcome west wet whale what wheat wheel when where whip whisper wide width wife wild will win window wine wing wink winner winter wire wisdom wise wish witness wolf woman wonder wood wool word work world worry worth wrap wreck wrestle wrist write wrong
        yard year yellow you young youth
        zebra zero zone zoo
        """
        return Set(raw.split(whereSeparator: \.isWhitespace).map(String.init))
    }()
}
