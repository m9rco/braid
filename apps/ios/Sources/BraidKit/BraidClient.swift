import CryptoKit
import Foundation

public enum BraidClientError: Error, LocalizedError {
    case invalidBaseURL
    case invalidPairingURI
    case httpError(Int, String)

    public var errorDescription: String? {
        switch self {
        case .invalidBaseURL: return "Invalid Braid daemon base URL"
        case .invalidPairingURI: return "Invalid braid://pair/... QR URI"
        case .httpError(let code, let body): return "HTTP \(code): \(body)"
        }
    }
}

/// Zero-FFI Apple CryptoKit identity for iOS Edge Console & HITL signed approvals.
public struct BraidMobileIdentity: Sendable {
    public let ed25519PublicHex: String
    public let x25519PublicHex: String

    public static func generate() -> BraidMobileIdentity {
        let signKey = Curve25519.Signing.PrivateKey()
        let agreeKey = Curve25519.KeyAgreement.PrivateKey()
        return BraidMobileIdentity(
            ed25519PublicHex: signKey.publicKey.rawRepresentation.map { String(format: "%02x", $0) }.joined(),
            x25519PublicHex: agreeKey.publicKey.rawRepresentation.map { String(format: "%02x", $0) }.joined()
        )
    }

    public static func parsePairingURI(_ uri: String) throws -> PairingTicket {
        let trimmed = uri.trimmingCharacters(in: .whitespacesAndNewlines)
        guard trimmed.hasPrefix("braid://pair/") else {
            throw BraidClientError.invalidPairingURI
        }
        var b64 = String(trimmed.dropFirst("braid://pair/".count))
            .replacingOccurrences(of: "-", with: "+")
            .replacingOccurrences(of: "_", with: "/")
        let rem = b64.count % 4
        if rem != 0 {
            b64.append(String(repeating: "=", count: 4 - rem))
        }
        guard let data = Data(base64Encoded: b64) else {
            throw BraidClientError.invalidPairingURI
        }
        return try JSONDecoder().decode(PairingTicket.self, from: data)
    }
}

/// Async Swift client for communicating with a Braid mesh node over LAN Wi-Fi or WAN/Tailscale.
public actor BraidClient {
    public private(set) var baseURL: URL
    private let session: URLSession

    public init(baseURL: URL, session: URLSession = .shared) {
        self.baseURL = baseURL
        self.session = session
    }

    public func updateBaseURL(_ url: URL) {
        self.baseURL = url
    }

    public func fetchStatus() async throws -> ClusterStatus {
        let data = try await get(path: "/api/v1/status")
        return try JSONDecoder().decode(ClusterStatus.self, from: data)
    }

    public func fetchApprovals() async throws -> [HitlApproval] {
        struct Wrapper: Codable { let approvals: [HitlApproval] }
        let data = try await get(path: "/api/v1/approvals")
        return try JSONDecoder().decode(Wrapper.self, from: data).approvals
    }

    public func decideApproval(id: String, decision: HitlDecision, comment: String? = nil) async throws {
        struct Req: Codable {
            let decision: HitlDecision
            let comment: String?
        }
        _ = try await post(path: "/api/v1/approvals/\(id)/decide", body: Req(decision: decision, comment: comment))
    }

    public func setPolitenessMode(_ mode: PolitenessMode) async throws {
        struct Req: Codable { let mode: PolitenessMode }
        _ = try await post(path: "/api/v1/mode", body: Req(mode: mode))
    }

    public func wakeNode(target: String) async throws -> String {
        let data = try await postEmpty(path: "/api/v1/wake/\(target)")
        return String(data: data, encoding: .utf8) ?? "ok"
    }

    /// Dispatches a voice/text prompt or command via Braid's iOS Shortcuts endpoint.
    public func dispatchPrompt(
        prompt: String,
        adapter: String = "claude",
        zone: String? = nil
    ) async throws -> String {
        struct Req: Codable {
            let prompt: String
            let adapter: String
            let zone: String?
        }
        let data = try await post(
            path: "/api/v1/shortcuts/run",
            body: Req(prompt: prompt, adapter: adapter, zone: zone)
        )
        return String(data: data, encoding: .utf8) ?? "ok"
    }

    private func get(path: String) async throws -> Data {
        let url = baseURL.appendingPathComponent(path)
        let (data, resp) = try await session.data(from: url)
        try validateHTTP(resp, data: data)
        return data
    }

    private func post<T: Encodable>(path: String, body: T) async throws -> Data {
        let url = baseURL.appendingPathComponent(path)
        var req = URLRequest(url: url)
        req.httpMethod = "POST"
        req.setValue("application/json", forHTTPHeaderField: "Content-Type")
        req.httpBody = try JSONEncoder().encode(body)
        let (data, resp) = try await session.data(for: req)
        try validateHTTP(resp, data: data)
        return data
    }

    private func postEmpty(path: String) async throws -> Data {
        let url = baseURL.appendingPathComponent(path)
        var req = URLRequest(url: url)
        req.httpMethod = "POST"
        let (data, resp) = try await session.data(for: req)
        try validateHTTP(resp, data: data)
        return data
    }

    private func validateHTTP(_ response: URLResponse, data: Data) throws {
        if let http = response as? HTTPURLResponse, !(200..<300).contains(http.statusCode) {
            throw BraidClientError.httpError(
                http.statusCode,
                String(data: data, encoding: .utf8) ?? ""
            )
        }
    }
}
