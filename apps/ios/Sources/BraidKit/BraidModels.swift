import Foundation

public enum PolitenessMode: String, Codable, Sendable, CaseIterable {
    case auto
    case harvest
    case dnd
}

public enum HitlDecision: String, Codable, Sendable {
    case pending
    case approved
    case rejected
    case expired
}

public struct GpuInfo: Codable, Sendable, Hashable {
    public let name: String
    public let backend: String
    public let totalVramMb: UInt64
    public let freeVramMb: UInt64
    public let utilizationPct: Double
    public let unifiedMemory: Bool

    enum CodingKeys: String, CodingKey {
        case name, backend
        case totalVramMb = "total_vram_mb"
        case freeVramMb = "free_vram_mb"
        case utilizationPct = "utilization_pct"
        case unifiedMemory = "unified_memory"
    }
}

public struct WarmModelInfo: Codable, Sendable, Hashable {
    public let name: String
    public let backend: String
    public let loadedInMemory: Bool

    enum CodingKeys: String, CodingKey {
        case name, backend
        case loadedInMemory = "loaded_in_memory"
    }
}

public struct NodeTelemetry: Codable, Sendable, Hashable {
    public let nodeId: String
    public let displayName: String
    public let platform: String
    public let arch: String
    public let zone: String
    public let trustTier: String
    public let politenessMode: PolitenessMode
    public let cpuCores: UInt32
    public let cpuUsagePct: Double
    public let totalRamMb: UInt64
    public let availableRamMb: UInt64
    public let gpus: [GpuInfo]
    public let userIdleSecs: UInt64
    public let activeTasks: UInt32
    public let maxSlots: UInt32
    public let warmModels: [WarmModelInfo]

    enum CodingKeys: String, CodingKey {
        case platform, arch, zone, gpus
        case nodeId = "node_id"
        case displayName = "display_name"
        case trustTier = "trust_tier"
        case politenessMode = "politeness_mode"
        case cpuCores = "cpu_cores"
        case cpuUsagePct = "cpu_usage_pct"
        case totalRamMb = "total_ram_mb"
        case availableRamMb = "available_ram_mb"
        case userIdleSecs = "user_idle_secs"
        case activeTasks = "active_tasks"
        case maxSlots = "max_slots"
        case warmModels = "warm_models"
    }
}

public struct LinkQuality: Codable, Sendable, Hashable {
    public let pathType: String
    public let rttMs: UInt32
    public let estMbps: Double
    public let metered: Bool

    enum CodingKeys: String, CodingKey {
        case metered
        case pathType = "path_type"
        case rttMs = "rtt_ms"
        case estMbps = "est_mbps"
    }
}

public struct NodeStatusEntry: Codable, Sendable, Identifiable, Hashable {
    public var id: String { telemetry.nodeId }
    public let telemetry: NodeTelemetry
    public let link: LinkQuality
    public let isLocal: Bool
    public let online: Bool

    enum CodingKeys: String, CodingKey {
        case telemetry, link, online
        case isLocal = "is_local"
    }
}

public struct ClusterStatus: Codable, Sendable {
    public let localNodeId: String
    public let displayName: String
    public let zone: String
    public let politenessMode: PolitenessMode
    public let nodes: [NodeStatusEntry]
    public let activeTasks: Int
    public let queuedTasks: Int
    public let pendingApprovals: Int
    public let isLeader: Bool

    enum CodingKeys: String, CodingKey {
        case zone, nodes
        case localNodeId = "local_node_id"
        case displayName = "display_name"
        case politenessMode = "politeness_mode"
        case activeTasks = "active_tasks"
        case queuedTasks = "queued_tasks"
        case pendingApprovals = "pending_approvals"
        case isLeader = "is_leader"
    }
}

public struct HitlApproval: Codable, Sendable, Identifiable {
    public var id: String { approvalId }
    public let approvalId: String
    public let taskId: String?
    public let title: String
    public let summary: String
    public let diffPreview: String?
    public let riskLevel: String
    public let decision: HitlDecision

    enum CodingKeys: String, CodingKey {
        case title, summary, decision
        case approvalId = "approval_id"
        case taskId = "task_id"
        case diffPreview = "diff_preview"
        case riskLevel = "risk_level"
    }
}

public struct PairingTicket: Codable, Sendable {
    public let issuerNodeId: String
    public let issuerName: String
    public let issuerPubkeyHex: String
    public let issuerX25519Hex: String
    public let zone: String
    public let endpoints: [String]
    public let relayUrl: String?
    public let defaultTrustTier: String
    public let signatureHex: String

    enum CodingKeys: String, CodingKey {
        case zone, endpoints
        case issuerNodeId = "issuer_node_id"
        case issuerName = "issuer_name"
        case issuerPubkeyHex = "issuer_pubkey_hex"
        case issuerX25519Hex = "issuer_x25519_hex"
        case relayUrl = "relay_url"
        case defaultTrustTier = "default_trust_tier"
        case signatureHex = "signature_hex"
    }
}
