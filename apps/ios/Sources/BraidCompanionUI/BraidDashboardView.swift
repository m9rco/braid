import BraidKit
import SwiftUI

/// Native SwiftUI Command Center for iPhone / iPad / macOS.
/// Respects iOS background constraints: acts as live HITL Approval Console,
/// Siri/Shortcuts Voice Dispatcher, and Plugged-In Desk Dock monitor.
@available(iOS 17.0, macOS 14.0, *)
public struct BraidDashboardView: View {
    @State private var daemonURLText: String
    @State private var status: ClusterStatus?
    @State private var approvals: [HitlApproval] = []
    @State private var quickPrompt: String = ""
    @State private var feedbackMessage: String?
    @State private var isLoading = false

    public init(defaultDaemonURL: String = "http://127.0.0.1:7420") {
        _daemonURLText = State(initialValue: defaultDaemonURL)
    }

    public var body: some View {
        NavigationStack {
            List {
                if !pendingApprovals.isEmpty {
                    Section("Pending HITL Approvals") {
                        ForEach(pendingApprovals) { item in
                            VStack(alignment: .leading, spacing: 8) {
                                HStack {
                                    Text(item.title).font(.headline)
                                    Spacer()
                                    Text(item.riskLevel.uppercased())
                                        .font(.caption2.bold())
                                        .padding(.horizontal, 8)
                                        .padding(.vertical, 3)
                                        .background(Color.red.opacity(0.2))
                                        .foregroundStyle(.red)
                                        .clipShape(Capsule())
                                }
                                Text(item.summary).font(.subheadline).foregroundStyle(.secondary)
                                if let diff = item.diffPreview, !diff.isEmpty {
                                    Text(diff)
                                        .font(.system(.caption, design: .monospaced))
                                        .lineLimit(5)
                                        .padding(8)
                                        .background(Color.secondary.opacity(0.12))
                                        .clipShape(RoundedRectangle(cornerRadius: 8))
                                }
                                HStack {
                                    Button("Approve") {
                                        Task { await decide(item.approvalId, .approved) }
                                    }
                                    .buttonStyle(.borderedProminent)
                                    .tint(.green)

                                    Button("Reject", role: .destructive) {
                                        Task { await decide(item.approvalId, .rejected) }
                                    }
                                    .buttonStyle(.bordered)
                                }
                            }
                            .padding(.vertical, 4)
                        }
                    }
                }

                Section("Mesh Nodes (LAN / WAN / Relay)") {
                    if let nodes = status?.nodes, !nodes.isEmpty {
                        ForEach(nodes) { entry in
                            nodeRow(entry)
                        }
                    } else {
                        Text(isLoading ? "Refreshing mesh..." : "Not connected to braidd")
                            .foregroundStyle(.secondary)
                    }
                }

                Section("Quick Voice / Agent Dispatch") {
                    TextField("Ask your idle Mac / Windows GPU...", text: $quickPrompt)
                    Button("Dispatch to Optimal Idle Node") {
                        Task { await dispatchQuickPrompt() }
                    }
                    .disabled(quickPrompt.trimmingCharacters(in: .whitespaces).isEmpty)
                    if let msg = feedbackMessage {
                        Text(msg).font(.caption).foregroundStyle(.secondary)
                    }
                }

                Section("Gateway Endpoint") {
                    TextField("http://home-mac.local:7420", text: $daemonURLText)
                    Button("Reconnect & Refresh") {
                        Task { await refresh() }
                    }
                }
            }
            .navigationTitle("Braid Mesh")
            .toolbar {
                ToolbarItem(placement: .automatic) {
                    Button("Refresh") { Task { await refresh() } }
                }
            }
            .task { await refresh() }
        }
    }

    private var pendingApprovals: [HitlApproval] {
        approvals.filter { $0.decision == .pending }
    }

    @ViewBuilder
    private func nodeRow(_ entry: NodeStatusEntry) -> some View {
        let t = entry.telemetry
        VStack(alignment: .leading, spacing: 6) {
            HStack {
                Text(t.displayName).font(.headline)
                if entry.isLocal {
                    Text("LOCAL").font(.caption2.bold()).foregroundStyle(.cyan)
                }
                Spacer()
                Text("\(entry.link.pathType) · \(entry.link.rttMs)ms")
                    .font(.caption.monospaced())
                    .padding(.horizontal, 8)
                    .padding(.vertical, 2)
                    .background(linkColor(entry.link.pathType).opacity(0.18))
                    .foregroundStyle(linkColor(entry.link.pathType))
                    .clipShape(Capsule())
            }
            Text("\(t.platform)/\(t.arch) · zone:\(t.zone) · idle:\(t.userIdleSecs)s · slots:\(t.activeTasks)/\(t.maxSlots)")
                .font(.caption)
                .foregroundStyle(.secondary)
            HStack(spacing: 12) {
                Label(String(format: "CPU %.0f%%", t.cpuUsagePct), systemImage: "cpu")
                Label(
                    String(format: "RAM %.1fGB free", Double(t.availableRamMb) / 1024.0),
                    systemImage: "memorychip"
                )
            }
            .font(.caption)
            if let gpu = t.gpus.first {
                Text("GPU: \(gpu.backend.uppercased()) \(gpu.freeVramMb / 1024)/\(gpu.totalVramMb / 1024) GB")
                    .font(.caption2)
                    .foregroundStyle(.secondary)
            }
        }
        .padding(.vertical, 2)
    }

    private func linkColor(_ pathType: String) -> Color {
        switch pathType {
        case "lan_direct": return .green
        case "wan_direct": return .blue
        default: return .orange
        }
    }

    private func makeClient() -> BraidClient? {
        guard let url = URL(string: daemonURLText) else { return nil }
        return BraidClient(baseURL: url)
    }

    private func refresh() async {
        guard let client = makeClient() else { return }
        isLoading = true
        defer { isLoading = false }
        do {
            async let st = client.fetchStatus()
            async let ap = client.fetchApprovals()
            status = try await st
            approvals = try await ap
            feedbackMessage = nil
        } catch {
            feedbackMessage = error.localizedDescription
        }
    }

    private func decide(_ id: String, _ decision: HitlDecision) async {
        guard let client = makeClient() else { return }
        try? await client.decideApproval(id: id, decision: decision)
        await refresh()
    }

    private func dispatchQuickPrompt() async {
        guard let client = makeClient() else { return }
        let prompt = quickPrompt
        quickPrompt = ""
        do {
            feedbackMessage = try await client.dispatchPrompt(prompt: prompt)
        } catch {
            feedbackMessage = error.localizedDescription
        }
    }
}
