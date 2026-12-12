#if canImport(AppIntents)
import AppIntents
import Foundation

/// Native Siri & iPhone Action Button Intent to dispatch a coding/research agent across your Braid mesh.
@available(iOS 17.0, macOS 14.0, *)
public struct DispatchBraidAgentIntent: AppIntent {
    public static let title: LocalizedStringResource = "Dispatch Braid Agent Task"
    public static let description = IntentDescription(
        "Send a voice or text task to the optimal idle Mac or Windows GPU in your Braid mesh."
    )

    @Parameter(title: "Daemon URL", default: "http://braid.local:7420")
    public var daemonURL: String

    @Parameter(title: "Agent Adapter", default: "claude")
    public var adapter: String

    @Parameter(title: "Prompt")
    public var prompt: String

    @Parameter(title: "Preferred Zone")
    public var zone: String?

    public init() {}

    public func perform() async throws -> some IntentResult & ReturnsValue<String> {
        guard let url = URL(string: daemonURL) else {
            throw BraidClientError.invalidBaseURL
        }
        let client = BraidClient(baseURL: url)
        let reply = try await client.dispatchPrompt(prompt: prompt, adapter: adapter, zone: zone)
        return .result(value: reply)
    }
}

/// Native Siri / Shortcuts Intent to wake a sleeping Home Windows GPU node via cross-zone Wake-on-LAN.
@available(iOS 17.0, macOS 14.0, *)
public struct WakeBraidNodeIntent: AppIntent {
    public static let title: LocalizedStringResource = "Wake Braid Compute Node"
    public static let description = IntentDescription(
        "Trigger local or cross-zone Wake-on-LAN to wake a sleeping desktop/GPU node."
    )

    @Parameter(title: "Daemon URL", default: "http://braid.local:7420")
    public var daemonURL: String

    @Parameter(title: "Target Node Name", default: "home-win")
    public var targetNode: String

    public init() {}

    public func perform() async throws -> some IntentResult & ReturnsValue<String> {
        guard let url = URL(string: daemonURL) else {
            throw BraidClientError.invalidBaseURL
        }
        let client = BraidClient(baseURL: url)
        let reply = try await client.wakeNode(target: targetNode)
        return .result(value: reply)
    }
}
#endif
