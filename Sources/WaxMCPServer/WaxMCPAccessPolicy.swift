#if MCPServer
import Foundation

enum WaxMCPAccessRole: String, Sendable {
    case unrestricted
    case podLead = "pod-lead"
    case delegate
}

/// Server-owned authority inputs for the MCP surface. These values are never
/// inferred from tool arguments: callers may narrow them, but cannot widen or
/// replace them.
struct WaxMCPAccessPolicy: Sendable, Equatable {
    var role: WaxMCPAccessRole
    var boundProject: String?
    var boundRepo: String?
    var boundSessionID: UUID?
    var allowGlobalRecall: Bool

    static let unrestricted = WaxMCPAccessPolicy(
        role: .unrestricted,
        boundProject: nil,
        boundRepo: nil,
        boundSessionID: nil,
        allowGlobalRecall: true
    )

    static func podLead(
        project: String,
        repo: String? = nil,
        sessionID: UUID? = nil,
        allowGlobalRecall: Bool = false
    ) -> WaxMCPAccessPolicy {
        WaxMCPAccessPolicy(
            role: .podLead,
            boundProject: project,
            boundRepo: repo,
            boundSessionID: sessionID,
            allowGlobalRecall: allowGlobalRecall
        )
    }

    static func delegate(
        project: String,
        repo: String? = nil,
        sessionID: UUID? = nil
    ) -> WaxMCPAccessPolicy {
        WaxMCPAccessPolicy(
            role: .delegate,
            boundProject: project,
            boundRepo: repo,
            boundSessionID: sessionID,
            allowGlobalRecall: false
        )
    }

    func allows(canonicalToolName name: String) -> Bool {
        switch role {
        case .unrestricted:
            return true
        case .podLead:
            return Self.podLeadTools.contains(name)
        case .delegate:
            return Self.delegateTools.contains(name)
        }
    }

    private static let delegateTools: Set<String> = [
        "recall",
        "handoff_latest",
        "stats",
    ]

    /// Project/session-scoped lead surface. Raw unscoped reads, filesystem
    /// projection/migration, and control commands stay unavailable because
    /// they cannot be safely narrowed by the immutable binding.
    private static let podLeadTools: Set<String> = [
        "remember",
        "recall",
        "session_synthesize",
        "memory_promote",
        "promote",
        "knowledge_capture",
        "corpus_search",
        "stats",
        "session_start",
        "session_resume",
        "session_end",
        "session_close",
        "session_open",
        "handoff",
        "handoff_latest",
        "entity_upsert",
        "fact_assert",
        "fact_retract",
    ]
}
#endif
