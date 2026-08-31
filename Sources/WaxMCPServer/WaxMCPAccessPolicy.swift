#if MCPServer
import Foundation

enum WaxMCPAccessRole: String, Sendable {
    case unrestricted
    case podLead = "pod-lead"
    case delegate
}

/// Server-owned authority inputs for the MCP surface.
///
/// The fail-first commit deliberately only carries the typed boundary. Policy
/// enforcement is implemented after the eight acceptance tests have been
/// captured red against this exact shape.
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
}
#endif
