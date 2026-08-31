import Foundation
import Testing

#if MCPServer

private struct Phase2CommandResult {
    let status: Int32
    let stdout: String
    let stderr: String
}

private struct Phase2Provisioning {
    let publicKey: URL
    let podAClaim: URL
    let podBClaim: URL
}

private enum Phase2AcceptanceError: Error, CustomStringConvertible {
    case commandFailed([String], Phase2CommandResult)
    case malformedResponse(String)

    var description: String {
        switch self {
        case .commandFailed(let arguments, let result):
            return "wax-cli \(arguments.joined(separator: " ")) failed with \(result.status): \(result.stderr)"
        case .malformedResponse(let message):
            return message
        }
    }
}

private func phase2PackageRoot() -> URL {
    URL(fileURLWithPath: #filePath)
        .deletingLastPathComponent()
        .deletingLastPathComponent()
        .deletingLastPathComponent()
}

private func phase2CLIURL() throws -> URL {
    let mcp = try MCPServerProcessHarness.waxMCPBinaryURLForTests(packageRoot: phase2PackageRoot())
    let candidates = [
        mcp.deletingLastPathComponent().appendingPathComponent("wax-cli"),
        phase2PackageRoot().appendingPathComponent(".build/debug/wax-cli"),
        phase2PackageRoot().appendingPathComponent(".build/arm64-apple-macosx/debug/wax-cli"),
    ]
    return try #require(candidates.first { FileManager.default.isExecutableFile(atPath: $0.path) })
}

private func phase2RunCLI(_ arguments: [String]) throws -> Phase2CommandResult {
    let process = Process()
    process.executableURL = try phase2CLIURL()
    process.arguments = arguments
    let stdout = Pipe()
    let stderr = Pipe()
    process.standardOutput = stdout
    process.standardError = stderr
    try process.run()
    process.waitUntilExit()
    return Phase2CommandResult(
        status: process.terminationStatus,
        stdout: String(decoding: stdout.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self),
        stderr: String(decoding: stderr.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self)
    )
}

private func phase2RequireCLI(_ arguments: [String]) throws {
    let result = try phase2RunCLI(arguments)
    guard result.status == 0 else {
        throw Phase2AcceptanceError.commandFailed(arguments, result)
    }
}

private func phase2Provision(in root: URL) throws -> Phase2Provisioning {
    let privateKey = root.appendingPathComponent("issuer.private")
    let publicKey = root.appendingPathComponent("issuer.public")
    let podAClaim = root.appendingPathComponent("pod-a.identity.json")
    let podBClaim = root.appendingPathComponent("pod-b.identity.json")
    try phase2RequireCLI([
        "store-identity", "keygen",
        "--private-key-out", privateKey.path,
        "--public-key-out", publicKey.path,
    ])
    try phase2RequireCLI([
        "store-identity", "issue",
        "--pod-id", "pod-a",
        "--private-key-file", privateKey.path,
        "--output", podAClaim.path,
    ])
    try phase2RequireCLI([
        "store-identity", "issue",
        "--pod-id", "pod-b",
        "--private-key-file", privateKey.path,
        "--output", podBClaim.path,
    ])
    for url in [privateKey, publicKey, podAClaim, podBClaim] {
        let attributes = try FileManager.default.attributesOfItem(atPath: url.path)
        let mode = (attributes[.posixPermissions] as? NSNumber)?.intValue ?? 0
        guard mode & 0o777 == 0o600 else {
            throw Phase2AcceptanceError.malformedResponse(
                "identity provisioning file was not mode 0600: \(url.path) mode=\(String(mode, radix: 8))"
            )
        }
    }
    return Phase2Provisioning(publicKey: publicKey, podAClaim: podAClaim, podBClaim: podBClaim)
}

private func phase2PodHarness(
    store: URL,
    podID: String,
    claim: URL,
    publicKey: URL
) throws -> MCPServerProcessHarness {
    try MCPServerProcessHarness(
        storeURL: store,
        extraArguments: [
            "--access-role", "pod-lead",
            "--bound-project", "SyntheticWaxLab",
            "--bound-pod-id", podID,
            "--store-identity-claim-file", claim.path,
            "--store-identity-public-key-file", publicKey.path,
        ]
    )
}

private func phase2ToolPayload(_ line: String) throws -> [String: Any] {
    guard let data = line.data(using: .utf8),
          let envelope = try JSONSerialization.jsonObject(with: data) as? [String: Any],
          let result = envelope["result"] as? [String: Any],
          let content = result["content"] as? [[String: Any]],
          let text = content.first(where: { $0["type"] as? String == "text" })?["text"] as? String,
          let textData = text.data(using: .utf8),
          let payload = try JSONSerialization.jsonObject(with: textData) as? [String: Any]
    else {
        throw Phase2AcceptanceError.malformedResponse("MCP response did not contain a JSON tool payload: \(line)")
    }
    return payload
}

private func phase2Close(_ harness: MCPServerProcessHarness) async {
    try? harness.closeInput()
    _ = try? await harness.waitForExit(timeout: 10)
    harness.terminateIfNeeded()
}

@Suite("claude-mux Phase 2 authenticated store identity", .serialized)
struct Phase2StoreIdentityAcceptanceTests {
    @Test(.timeLimit(.minutes(1)))
    func validPodStoreLabelsResponsesAndRecallResults() async throws {
        let root = FileManager.default.temporaryDirectory
            .appendingPathComponent("wax-phase2-provenance-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }
        let provisioning = try phase2Provision(in: root)
        let store = root.appendingPathComponent("pod-a.wax")
        let harness = try phase2PodHarness(
            store: store,
            podID: "pod-a",
            claim: provisioning.podAClaim,
            publicKey: provisioning.publicKey
        )
        try harness.start()
        defer { harness.terminateIfNeeded() }
        _ = try await harness.bootstrap(clientName: "phase2-provenance")

        let marker = "PHASE2_PROVENANCE_\(UUID().uuidString)"
        _ = try await harness.callTool(
            id: 2,
            name: "remember",
            arguments: ["content": marker, "scope": "durable"],
            timeout: 20
        )
        let recall = try await harness.callTool(
            id: 3,
            name: "recall",
            arguments: ["query": marker, "scope": "project"],
            timeout: 20
        )
        let payload = try phase2ToolPayload(recall)
        let provenance = try #require(payload["provenance"] as? [String: Any])
        #expect(provenance["pod_id"] as? String == "pod-a")
        #expect(UUID(uuidString: try #require(provenance["store_id"] as? String)) != nil)
        #expect(provenance["scope_verified"] as? Bool == true)
        #expect(!(provenance["issuer_key_id"] as? String ?? "").isEmpty)

        let results = try #require(payload["results"] as? [[String: Any]])
        let remembered = try #require(results.first { ($0["text"] as? String)?.contains(marker) == true })
        let resultProvenance = try #require(remembered["provenance"] as? [String: Any])
        #expect(resultProvenance["pod_id"] as? String == "pod-a")
        #expect(resultProvenance["store_id"] as? String == provenance["store_id"] as? String)
        #expect(resultProvenance["scope_verified"] as? Bool == true)

        await phase2Close(harness)
    }

    @Test(.timeLimit(.minutes(1)))
    func foreignPodStoreIsRejectedBeforeMemoryContent() async throws {
        let root = FileManager.default.temporaryDirectory
            .appendingPathComponent("wax-phase2-foreign-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }
        let provisioning = try phase2Provision(in: root)
        let store = root.appendingPathComponent("foreign.wax")
        let podB = try phase2PodHarness(
            store: store,
            podID: "pod-b",
            claim: provisioning.podBClaim,
            publicKey: provisioning.publicKey
        )
        try podB.start()
        _ = try await podB.bootstrap(clientName: "phase2-pod-b")
        let marker = "POD_B_MUST_NOT_DISCLOSE_\(UUID().uuidString)"
        _ = try await podB.callTool(
            id: 2,
            name: "remember",
            arguments: ["content": marker, "scope": "durable"],
            timeout: 20
        )
        await phase2Close(podB)

        let podA = try phase2PodHarness(
            store: store,
            podID: "pod-a",
            claim: provisioning.podAClaim,
            publicKey: provisioning.publicKey
        )
        try podA.start()
        defer { podA.terminateIfNeeded() }
        do {
            _ = try await podA.bootstrap(clientName: "phase2-pod-a", initializeTimeout: 15)
            Issue.record("Pod A unexpectedly initialized against Pod B's store")
        } catch {
            let message = error.localizedDescription
            #expect(message.contains("foreign_store_scope"))
            #expect(message.contains("expected=pod-a"))
            #expect(message.contains("observed=pod-b"))
            #expect(!message.contains(marker))
        }
    }

    @Test(.timeLimit(.minutes(1)))
    func tamperedProvisioningClaimIsRejected() async throws {
        let root = FileManager.default.temporaryDirectory
            .appendingPathComponent("wax-phase2-tamper-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }
        let provisioning = try phase2Provision(in: root)
        var claim = try String(contentsOf: provisioning.podAClaim, encoding: .utf8)
        claim = claim.replacingOccurrences(of: "pod-a", with: "pod-z")
        try Data(claim.utf8).write(to: provisioning.podAClaim, options: .atomic)

        let harness = try phase2PodHarness(
            store: root.appendingPathComponent("tampered.wax"),
            podID: "pod-a",
            claim: provisioning.podAClaim,
            publicKey: provisioning.publicKey
        )
        try harness.start()
        defer { harness.terminateIfNeeded() }
        do {
            _ = try await harness.bootstrap(clientName: "phase2-tampered", initializeTimeout: 15)
            Issue.record("tampered identity claim unexpectedly initialized")
        } catch {
            #expect(error.localizedDescription.contains("store_identity_untrusted"))
        }
    }

    @Test(.timeLimit(.minutes(1)))
    func unlabeledNonEmptyStoreCannotBeSilentlyAdopted() async throws {
        let root = FileManager.default.temporaryDirectory
            .appendingPathComponent("wax-phase2-adoption-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }
        let store = root.appendingPathComponent("legacy.wax")
        let legacy = try MCPServerProcessHarness(storeURL: store)
        try legacy.start()
        _ = try await legacy.bootstrap(clientName: "phase2-legacy")
        let marker = "UNLABELLED_CONTENT_\(UUID().uuidString)"
        _ = try await legacy.callTool(
            id: 2,
            name: "remember",
            arguments: ["content": marker, "scope": "durable", "project": "SyntheticWaxLab"],
            timeout: 20
        )
        await phase2Close(legacy)

        let provisioning = try phase2Provision(in: root)
        let restricted = try phase2PodHarness(
            store: store,
            podID: "pod-a",
            claim: provisioning.podAClaim,
            publicKey: provisioning.publicKey
        )
        try restricted.start()
        defer { restricted.terminateIfNeeded() }
        do {
            _ = try await restricted.bootstrap(clientName: "phase2-adoption-denied", initializeTimeout: 15)
            Issue.record("non-empty unlabeled store was silently adopted")
        } catch {
            let message = error.localizedDescription
            #expect(message.contains("unlabelled_nonempty_store"))
            #expect(!message.contains(marker))
        }
    }
}

#endif
