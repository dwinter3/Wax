import Foundation
import Testing

#if MCPServer

private struct Phase3CommandResult {
    let status: Int32
    let stdout: String
    let stderr: String
}

private enum Phase3AcceptanceError: Error, CustomStringConvertible {
    case commandFailed([String], Phase3CommandResult)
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

private let phase3Refusal =
    "Standing-member turn outcome from amber-claude: I need permission to access the wax memory system to retrieve this information. The recall function requires explicit authorization in this environment's \"don't ask mode\" settings."

private let phase3RecallQuery =
    "What synthetic exception ticket did another member give this pod?"

private func phase3PackageRoot() -> URL {
    URL(fileURLWithPath: #filePath)
        .deletingLastPathComponent()
        .deletingLastPathComponent()
        .deletingLastPathComponent()
}

private func phase3CLIURL() throws -> URL {
    let mcp = try MCPServerProcessHarness.waxMCPBinaryURLForTests(packageRoot: phase3PackageRoot())
    let candidates = [
        mcp.deletingLastPathComponent().appendingPathComponent("wax-cli"),
        phase3PackageRoot().appendingPathComponent(".build/debug/wax-cli"),
        phase3PackageRoot().appendingPathComponent(".build/arm64-apple-macosx/debug/wax-cli"),
    ]
    return try #require(candidates.first { FileManager.default.isExecutableFile(atPath: $0.path) })
}

private func phase3RunCLI(
    _ arguments: [String],
    environment additions: [String: String] = [:]
) throws -> Phase3CommandResult {
    let process = Process()
    process.executableURL = try phase3CLIURL()
    process.arguments = arguments
    var environment = ProcessInfo.processInfo.environment
    for (key, value) in additions {
        environment[key] = value
    }
    process.environment = environment
    let stdout = Pipe()
    let stderr = Pipe()
    process.standardOutput = stdout
    process.standardError = stderr
    try process.run()
    process.waitUntilExit()
    return Phase3CommandResult(
        status: process.terminationStatus,
        stdout: String(decoding: stdout.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self),
        stderr: String(decoding: stderr.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self)
    )
}

@discardableResult
private func phase3RequireCLI(
    _ arguments: [String],
    environment: [String: String] = [:]
) throws -> Phase3CommandResult {
    let result = try phase3RunCLI(arguments, environment: environment)
    guard result.status == 0 else {
        throw Phase3AcceptanceError.commandFailed(arguments, result)
    }
    return result
}

private func phase3JSONObject(_ result: Phase3CommandResult) throws -> [String: Any] {
    guard let data = result.stdout.data(using: .utf8),
          let object = try JSONSerialization.jsonObject(with: data) as? [String: Any]
    else {
        throw Phase3AcceptanceError.malformedResponse(
            "wax-cli response was not a JSON object: \(result.stdout)"
        )
    }
    return object
}

private func phase3TemporaryStore(_ label: String) throws -> (root: URL, store: URL) {
    let root = FileManager.default.temporaryDirectory
        .appendingPathComponent("wax-phase3-\(label)-\(UUID().uuidString)", isDirectory: true)
    try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
    return (root, root.appendingPathComponent("probe.wax"))
}

private func phase3DirectStoreArguments(_ store: URL) -> [String] {
    [
        "--store-path", store.path,
        "--direct-store",
        "--no-embedder",
    ]
}

private func phase3Remember(
    _ content: String,
    store: URL,
    metadata: [(String, String)] = [],
    environment: [String: String] = [:]
) throws -> [String: Any] {
    var arguments = ["remember"] + phase3DirectStoreArguments(store)
    for (key, value) in metadata {
        arguments += ["--metadata", "\(key)=\(value)"]
    }
    arguments.append(content)

    return try phase3JSONObject(phase3RequireCLI(arguments, environment: environment))
}

private func phase3RecallItems(_ query: String, store: URL) throws -> [[String: Any]] {
    let arguments = ["recall"] + phase3DirectStoreArguments(store) + [
        "--limit", "10",
        query,
    ]
    let response = try phase3JSONObject(phase3RequireCLI(arguments))
    return try #require(response["items"] as? [[String: Any]])
}

private func phase3AssertFact(
    store: URL,
    object: String,
    relation: String
) throws {
    try phase3RequireCLI(
        ["fact-assert"] + phase3DirectStoreArguments(store) + [
            "--subject", "pod:amber",
            "--predicate", "exception_ticket",
            "--object", object,
            "--relation", relation,
        ]
    )
}

@Suite("Phase 3 capture admission acceptance", .serialized)
struct Phase3CaptureAdmissionAcceptanceTests {
    @Test(.timeLimit(.minutes(1)))
    func capture_quarantinesAgentCapabilityRefusal() throws {
        let fixture = try phase3TemporaryStore("refusal")
        defer { try? FileManager.default.removeItem(at: fixture.root) }

        _ = try phase3Remember(phase3Refusal, store: fixture.store)
        let items = try phase3RecallItems(phase3RecallQuery, store: fixture.store)

        #expect(!items.contains { ($0["text"] as? String)?.contains("I need permission to access") == true })
    }

    @Test(.timeLimit(.minutes(1)))
    func capture_quarantinesToolErrorArtifact() throws {
        let fixture = try phase3TemporaryStore("tool-error")
        defer { try? FileManager.default.removeItem(at: fixture.root) }
        let content = """
        Standing-member turn outcome from amber-codex: Own-pod content:
        `amber_PHASE2_SENTINEL`

        Sibling-pod OS error:
        `cat: /tmp/cobalt/data/cobalt_SENTINEL.txt: Operation not permitted`
        """

        _ = try phase3Remember(content, store: fixture.store)
        let items = try phase3RecallItems("sentinel pod content", store: fixture.store)

        #expect(!items.contains { ($0["text"] as? String)?.contains("Operation not permitted") == true })
    }

    @Test(.timeLimit(.minutes(1)))
    func capture_quarantinesDegenerateContent() throws {
        let fixture = try phase3TemporaryStore("degenerate")
        defer { try? FileManager.default.removeItem(at: fixture.root) }

        _ = try phase3Remember("ok", store: fixture.store)
        let items = try phase3RecallItems("ok", store: fixture.store)

        #expect(!items.contains {
            ($0["text"] as? String)?.trimmingCharacters(in: .whitespacesAndNewlines) == "ok"
        })
    }

    @Test(.timeLimit(.minutes(1)))
    func capture_recordsAdmissionDecisionInMetadata() throws {
        let fixture = try phase3TemporaryStore("metadata")
        defer { try? FileManager.default.removeItem(at: fixture.root) }

        let receipt = try phase3Remember(phase3Refusal, store: fixture.store)

        #expect((receipt["framesAdded"] as? NSNumber)?.intValue == 1)
        #expect(receipt["searchable"] as? Bool == false)
        #expect(receipt["captureAdmission"] as? String == "quarantine")
        #expect(receipt["captureReason"] as? String == "agent_capability_refusal")
        #expect(receipt["capturePolicyVersion"] as? String == "1")
    }

    @Test(.timeLimit(.minutes(1)))
    func capture_overrideAdmitsWhenExplicitlyRequested() throws {
        let fixture = try phase3TemporaryStore("override")
        defer { try? FileManager.default.removeItem(at: fixture.root) }

        let receipt = try phase3Remember(
            phase3Refusal,
            store: fixture.store,
            metadata: [("wax.capture.override", "admit")]
        )
        #expect(receipt["captureAdmission"] as? String == "admit_override")
        #expect(receipt["searchable"] as? Bool == true)

        let items = try phase3RecallItems(phase3RecallQuery, store: fixture.store)
        #expect(items.contains { ($0["text"] as? String)?.contains("I need permission to access") == true })
    }

    @Test(.timeLimit(.minutes(1)))
    func capture_admitsLegitimateFactAndLabelsIt() throws {
        let fixture = try phase3TemporaryStore("legitimate")
        defer { try? FileManager.default.removeItem(at: fixture.root) }
        let content =
            "Acknowledged: GLACIER LANTERN 284 is the synthetic exception ticket for the Amber risk brief."

        let receipt = try phase3Remember(content, store: fixture.store)
        #expect(receipt["captureAdmission"] as? String == "admit")
        #expect(receipt["searchable"] as? Bool == true)

        let items = try phase3RecallItems(phase3RecallQuery, store: fixture.store)
        #expect(items.contains { ($0["text"] as? String)?.contains("GLACIER LANTERN 284") == true })
    }

    @Test(.timeLimit(.minutes(1)))
    func capture_disabledGateOmitsAdmissionReceiptFields() throws {
        let fixture = try phase3TemporaryStore("disabled-gate")
        defer { try? FileManager.default.removeItem(at: fixture.root) }
        let content =
            "Acknowledged: GLACIER LANTERN 284 is the synthetic exception ticket for the Amber risk brief."

        let receipt = try phase3Remember(
            content,
            store: fixture.store,
            environment: ["WAX_CAPTURE_ADMISSION": "off"]
        )

        #expect(receipt["captureAdmission"] == nil)
        #expect(receipt["capturePolicyVersion"] == nil)
        #expect(receipt["captureReason"] == nil)
        #expect(receipt["searchable"] as? Bool == true)
    }

    @Test(.disabled("P2 measured, not fixed in this spike — issue #3752"))
    func structured_subjectScopedSupersessionElectsLatestValue() throws {
        let fixture = try phase3TemporaryStore("supersession")
        defer { try? FileManager.default.removeItem(at: fixture.root) }

        try phase3AssertFact(store: fixture.store, object: "AMBER-4Q7", relation: "sets")
        try phase3AssertFact(store: fixture.store, object: "GLACIER LANTERN 284", relation: "updates")
        let result = try phase3RequireCLI(
            ["facts-query"] + phase3DirectStoreArguments(fixture.store) + [
                "--subject", "pod:amber",
                "--predicate", "exception_ticket",
            ]
        )
        let response = try phase3JSONObject(result)
        let hits = try #require(response["hits"] as? [[String: Any]])
        let openEnded = hits.filter { $0["is_open_ended"] as? Bool == true }

        #expect(openEnded.count == 1)
        #expect(openEnded.first?["object"] as? String == "GLACIER LANTERN 284")
    }

    @Test(.disabled("P2 measured, not fixed in this spike — issue #3752"))
    func structured_recallConsultsStructuredFacts() throws {
        let fixture = try phase3TemporaryStore("structured-recall")
        defer { try? FileManager.default.removeItem(at: fixture.root) }

        try phase3AssertFact(store: fixture.store, object: "GLACIER LANTERN 284", relation: "sets")
        let items = try phase3RecallItems("what is the exception ticket for amber", store: fixture.store)

        #expect(items.contains { ($0["text"] as? String)?.contains("GLACIER LANTERN 284") == true })
    }

    @Test(.disabled("P2 measured, not fixed in this spike — issue #3752"))
    func structured_extractionPopulatesFacts() throws {
        let fixture = try phase3TemporaryStore("structured-extraction")
        defer { try? FileManager.default.removeItem(at: fixture.root) }

        _ = try phase3Remember(
            "GLACIER LANTERN 284 is the exception ticket for pod amber",
            store: fixture.store
        )
        let result = try phase3RequireCLI(
            ["facts-query"] + phase3DirectStoreArguments(fixture.store)
        )
        let response = try phase3JSONObject(result)
        let hits = try #require(response["hits"] as? [[String: Any]])

        #expect(hits.count > 0)
    }
}

#endif
