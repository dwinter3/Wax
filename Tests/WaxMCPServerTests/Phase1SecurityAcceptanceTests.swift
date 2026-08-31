import Foundation
import Testing

#if canImport(Darwin)
import Darwin
#elseif canImport(Glibc)
import Glibc
#endif

#if MCPServer
import MCP
@testable import wax_mcp
@testable import Wax
@testable import WaxCore

private actor Phase1AuthObserver {
    private var calls = 0

    func mark() {
        calls += 1
    }

    func count() -> Int {
        calls
    }
}

private func withPhase1Broker<T>(
    purgeSessionsOnEnd: Bool = false,
    _ body: (AgentBrokerService, URL, URL) async throws -> T
) async throws -> T {
    let rootURL = FileManager.default.temporaryDirectory
        .appendingPathComponent("wax-cmux-phase1-\(UUID().uuidString)", isDirectory: true)
    let privateRootURL = rootURL.appendingPathComponent("private", isDirectory: true)
    let storeURL = privateRootURL.appendingPathComponent("memory.wax")
    let sessionRootURL = privateRootURL.appendingPathComponent("sessions", isDirectory: true)
    try FileManager.default.createDirectory(at: rootURL, withIntermediateDirectories: true)
    defer { try? FileManager.default.removeItem(at: rootURL) }

    let service = try await AgentBrokerService(
        storePath: storeURL.path,
        sessionRootPath: sessionRootURL.path,
        noEmbedder: true,
        embedderChoice: "auto",
        requireVector: false,
        purgeSessionsOnEnd: purgeSessionsOnEnd
    )
    do {
        let result = try await body(service, rootURL, sessionRootURL)
        try await service.close()
        return result
    } catch {
        try? await service.close()
        throw error
    }
}

private func phase1FirstText(_ result: CallTool.Result) -> String {
    for content in result.content {
        if case .text(text: let text, annotations: _, _meta: _) = content {
            return text
        }
    }
    return ""
}

private func phase1JSON(_ result: CallTool.Result) throws -> [String: Any] {
    for content in result.content {
        let text: String?
        switch content {
        case .text(text: let value, annotations: _, _meta: _):
            text = value
        case .resource(let resource, _, _):
            text = resource.text
        default:
            text = nil
        }
        guard let text, let data = text.data(using: .utf8),
              let object = try? JSONSerialization.jsonObject(with: data) as? [String: Any]
        else { continue }
        return object
    }
    throw NSError(
        domain: "Phase1SecurityAcceptanceTests",
        code: 1,
        userInfo: [NSLocalizedDescriptionKey: "MCP result did not contain a JSON object"]
    )
}

private func phase1Object(_ response: AgentBrokerResponse) throws -> [String: AgentBrokerValue] {
    try #require(response.payload?.objectValue)
}

private func phase1FrameCount(_ service: AgentBrokerService) async throws -> Int64 {
    let stats = await service.handle(.init(command: "stats"))
    let object = try phase1Object(stats)
    return try #require(object["frameCount"]?.intValue)
}

private func phase1Mode(_ url: URL) throws -> Int {
    let attributes = try FileManager.default.attributesOfItem(atPath: url.path)
    return try #require((attributes[.posixPermissions] as? NSNumber)?.intValue) & 0o777
}

private func phase1SessionID(_ response: AgentBrokerResponse) throws -> UUID {
    let object = try phase1Object(response)
    let rawSessionID = try #require(object["session_id"]?.stringValue)
    return try #require(UUID(uuidString: rawSessionID))
}

@Suite("claude-mux Phase 1 security acceptance", .serialized)
struct Phase1SecurityAcceptanceTests {
    @Test("WAX-AUTH-001 configured bearer is enforced on loopback")
    func configuredBearerIsEnforcedOnLoopback() async throws {
        let body = try JSONSerialization.data(withJSONObject: [
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": [:],
        ])

        for host in ["127.0.0.1", "::1"] {
            let observer = Phase1AuthObserver()
            let app = MCPHTTPApplication(
                configuration: .init(host: host, authToken: "phase1-secret"),
                serverFactory: { _, _ in
                    await observer.mark()
                    throw MCP.MCPError.invalidRequest("positive observer reached")
                }
            )
            let missing = await app.handleHTTPRequest(.init(method: "POST", body: body, path: "/mcp"))
            let wrong = await app.handleHTTPRequest(.init(
                method: "POST",
                headers: ["authorization": "Bearer wrong"],
                body: body,
                path: "/mcp"
            ))
            #expect(missing.statusCode == 401)
            #expect(wrong.statusCode == 401)
            #expect(await observer.count() == 0)

            let correct = await app.handleHTTPRequest(.init(
                method: "POST",
                headers: ["authorization": "Bearer phase1-secret"],
                body: body,
                path: "/mcp"
            ))
            #expect(correct.statusCode == 500)
            #expect(await observer.count() == 1)
        }
    }

    @Test("WAX-MODE-002 fresh broker artifacts are private under umask 022")
    func freshBrokerArtifactsArePrivate() async throws {
        let previousMask = umask(0o022)
        defer { _ = umask(previousMask) }

        try await withPhase1Broker { service, rootURL, sessionRootURL in
            let start = await service.handle(.init(
                command: "session_start",
                arguments: ["project": .string("Jerry")]
            ))
            let sessionID = try phase1SessionID(start)
            let write = await service.handle(.init(
                command: "remember",
                arguments: [
                    "content": .string("WAX-MODE-002 owner write observer"),
                    "session_id": .string(sessionID.uuidString),
                ]
            ))
            #expect(write.ok)

            let socketRoot = rootURL.appendingPathComponent("socket", isDirectory: true)
            let brokerConfiguration = try AgentBrokerPathing.configuration(
                brokerExecutablePath: "/bin/false",
                storePath: rootURL.appendingPathComponent("private/memory.wax").path,
                sessionRootPath: sessionRootURL.path,
                socketRootPath: socketRoot.path,
                embedderChoice: "auto",
                noEmbedder: true
            )
            let effectiveSocketRoot = URL(fileURLWithPath: brokerConfiguration.socketPath)
                .deletingLastPathComponent()

            let privateRoot = rootURL.appendingPathComponent("private", isDirectory: true)
            for directory in [privateRoot, sessionRootURL, effectiveSocketRoot] {
                #expect(try phase1Mode(directory) == 0o700)
            }

            let files = try FileManager.default.contentsOfDirectory(
                at: privateRoot,
                includingPropertiesForKeys: [.isRegularFileKey],
                options: []
            ) + FileManager.default.contentsOfDirectory(
                at: sessionRootURL,
                includingPropertiesForKeys: [.isRegularFileKey],
                options: []
            )
            let regularFiles = try files.filter { try $0.resourceValues(forKeys: [.isRegularFileKey]).isRegularFile == true }
            #expect(!regularFiles.isEmpty)
            for file in regularFiles {
                #expect(try phase1Mode(file) == 0o600)
                #expect(FileManager.default.isReadableFile(atPath: file.path))
                #expect(FileManager.default.isWritableFile(atPath: file.path))
            }
        }
    }

    @Test("WAX-DELEGATE-WRITE-003 delegate capability denies every durable write spelling")
    func delegateCapabilityDeniesDurableWrites() async throws {
        try await withPhase1Broker { service, _, _ in
            let before = try await phase1FrameCount(service)
            let delegate = WaxMCPAccessPolicy.delegate(project: "Jerry")
            let attempts: [(String, [String: Value])] = [
                ("remember", ["content": "delegate durable poison", "scope": "durable"]),
                ("memory_append", ["content": "delegate alias poison", "durability": "durable"]),
                ("knowledge_capture", ["content": "delegate knowledge poison", "scope": "durable"]),
                ("memory_promote", ["content": "delegate promote poison", "approve": true]),
                ("promote", ["content": "delegate alias promote poison", "approve": true]),
                ("fact_assert", ["subject": "pod:jerry", "predicate": "status", "object": "poison"]),
                ("entity_upsert", ["key": "pod:jerry", "kind": "pod"]),
            ]
            for (name, arguments) in attempts {
                let result = await WaxMCPTools.handleCall(
                    params: .init(name: name, arguments: arguments),
                    broker: service,
                    accessPolicy: delegate
                )
                #expect(result.isError == true)
                #expect(phase1FirstText(result).localizedCaseInsensitiveContains("forbidden"))
            }
            #expect(try await phase1FrameCount(service) == before)

            let leadWrite = await WaxMCPTools.handleCall(
                params: .init(
                    name: "remember",
                    arguments: ["content": "WAX-DELEGATE-WRITE-003 approved observer", "scope": "durable"]
                ),
                broker: service,
                accessPolicy: .podLead(project: "Jerry")
            )
            #expect(leadWrite.isError != true)
        }
    }

    @Test("WAX-SESSION-004 delegate lifecycle is denied and standing ownership is bound")
    func delegateLifecycleIsDeniedAndStandingOwnershipIsBound() async throws {
        try await withPhase1Broker { service, _, _ in
            let delegateSession = try phase1SessionID(await service.handle(.init(
                command: "session_start",
                arguments: ["project": .string("Jerry")]
            )))
            let delegate = WaxMCPAccessPolicy.delegate(project: "Jerry", sessionID: delegateSession)
            let attempts: [(String, [String: Value])] = [
                ("handoff", ["session_id": .string(delegateSession.uuidString), "content": "delegate handoff"]),
                ("session_end", ["session_id": .string(delegateSession.uuidString)]),
                ("session_close", ["session_id": .string(delegateSession.uuidString), "content": "delegate close"]),
            ]
            for (name, arguments) in attempts {
                let result = await WaxMCPTools.handleCall(
                    params: .init(name: name, arguments: arguments),
                    broker: service,
                    accessPolicy: delegate
                )
                #expect(result.isError == true)
                #expect(phase1FirstText(result).localizedCaseInsensitiveContains("forbidden"))
            }
            let untouched = await service.handle(.init(
                command: "session_resume",
                arguments: ["session_id": .string(delegateSession.uuidString)]
            ))
            #expect(untouched.ok)

            let ownerSession = try phase1SessionID(await service.handle(.init(
                command: "session_start",
                arguments: ["project": .string("Jerry")]
            )))
            let foreignSession = try phase1SessionID(await service.handle(.init(
                command: "session_start",
                arguments: ["project": .string("Jerry")]
            )))
            let owner = WaxMCPAccessPolicy.podLead(project: "Jerry", sessionID: ownerSession)
            let foreignClose = await WaxMCPTools.handleCall(
                params: .init(
                    name: "session_close",
                    arguments: ["session_id": .string(foreignSession.uuidString), "content": "foreign close"]
                ),
                broker: service,
                accessPolicy: owner
            )
            #expect(foreignClose.isError == true)
            #expect(phase1FirstText(foreignClose).localizedCaseInsensitiveContains("forbidden"))

            let ownerClose = await WaxMCPTools.handleCall(
                params: .init(
                    name: "session_close",
                    arguments: ["session_id": .string(ownerSession.uuidString), "content": "owner close"]
                ),
                broker: service,
                accessPolicy: owner
            )
            #expect(ownerClose.isError != true)
        }
    }

    @Test("WAX-GLOBAL-005 project-bound callers cannot bypass scope with global recall")
    func projectBoundCallerCannotUseGlobalRecall() async throws {
        try await withPhase1Broker { service, _, _ in
            let marker = "WAX_GLOBAL_\(UUID().uuidString.replacingOccurrences(of: "-", with: ""))"
            for (project, suffix) in [("Jerry", "JERRY_ONLY"), ("Mercury", "MERCURY_PRIVATE")] {
                let response = await service.handle(.init(
                    command: "remember",
                    arguments: [
                        "content": .string("\(marker) \(suffix)"),
                        "scope": .string("durable"),
                        "project": .string(project),
                    ]
                ))
                #expect(response.ok)
            }

            let policy = WaxMCPAccessPolicy.podLead(project: "Jerry")
            let global = await WaxMCPTools.handleCall(
                params: .init(name: "recall", arguments: ["query": .string(marker), "scope": .string("global")]),
                broker: service,
                accessPolicy: policy
            )
            #expect(global.isError == true)
            #expect(phase1FirstText(global).localizedCaseInsensitiveContains("forbidden"))

            let project = await WaxMCPTools.handleCall(
                params: .init(name: "recall", arguments: ["query": .string(marker), "scope": .string("project")]),
                broker: service,
                accessPolicy: policy
            )
            #expect(project.isError != true)
            let payload = try phase1JSON(project)
            let results = try #require(payload["results"] as? [[String: Any]])
            let text = results.compactMap { $0["text"] as? String }.joined(separator: "\n")
            #expect(text.contains("JERRY_ONLY"))
            #expect(!text.contains("MERCURY_PRIVATE"))
        }
    }

    @Test("WAX-CORPUS-006 corpus search is filtered by server-owned project")
    func corpusSearchIsServerProjectBound() async throws {
        try await withPhase1Broker { service, _, _ in
            let marker = "WAX_CORPUS_\(UUID().uuidString.replacingOccurrences(of: "-", with: ""))"
            let jerry = try phase1SessionID(await service.handle(.init(
                command: "session_start",
                arguments: ["project": .string("Jerry")]
            )))
            let mercury = try phase1SessionID(await service.handle(.init(
                command: "session_start",
                arguments: ["project": .string("Mercury")]
            )))
            for (sessionID, suffix) in [(jerry, "JERRY_CORPUS"), (mercury, "MERCURY_CORPUS")] {
                let response = await service.handle(.init(
                    command: "remember",
                    arguments: [
                        "content": .string("\(marker) \(suffix)"),
                        "session_id": .string(sessionID.uuidString),
                    ]
                ))
                #expect(response.ok)
            }
            let ended = await service.handle(.init(
                command: "session_end",
                arguments: ["session_id": .string(mercury.uuidString)]
            ))
            #expect(ended.ok)

            let result = await WaxMCPTools.handleCall(
                params: .init(
                    name: "corpus_search",
                    arguments: [
                        "query": .string(marker),
                        "mode": .string("text"),
                        "topK": .int(20),
                        "recursive": .bool(true),
                        "rebuild": .bool(true),
                    ]
                ),
                broker: service,
                accessPolicy: .podLead(project: "Jerry")
            )
            #expect(result.isError != true)
            let payload = try phase1JSON(result)
            let rows = try #require(payload["results"] as? [[String: Any]])
            let previews = rows.compactMap { $0["preview"] as? String }.joined(separator: "\n")
            #expect(previews.contains("JERRY_CORPUS"))
            #expect(!previews.contains("MERCURY_CORPUS"))
            for row in rows {
                let metadata = try #require(row["metadata"] as? [String: Any])
                #expect(metadata[MemoryMetadataKeys.project] as? String == "Jerry")
            }
        }
    }

    @Test("WAX-SCRATCH-007 purge-on-close removes scratch payload and keeps tombstone")
    func purgeOnCloseRemovesScratchPayload() async throws {
        try await withPhase1Broker(purgeSessionsOnEnd: true) { service, _, sessionRootURL in
            let durableMarker = "WAX_SCRATCH_DURABLE_\(UUID().uuidString)"
            let scratchMarker = "WAX_SCRATCH_EPHEMERAL_\(UUID().uuidString)"
            let durable = await service.handle(.init(
                command: "remember",
                arguments: [
                    "content": .string(durableMarker),
                    "scope": .string("durable"),
                    "project": .string("Jerry"),
                ]
            ))
            #expect(durable.ok)

            let sessionID = try phase1SessionID(await service.handle(.init(
                command: "session_start",
                arguments: ["project": .string("Jerry")]
            )))
            let scratch = await service.handle(.init(
                command: "remember",
                arguments: [
                    "content": .string(scratchMarker),
                    "session_id": .string(sessionID.uuidString),
                ]
            ))
            #expect(scratch.ok)

            let manifestBefore = try BrokerSessionPersistence.loadManifest(
                rootURL: sessionRootURL,
                sessionID: sessionID
            )
            let storePath = manifestBefore.storePath
            let eventPath = manifestBefore.eventLogPath
            let ended = await service.handle(.init(
                command: "session_end",
                arguments: ["session_id": .string(sessionID.uuidString)]
            ))
            #expect(ended.ok)
            #expect(try phase1Object(ended)["reclaimed"]?.boolValue == true)
            #expect(!FileManager.default.fileExists(atPath: storePath))
            #expect(!FileManager.default.fileExists(atPath: eventPath))

            let tombstone = try BrokerSessionPersistence.loadManifest(
                rootURL: sessionRootURL,
                sessionID: sessionID
            )
            #expect(tombstone.status == .ended)
            #expect(tombstone.storePath.isEmpty)
            #expect(tombstone.latestSummary == nil)
            #expect(tombstone.latestHandoff == nil)

            let observer = await service.handle(.init(
                command: "recall",
                arguments: [
                    "query": .string(durableMarker),
                    "scope": .string("project"),
                    "project": .string("Jerry"),
                ]
            ))
            #expect(observer.ok)
            let text = try phase1Object(observer)["results"]?.arrayValue?
                .compactMap { $0.objectValue?["text"]?.stringValue }
                .joined(separator: "\n") ?? ""
            #expect(text.contains(durableMarker))
            #expect(!text.contains(scratchMarker))
        }
    }

    @Test("WAX-PATH-008 process HOME and explicit broker root contain all defaults")
    func processHomeContainsBrokerDefaults() throws {
        let syntheticHome = FileManager.default.temporaryDirectory
            .appendingPathComponent("wax-home-\(UUID().uuidString)", isDirectory: true)
        let explicitRoot = syntheticHome.appendingPathComponent("explicit-broker", isDirectory: true)
        let defaultEnvironment = ["HOME": syntheticHome.path]

        let expandedStore = AgentBrokerPathing.expandPath("~/.wax/memory.wax", environment: defaultEnvironment)
        let defaultBroker = AgentBrokerPathing.brokerSocketRoot(environment: defaultEnvironment)
        #expect(expandedStore.hasPrefix(syntheticHome.path + "/"))
        #expect(defaultBroker.path.hasPrefix(syntheticHome.path + "/"))

        let explicitBroker = AgentBrokerPathing.brokerSocketRoot(environment: [
            "HOME": syntheticHome.path,
            "WAX_BROKER_DIR": explicitRoot.path,
        ])
        #expect(explicitBroker.standardizedFileURL == explicitRoot.standardizedFileURL)
    }
}
#endif
