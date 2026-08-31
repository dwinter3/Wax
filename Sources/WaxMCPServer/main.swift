#if MCPServer
import ArgumentParser
import Dispatch
import Foundation
import MCP
import Wax
import WaxCore

#if canImport(Darwin)
import Darwin
#elseif canImport(Glibc)
import Glibc
#elseif canImport(Musl)
import Musl
#endif

#if MiniLMEmbeddings && canImport(WaxVectorSearchMiniLM) && canImport(CoreML)
import WaxVectorSearchMiniLM
#endif

#if ArcticEmbeddings && canImport(WaxVectorSearchArctic) && canImport(CoreML)
import WaxVectorSearchArctic
#endif

enum WaxMCPServerMetadata {
    static let version = "0.1.37-cmux.2"
}

@available(macOS 10.15, macCatalyst 13, iOS 13, tvOS 13, watchOS 6, *)
struct WaxMCPServerCommand: ParsableCommand {
    static let configuration = CommandConfiguration(
        commandName: "wax-mcp",
        abstract: "MCP server exposing Wax memory tools over stdio or HTTP.",
        version: WaxMCPServerMetadata.version
    )

    @Option(name: .customLong("store-path"), help: "Path to the Wax memory store (.wax)")
    var storePath = "~/.wax/memory.wax"

    @Option(name: .customLong("session-root"), help: "Directory for broker-managed virtual session stores. Custom --store-path values isolate a private session root unless this flag or WAX_SESSION_ROOT / WAX_SESSION_ROOT_DIR is set.")
    var sessionRoot = AgentBrokerPathing.defaultSessionRootPath

    @Option(name: .customLong("license-key"), help: "Wax license key (fallback: WAX_LICENSE_KEY)")
    var licenseKey: String?

    @Option(name: .customLong("embedder"), help: "Embedding provider: minilm (default) or arctic")
    var embedderChoice: String = "minilm"

    @Flag(name: .customLong("no-embedder"), help: "Run in text-only mode without any embedder")
    var noEmbedder = false

    @Option(name: .customLong("transport"), help: "Transport to serve: stdio (default) or http.")
    var transport = "stdio"

    @Option(name: .customLong("http-host"), help: "HTTP bind host when --transport http is used.")
    var httpHost = "127.0.0.1"

    @Option(name: .customLong("http-port"), help: "HTTP bind port when --transport http is used.")
    var httpPort = 3000

    @Option(name: .customLong("http-endpoint"), help: "HTTP MCP endpoint path when --transport http is used.")
    var httpEndpoint = "/mcp"

    @Option(name: .customLong("http-max-body-bytes"), help: "Maximum accepted HTTP request body size.")
    var httpMaxBodyBytes = 1_048_576

    @Option(name: .customLong("http-auth-token"), help: "Bearer token enforced whenever configured and required for non-loopback HTTP binds (fallback: WAX_MCP_HTTP_AUTH_TOKEN).")
    var httpAuthToken: String?

    @Option(name: .customLong("access-role"), help: "MCP authority role: unrestricted, pod-lead, or delegate (fallback: WAX_MCP_ACCESS_ROLE).")
    var accessRole = WaxMCPAccessRole.unrestricted.rawValue

    @Option(name: .customLong("bound-project"), help: "Immutable project binding for pod-lead/delegate roles (fallback: WAX_MCP_BOUND_PROJECT).")
    var boundProject: String?

    @Option(name: .customLong("bound-pod-id"), help: "Immutable pod identity for restricted roles (fallback: WAX_MCP_BOUND_POD_ID).")
    var boundPodID: String?

    @Option(name: .customLong("bound-repo"), help: "Optional immutable repository binding (fallback: WAX_MCP_BOUND_REPO).")
    var boundRepo: String?

    @Option(name: .customLong("bound-session-id"), help: "Optional immutable standing-session UUID (fallback: WAX_MCP_BOUND_SESSION_ID).")
    var boundSessionID: String?

    @Option(name: .customLong("store-identity-claim-file"), help: "Signed store identity claim (fallback: WAX_MCP_STORE_IDENTITY_CLAIM_FILE).")
    var storeIdentityClaimFile: String?

    @Option(name: .customLong("store-identity-public-key-file"), help: "Ed25519 identity issuer public key (fallback: WAX_MCP_STORE_IDENTITY_PUBLIC_KEY_FILE).")
    var storeIdentityPublicKeyFile: String?

    @Flag(name: .customLong("allow-global-recall"), help: "Permit global recall for a pod-lead role. Disabled by default.")
    var allowGlobalRecall = false

    mutating func run() throws {
        signal(SIGPIPE, SIG_IGN)
        let command = self
        Task(priority: .userInitiated) {
            do {
                try await command.runServer()
                exitProcess(EXIT_SUCCESS)
            } catch let error as LicenseValidator.ValidationError {
                writeStderr(error.localizedDescription)
                exitProcess(EXIT_FAILURE)
            } catch {
                writeStderr("wax-mcp failed: \(error)")
                exitProcess(EXIT_FAILURE)
            }
        }

        dispatchMain()
    }

    private func runServer() async throws {
        let normalizedTransport = transport.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard normalizedTransport == "stdio" || normalizedTransport == "http" else {
            throw MCP.MCPError.invalidRequest("transport must be 'stdio' or 'http'")
        }
        let licenseEnabled = licenseValidationEnabled()
        if licenseEnabled {
            let resolvedLicense = normalizedLicense()
            // LicenseValidator is nonisolated — call directly, no MainActor hop needed.
            try LicenseValidator.validate(key: resolvedLicense)
        }

        var memoryConfig = OrchestratorConfig.default
        memoryConfig.enableStructuredMemory = featureFlagEnabled(
            "WAX_MCP_FEATURE_STRUCTURED_MEMORY",
            default: true
        )
        memoryConfig.enableAccessStatsScoring = featureFlagEnabled(
            "WAX_MCP_FEATURE_ACCESS_STATS",
            default: true
        )

        let currentExecutablePath = try resolveCurrentExecutablePath()
        let accessPolicy = try normalizedAccessPolicy()
        let storeIdentity = try normalizedStoreIdentityConfiguration(accessPolicy: accessPolicy)
        let embedderTuning = CommandLineEmbedderRuntimeTuning.fromEnvironment()
        let brokerConfiguration = try AgentBrokerPathing.configuration(
            brokerExecutablePath: AgentBrokerPathing.resolveBrokerCLIPath(currentExecutablePath: currentExecutablePath),
            storePath: storePath,
            sessionRootPath: sessionRoot,
            embedderChoice: embedderChoice,
            noEmbedder: noEmbedder,
            requireVector: false,
            purgeSessionsOnEnd: true,
            storeIdentity: storeIdentity,
            embedderTuning: embedderTuning
        )
        let brokerStarted = try await AgentBrokerClient.ensureAvailable(configuration: brokerConfiguration)
        let structuredMemoryEnabled = memoryConfig.enableStructuredMemory
        defer {
            if brokerStarted {
                try? AgentBrokerClient.shutdownOwnedBrokerIfReachable(configuration: brokerConfiguration)
            }
        }

        let activeToolNames = ToolSchemas.tools(
            structuredMemoryEnabled: memoryConfig.enableStructuredMemory,
            accessPolicy: accessPolicy
        )
            .map(\.name)

        writeStderr(
            "wax-mcp config: broker=\"\(brokerConfiguration.socketPath)\" store=\"\(brokerConfiguration.storePath)\" " +
                "transport=\(normalizedTransport) " +
                "structuredMemory=\(memoryConfig.enableStructuredMemory) " +
                "accessStatsScoring=\(memoryConfig.enableAccessStatsScoring) " +
                "accessRole=\(accessPolicy.role.rawValue) " +
                "boundPodID=\(accessPolicy.boundPodID ?? "none") " +
                "boundProject=\(accessPolicy.boundProject ?? "none") " +
                "licenseValidation=\(licenseEnabled) " +
                "vectorSearch=\(!noEmbedder) " +
                "embedder=\(noEmbedder ? "text-only" : embedderChoice.lowercased())"
        )
        writeStderr("wax-mcp toolset: \(activeToolNames.joined(separator: ","))")

        // SYNC: keep this version in sync with Resources/npm/waxmcp/package.json "version"
        let serverVersion = WaxMCPServerMetadata.version
        writeStderr("wax-mcp v\(serverVersion) starting")
        switch normalizedTransport {
        case "stdio":
            let server = await makeServer(
                version: serverVersion,
                brokerConfiguration: brokerConfiguration,
                structuredMemoryEnabled: structuredMemoryEnabled,
                accessPolicy: accessPolicy
            )
            let signalSources = installSignalHandlers {
                await server.stop()
            }

            var runError: Error?
            do {
                let transport = GracefulStdioTransport()
                try await server.start(transport: transport)
                await server.waitUntilCompleted()
            } catch {
                runError = error
            }

            for source in signalSources { source.cancel() }
            await server.stop()

            if let runError {
                throw runError
            }

        case "http":
            let app = MCPHTTPApplication(
                configuration: .init(
                    host: httpHost,
                    port: httpPort,
                    endpoint: httpEndpoint,
                    maxRequestBodyBytes: httpMaxBodyBytes,
                    authToken: normalizedHTTPAuthToken()
                ),
                serverFactory: { _, transport in
                    let server = await makeServer(
                        version: serverVersion,
                        brokerConfiguration: brokerConfiguration,
                        structuredMemoryEnabled: structuredMemoryEnabled,
                        accessPolicy: accessPolicy
                    )
                    return server
                }
            )
            let signalSources = installSignalHandlers {
                await app.stop()
            }
            defer {
                for source in signalSources { source.cancel() }
            }
            writeStderr("wax-mcp HTTP listening on http://\(httpHost):\(httpPort)\(httpEndpoint)")
            try await app.start()

        default:
            break
        }
    }

    private func makeServer(
        version: String,
        brokerConfiguration: AgentBrokerConfiguration,
        structuredMemoryEnabled: Bool,
        accessPolicy: WaxMCPAccessPolicy
    ) async -> Server {
        let server = Server(
            name: "wax-mcp",
            version: version,
            instructions: MCPAgentInstructions.text(version: version),
            capabilities: .init(tools: .init(listChanged: false)),
            configuration: .default
        )
        await WaxMCPTools.register(
            on: server,
            brokerConfiguration: brokerConfiguration,
            structuredMemoryEnabled: structuredMemoryEnabled,
            accessPolicy: accessPolicy
        )
        return server
    }

    private func normalizedLicense() -> String? {
        if let licenseKey {
            return licenseKey
        }
        return ProcessInfo.processInfo.environment["WAX_LICENSE_KEY"]
    }

    private func normalizedHTTPAuthToken() -> String? {
        HTTPAuthPolicy.normalizedToken(httpAuthToken)
            ?? HTTPAuthPolicy.normalizedToken(ProcessInfo.processInfo.environment["WAX_MCP_HTTP_AUTH_TOKEN"])
    }

    private func normalizedAccessPolicy() throws -> WaxMCPAccessPolicy {
        let environment = ProcessInfo.processInfo.environment
        let rawRole = environment["WAX_MCP_ACCESS_ROLE"] ?? accessRole
        let normalizedRole = rawRole.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard let role = WaxMCPAccessRole(rawValue: normalizedRole) else {
            throw MCP.MCPError.invalidRequest("access-role must be 'unrestricted', 'pod-lead', or 'delegate'")
        }
        if role == .unrestricted {
            return .unrestricted
        }

        let podID = normalizedOption(boundPodID ?? environment["WAX_MCP_BOUND_POD_ID"])
        guard let podID else {
            throw MCP.MCPError.invalidRequest("bound-pod-id is required for pod-lead and delegate access roles")
        }
        _ = try StoreIdentityAuthority.normalizedPodID(podID)
        let project = normalizedOption(boundProject ?? environment["WAX_MCP_BOUND_PROJECT"])
        guard let project else {
            throw MCP.MCPError.invalidRequest("bound-project is required for pod-lead and delegate access roles")
        }
        let repo = normalizedOption(boundRepo ?? environment["WAX_MCP_BOUND_REPO"])
        let rawSessionID = normalizedOption(boundSessionID ?? environment["WAX_MCP_BOUND_SESSION_ID"])
        let sessionID: UUID?
        if let rawSessionID {
            guard let parsed = UUID(uuidString: rawSessionID) else {
                throw MCP.MCPError.invalidRequest("bound-session-id must be a valid UUID")
            }
            sessionID = parsed
        } else {
            sessionID = nil
        }

        switch role {
        case .unrestricted:
            return .unrestricted
        case .podLead:
            return .podLead(
                podID: podID,
                project: project,
                repo: repo,
                sessionID: sessionID,
                allowGlobalRecall: allowGlobalRecall || featureFlagEnabled(
                    "WAX_MCP_ALLOW_GLOBAL_RECALL",
                    default: false
                )
            )
        case .delegate:
            return .delegate(podID: podID, project: project, repo: repo, sessionID: sessionID)
        }
    }

    private func normalizedStoreIdentityConfiguration(
        accessPolicy: WaxMCPAccessPolicy
    ) throws -> AgentBrokerStoreIdentityConfiguration? {
        let environment = ProcessInfo.processInfo.environment
        let podID = accessPolicy.boundPodID
            ?? normalizedOption(boundPodID ?? environment["WAX_MCP_BOUND_POD_ID"])
        let claimFile = normalizedOption(
            storeIdentityClaimFile ?? environment["WAX_MCP_STORE_IDENTITY_CLAIM_FILE"]
        )
        let publicKeyFile = normalizedOption(
            storeIdentityPublicKeyFile ?? environment["WAX_MCP_STORE_IDENTITY_PUBLIC_KEY_FILE"]
        )
        if podID == nil, claimFile == nil, publicKeyFile == nil {
            return nil
        }
        guard let podID, let claimFile, let publicKeyFile else {
            throw MCP.MCPError.invalidRequest(
                "bound-pod-id, store-identity-claim-file, and store-identity-public-key-file must be supplied together"
            )
        }
        return AgentBrokerStoreIdentityConfiguration(
            expectedPodID: try StoreIdentityAuthority.normalizedPodID(podID),
            claimFilePath: AgentBrokerPathing.expandPath(claimFile),
            publicKeyFilePath: AgentBrokerPathing.expandPath(publicKeyFile)
        )
    }

    private func normalizedOption(_ value: String?) -> String? {
        guard let value else { return nil }
        let normalized = value.trimmingCharacters(in: .whitespacesAndNewlines)
        return normalized.isEmpty ? nil : normalized
    }

    private func licenseValidationEnabled() -> Bool {
        featureFlagEnabled("WAX_MCP_FEATURE_LICENSE", default: false)
    }

    private func featureFlagEnabled(_ key: String, default defaultValue: Bool) -> Bool {
        let env = ProcessInfo.processInfo.environment
        guard let raw = env[key]?.trimmingCharacters(in: .whitespacesAndNewlines),
              !raw.isEmpty
        else {
            return defaultValue
        }

        switch raw.lowercased() {
        case "1", "true", "yes", "on":
            return true
        case "0", "false", "no", "off":
            return false
        default:
            return defaultValue
        }
    }

    private func resolveCurrentExecutablePath() throws -> String {
        guard let raw = CommandLine.arguments.first else {
            throw MCP.MCPError.internalError("Unable to resolve current executable path")
        }
        if raw.contains("/") {
            return URL(fileURLWithPath: raw).resolvingSymlinksInPath().standardizedFileURL.path
        }
        if let resolved = resolveExecutableOnPath(named: raw) {
            return resolved.path
        }
        let currentDirectory = URL(fileURLWithPath: FileManager.default.currentDirectoryPath)
        return currentDirectory.appendingPathComponent(raw).standardizedFileURL.path
    }

}

private func resolveExecutableOnPath(named executable: String) -> URL? {
    let pathEntries = (ProcessInfo.processInfo.environment["PATH"] ?? "")
        .split(separator: ":", omittingEmptySubsequences: false)
        .map(String.init)

    let fileManager = FileManager.default
    for entry in pathEntries {
        let directoryURL = entry.isEmpty
            ? URL(fileURLWithPath: FileManager.default.currentDirectoryPath, isDirectory: true)
            : URL(fileURLWithPath: entry, isDirectory: true)
        let candidate = directoryURL.appendingPathComponent(executable)
        guard fileManager.isExecutableFile(atPath: candidate.path) else { continue }
        return candidate.resolvingSymlinksInPath().standardizedFileURL
    }
    return nil
}

private func installSignalHandlers(stop: @escaping @Sendable () async -> Void) -> [DispatchSourceSignal] {
    var sources: [DispatchSourceSignal] = []
    for sig in [SIGINT, SIGTERM] {
        signal(sig, SIG_IGN)
        let source = DispatchSource.makeSignalSource(signal: sig, queue: .main)
        source.setEventHandler {
            writeStderr("Received signal \(sig), shutting down gracefully…")
            Task { await stop() }
        }
        source.resume()
        sources.append(source)
    }
    return sources
}

func writeStderr(_ message: String) {
    guard let data = (message + "\n").data(using: .utf8) else { return }
    FileHandle.standardError.write(data)
}

private func exitProcess(_ status: Int32) -> Never {
    exit(status)
}

WaxMCPServerCommand.main()
#else
#if canImport(Darwin)
import Darwin
#elseif canImport(Glibc)
import Glibc
#endif
import Foundation

let message = "wax-mcp requires the MCPServer trait. Build with --traits MCPServer.\n"
if let data = message.data(using: .utf8) {
    FileHandle.standardError.write(data)
}
exit(EXIT_FAILURE)
#endif
