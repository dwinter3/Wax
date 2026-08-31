#if MCPServer
import Foundation
import MCP
import Wax
import WaxCore

enum WaxMCPTools {
    static func register(
        on server: Server,
        brokerConfiguration: AgentBrokerConfiguration,
        structuredMemoryEnabled: Bool,
        accessPolicy: WaxMCPAccessPolicy = .unrestricted
    ) async {
        let sessionHint = MCPClientSessionHint()
        _ = await server.withMethodHandler(ListTools.self) { _ in
            ListTools.Result(
                tools: ToolSchemas.tools(
                    structuredMemoryEnabled: structuredMemoryEnabled,
                    accessPolicy: accessPolicy
                ),
                nextCursor: nil
            )
        }

        _ = await server.withMethodHandler(CallTool.self) { params in
            await handleCall(
                params: params,
                brokerConfiguration: brokerConfiguration,
                structuredMemoryEnabled: structuredMemoryEnabled,
                sessionHint: sessionHint,
                accessPolicy: accessPolicy
            )
        }
    }

    static func handleCall(
        params: CallTool.Parameters,
        brokerConfiguration: AgentBrokerConfiguration,
        structuredMemoryEnabled: Bool = true,
        sessionHint: MCPClientSessionHint? = nil,
        accessPolicy: WaxMCPAccessPolicy = .unrestricted
    ) async -> CallTool.Result {
        await executeCall(
            params: params,
            structuredMemoryEnabled: structuredMemoryEnabled,
            sessionHint: sessionHint,
            accessPolicy: accessPolicy
        ) { request in
            try await AgentBrokerClient.perform(
                request: request,
                configuration: brokerConfiguration
            )
        }
    }

    /// In-process adapter over `AgentBrokerService.handle`. Tests use this so MCP
    /// JSON mapping is exercised without a second remember/recall implementation.
    static func handleCall(
        params: CallTool.Parameters,
        broker: AgentBrokerService,
        structuredMemoryEnabled: Bool = true,
        accessPolicy: WaxMCPAccessPolicy = .unrestricted
    ) async -> CallTool.Result {
        await executeCall(
            params: params,
            structuredMemoryEnabled: structuredMemoryEnabled,
            sessionHint: nil,
            accessPolicy: accessPolicy
        ) { request in
            await broker.handle(request)
        }
    }

    private static func executeCall(
        params: CallTool.Parameters,
        structuredMemoryEnabled: Bool,
        sessionHint: MCPClientSessionHint?,
        accessPolicy: WaxMCPAccessPolicy,
        perform: (AgentBrokerRequest) async throws -> AgentBrokerResponse
    ) async -> CallTool.Result {
        do {
            if let migration = migratedName(for: params.name) {
                return errorResult(
                    message: "tool '\(params.name)' has been renamed to '\(migration)'",
                    code: "tool_renamed"
                )
            }

            var forwarded = params.arguments ?? [:]
            guard let canonicalName = AgentBrokerCommandSurface.canonicalCommand(for: params.name) else {
                throw ToolValidationError.invalid("Unknown tool '\(params.name)'.")
            }
            guard accessPolicy.allows(canonicalToolName: canonicalName) else {
                return forbiddenResult(toolName: params.name, reason: "capability is not granted to role \(accessPolicy.role.rawValue)")
            }
            if let denied = applyAccessPolicy(
                accessPolicy,
                canonicalName: canonicalName,
                arguments: &forwarded,
                sessionHint: sessionHint
            ) {
                return denied
            }

            try validateToolAvailability(name: params.name, structuredMemoryEnabled: structuredMemoryEnabled)
            try validateArgumentSurface(name: params.name, arguments: forwarded)

            if let oversize = contentLimitError(name: params.name, arguments: forwarded) {
                return oversize
            }
            injectClientCWDIfNeeded(name: params.name, arguments: &forwarded)
            injectClientSessionIfNeeded(name: params.name, arguments: &forwarded, sessionHint: sessionHint)
            let verbosity = try responseVerbosity(from: forwarded) ?? "compact"

            let response = try await perform(
                AgentBrokerRequest(
                    command: params.name,
                    arguments: forwarded.mapValues(brokerValue(from:))
                )
            )

            switch response.outcome {
            case .failure(let payload, let message):
                if let fields = payload?.objectValue,
                   let code = fields["code"]?.stringValue {
                    return structuredErrorResult(
                        message: message,
                        code: code,
                        fields: fields
                    )
                }
                return errorResult(message: message, code: errorCode(for: message))
            case .success:
                guard let payload = response.payload else {
                    return errorResult(message: "Broker returned an empty payload", code: "execution_failed")
                }
                sessionHint?.remember(name: params.name, payload: payload)
                return renderResult(name: params.name, payload: payload, verbosity: verbosity)
            }
        } catch let error as ToolValidationError {
            return errorResult(message: error.localizedDescription, code: "invalid_arguments")
        } catch {
            return errorResult(message: error.localizedDescription, code: "execution_failed")
        }
    }
}

/// Per MCP `Server` session id. HTTP creates one Server per client session; stdio has one Server.
final class MCPClientSessionHint: @unchecked Sendable {
    private let lock = NSLock()
    private var sessionID: String?

    func current() -> String? {
        lock.lock()
        defer { lock.unlock() }
        return sessionID
    }

    func remember(name: String, payload: AgentBrokerValue) {
        switch name {
        case "session_start", "session_resume", "session_open":
            if let sessionID = payload.objectValue?["session_id"]?.stringValue {
                lock.lock()
                self.sessionID = sessionID
                lock.unlock()
            }
        case "session_end", "session_close":
            if let ended = payload.objectValue?["session_id"]?.stringValue {
                lock.lock()
                if sessionID == ended {
                    sessionID = nil
                }
                lock.unlock()
            }
        default:
            break
        }
    }
}

private extension WaxMCPTools {
    static let compactPresentationKeys: Set<String> = [
        "display_text", "storePath", "store_path", "event_log_path",
    ]
    static let clientCWDCommands: Set<String> = [
        "session_start", "session_open", "remember", "memory_append", "knowledge_capture",
        "markdown_export", "recall",
    ]

    static func forbiddenResult(toolName: String, reason: String) -> CallTool.Result {
        errorResult(
            message: "forbidden: tool '\(toolName)' \(reason)",
            code: "forbidden"
        )
    }

    /// Applies immutable server-owned scope before ordinary validation. A
    /// malformed or conflicting authority argument must fail closed rather
    /// than reaching the broker under a caller-selected identity.
    static func applyAccessPolicy(
        _ policy: WaxMCPAccessPolicy,
        canonicalName: String,
        arguments: inout [String: Value],
        sessionHint: MCPClientSessionHint?
    ) -> CallTool.Result? {
        guard policy.role != .unrestricted else { return nil }

        if case .string(let scope)? = arguments["scope"],
           scope.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() == "global",
           !policy.allowGlobalRecall {
            return forbiddenResult(toolName: canonicalName, reason: "cannot widen recall to global scope")
        }

        if let project = policy.boundProject,
           let denied = applyStringBinding(
               key: "project",
               value: project,
               canonicalName: canonicalName,
               arguments: &arguments
           ) {
            return denied
        }
        if let repo = policy.boundRepo,
           let denied = applyStringBinding(
               key: "repo",
               value: repo,
               canonicalName: canonicalName,
               arguments: &arguments
           ) {
            return denied
        }

        let effectiveSessionID = policy.boundSessionID ?? sessionHint?.current().flatMap(UUID.init(uuidString:))
        if let sessionID = effectiveSessionID {
            if canonicalName == "session_start" || canonicalName == "session_open" {
                return forbiddenResult(
                    toolName: canonicalName,
                    reason: "cannot replace standing session \(sessionID.uuidString)"
                )
            }
            if AgentBrokerCommandSurface.allowedArguments(for: canonicalName)?.contains("session_id") == true {
                let expected = sessionID.uuidString
                if let supplied = arguments["session_id"] {
                    guard case .string(let raw) = supplied,
                          raw.caseInsensitiveCompare(expected) == .orderedSame else {
                        return forbiddenResult(
                            toolName: canonicalName,
                            reason: "cannot target a session other than \(expected)"
                        )
                    }
                } else {
                    arguments["session_id"] = .string(expected)
                }
            }
        } else if Self.ownershipRequiredTools.contains(canonicalName) {
            return forbiddenResult(
                toolName: canonicalName,
                reason: "requires a server-bound or MCP-owned standing session"
            )
        }
        return nil
    }

    static let ownershipRequiredTools: Set<String> = [
        "session_resume",
        "session_end",
        "session_close",
        "session_synthesize",
        "handoff",
    ]

    static func applyStringBinding(
        key: String,
        value: String,
        canonicalName: String,
        arguments: inout [String: Value]
    ) -> CallTool.Result? {
        guard AgentBrokerCommandSurface.allowedArguments(for: canonicalName)?.contains(key) == true else {
            return nil
        }
        if let supplied = arguments[key] {
            guard case .string(let raw) = supplied,
                  raw.trimmingCharacters(in: .whitespacesAndNewlines) == value else {
                return forbiddenResult(
                    toolName: canonicalName,
                    reason: "cannot override bound \(key) '\(value)'"
                )
            }
        }
        arguments[key] = .string(value)
        return nil
    }

    static func contentLimitError(name: String, arguments: [String: Value]) -> CallTool.Result? {
        guard case .string(let content)? = arguments["content"] else { return nil }
        let maxBytes = AgentBrokerService.maxContentBytes
        guard content.utf8.count > maxBytes else { return nil }
        return errorResult(
            message: "content exceeds \(maxBytes) bytes",
            code: "invalid_arguments"
        )
    }

    static func responseVerbosity(from arguments: [String: Value]) throws -> String? {
        guard let value = arguments["verbosity"] else { return nil }
        guard case .string(let raw) = value else {
            throw ToolValidationError.invalid("verbosity must be a string: compact or verbose")
        }
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard trimmed == "compact" || trimmed == "verbose" else {
            throw ToolValidationError.invalid("verbosity must be one of: compact, verbose")
        }
        return trimmed
    }

    static func injectClientCWDIfNeeded(name: String, arguments: inout [String: Value]) {
        guard clientCWDCommands.contains(name), arguments["cwd"] == nil else { return }
        arguments["cwd"] = .string(FileManager.default.currentDirectoryPath)
    }

    static func injectClientSessionIfNeeded(
        name: String,
        arguments: inout [String: Value],
        sessionHint: MCPClientSessionHint?
    ) {
        guard name == "stats", arguments["session_id"] == nil else { return }
        if let sessionID = sessionHint?.current() {
            arguments["session_id"] = .string(sessionID)
        }
    }

    static func validateToolAvailability(name: String, structuredMemoryEnabled: Bool) throws {
        guard let entry = AgentBrokerCommandSurface.entry(for: name), entry.exposure == .publicCommand else {
            throw ToolValidationError.invalid("Unknown tool '\(name)'.")
        }
        if entry.requiresStructuredMemory, !structuredMemoryEnabled {
            throw ToolValidationError.invalid("tool '\(name)' requires structured memory to be enabled")
        }
    }

    static func validateArgumentSurface(name: String, arguments: [String: Value]?) throws {
        do {
            try AgentBrokerCommandSurface.validateArgumentSurface(
                command: name,
                providedKeys: arguments.map { Set($0.keys) } ?? []
            )
        } catch {
            throw ToolValidationError.invalid(error.localizedDescription)
        }
    }

    static func migratedName(for name: String) -> String? {
        switch name {
        case "wax_memory_append": return "memory_append"
        case "wax_memory_search": return "memory_search"
        case "wax_memory_get": return "memory_get"
        case "wax_remember": return "remember"
        case "wax_recall": return "recall"
        case "wax_search": return "search"
        case "wax_session_synthesize": return "session_synthesize"
        case "wax_memory_promote": return "memory_promote"
        case "wax_promote": return "promote"
        case "wax_memory_health": return "memory_health"
        case "wax_knowledge_capture": return "knowledge_capture"
        case "wax_corpus_search": return "corpus_search"
        case "wax_stats": return "stats"
        case "wax_session_start": return "session_start"
        case "wax_session_resume": return "session_resume"
        case "wax_session_end": return "session_end"
        case "wax_session_close": return "session_close"
        case "wax_session_open": return "session_open"
        case "wax_handoff": return "handoff"
        case "wax_handoff_latest": return "handoff_latest"
        case "wax_compact_context": return "compact_context"
        case "wax_markdown_export": return "markdown_export"
        case "wax_markdown_sync": return "markdown_sync"
        case "wax_task_state_migrate": return "task_state_migrate"
        case "wax_entity_upsert": return "entity_upsert"
        case "wax_fact_assert": return "fact_assert"
        case "wax_fact_retract": return "fact_retract"
        case "wax_facts_query": return "facts_query"
        case "wax_entity_resolve": return "entity_resolve"
        default: return nil
        }
    }

    static func errorCode(for message: String) -> String {
        if message.hasPrefix("Missing required argument") || message.contains("must") || message.contains("unsupported argument") {
            return "invalid_arguments"
        }
        return "execution_failed"
    }

    static func renderResult(
        name: String,
        payload: AgentBrokerValue,
        verbosity: String? = nil
    ) -> CallTool.Result {
        let compactPayload = mcpValue(from: removingPresentationFields(
            from: payload,
            removing: compactPresentationKeys
        ))
        if verbosity == "compact" {
            let json = encodeJSON(compactPayload) ?? "{}"
            return CallTool.Result(
                content: [
                    .text(text: json, annotations: nil, _meta: nil),
                ],
                isError: false
            )
        }

        let text = payload.objectValue?["display_text"]?.stringValue

        if verbosity == "verbose" {
            let structuredPayload = mcpValue(from: removingPresentationFields(
                from: payload,
                removing: ["display_text"]
            ))
            return textWithStructuredResult(
                text: text ?? "Wax \(name) completed.",
                payload: structuredPayload
            )
        }

        return jsonResult(compactPayload)
    }

    static func removingPresentationFields(
        from payload: AgentBrokerValue,
        removing keys: Set<String>,
        preservingUserFields: Bool = false
    ) -> AgentBrokerValue {
        switch payload {
        case .object(let object):
            return .object(object.reduce(into: [:]) { result, entry in
                guard preservingUserFields || !keys.contains(entry.key) else { return }
                result[entry.key] = removingPresentationFields(
                    from: entry.value,
                    removing: keys,
                    preservingUserFields: preservingUserFields || entry.key == "metadata"
                )
            })
        case .array(let values):
            return .array(values.map {
                removingPresentationFields(
                    from: $0,
                    removing: keys,
                    preservingUserFields: preservingUserFields
                )
            })
        case .null, .bool, .int, .double, .string:
            return payload
        }
    }

    static func textWithStructuredResult(
        text: String,
        payload: Value
    ) -> CallTool.Result {
        return CallTool.Result(
            content: [
                .text(text: text, annotations: nil, _meta: nil),
            ],
            structuredContent: Optional.some(payload),
            isError: false
        )
    }

    static func jsonResult(_ value: Value) -> CallTool.Result {
        let json = encodeJSON(value) ?? "{}"
        return CallTool.Result(
            content: [
                .text(text: json, annotations: nil, _meta: nil),
            ],
            isError: false
        )
    }

    static func structuredErrorResult(
        message: String,
        code: String,
        fields: [String: AgentBrokerValue]
    ) -> CallTool.Result {
        var payload: [String: Value] = [
            "code": .string(code),
            "message": .string(message),
        ]
        for (key, value) in fields {
            if key == "code" || key == "message" { continue }
            payload[key] = mcpValue(from: value)
        }
        let json = encodeJSON(.object(payload)) ?? "{}"
        return CallTool.Result(
            content: [
                .text(text: message, annotations: nil, _meta: nil),
                .resource(resource: .text(json, uri: "wax://errors/\(code)", mimeType: "application/json")),
            ],
            isError: true
        )
    }

    static func errorResult(message: String, code: String) -> CallTool.Result {
        let payload: Value = [
            "code": .string(code),
            "message": .string(message),
        ]
        let json = encodeJSON(payload) ?? "{}"
        return CallTool.Result(
            content: [
                .text(text: message, annotations: nil, _meta: nil),
                .resource(resource: .text(json, uri: "wax://errors/\(code)", mimeType: "application/json")),
            ],
            isError: true
        )
    }

    static func encodeJSON(_ value: Value) -> String? {
        let object = toJSONObject(value)
        guard JSONSerialization.isValidJSONObject(object),
              let data = try? JSONSerialization.data(withJSONObject: object, options: [.sortedKeys, .withoutEscapingSlashes]),
              let json = String(data: data, encoding: .utf8),
              !json.isEmpty else {
            return nil
        }
        return json
    }

    static func toJSONObject(_ value: Value) -> Any {
        switch value {
        case .null:
            return NSNull()
        case .bool(let value):
            return value
        case .int(let value):
            return value
        case .double(let value):
            return value.isFinite ? value : NSNull()
        case .string(let value):
            return value
        case .data(_, let data):
            return data.base64EncodedString()
        case .array(let values):
            return values.map(toJSONObject)
        case .object(let values):
            return values.mapValues(toJSONObject)
        }
    }
}

private enum ToolValidationError: LocalizedError {
    case invalid(String)

    var errorDescription: String? {
        switch self {
        case .invalid(let message):
            return message
        }
    }
}

#endif
