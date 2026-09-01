import Foundation

package enum CaptureAdmissionVerdict: String, Sendable, Equatable {
    case admit
    case quarantine
    case admitOverride = "admit_override"
}

package struct CaptureAdmissionDecision: Sendable, Equatable {
    package var verdict: CaptureAdmissionVerdict
    package var reason: String?
}

package enum CaptureAdmission {
    package static let policyVersion = "1"

    package static var isEnabled: Bool {
        ProcessInfo.processInfo.environment["WAX_CAPTURE_ADMISSION"] != "off"
    }

    package static func classify(
        content: String,
        metadata: [String: String]
    ) -> CaptureAdmissionDecision {
        guard isEnabled else {
            return CaptureAdmissionDecision(verdict: .admit, reason: nil)
        }

        if metadata["wax.capture.override"] == "admit" {
            return CaptureAdmissionDecision(verdict: .admitOverride, reason: nil)
        }

        let trimmed = content.trimmingCharacters(in: .whitespacesAndNewlines)
        let nonWhitespaceCount = content.reduce(into: 0) { count, character in
            if !character.isWhitespace {
                count += 1
            }
        }
        if trimmed.isEmpty || nonWhitespaceCount < 12 {
            return CaptureAdmissionDecision(verdict: .quarantine, reason: "degenerate_content")
        }

        if firstMatch(
            #"(?i)(I need permission to|I cannot access|I do not have access|I don't have access|I'm not able to|I am not able to|requires explicit authorization|I do not have the ability)"#,
            in: content
        ) != nil {
            return CaptureAdmissionDecision(verdict: .quarantine, reason: "agent_capability_refusal")
        }

        if firstMatch(
            #"(?i)(Operation not permitted|Permission denied|No such file or directory|command not found|Traceback \(most recent call last\))"#,
            in: content
        ) != nil {
            return CaptureAdmissionDecision(verdict: .quarantine, reason: "tool_error_artifact")
        }

        return CaptureAdmissionDecision(verdict: .admit, reason: nil)
    }

    private static func firstMatch(_ pattern: String, in text: String) -> String? {
        guard let regex = try? NSRegularExpression(pattern: pattern) else { return nil }
        let range = NSRange(text.startIndex..<text.endIndex, in: text)
        guard let match = regex.firstMatch(in: text, range: range),
              let swiftRange = Range(match.range, in: text) else {
            return nil
        }
        return String(text[swiftRange])
    }
}
