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

        // There is deliberately no length or emptiness rule here.
        //
        // An earlier version of this gate quarantined content below a character
        // floor. That was wrong twice over, and both were measured rather than
        // argued. First, length is anti-correlated with value in the seed corpus:
        // the junk runs 218-295 non-whitespace characters (an agent explaining at
        // length why it could not act) while legitimate content runs 48-123, and a
        // bare ticket number is 9 -- so a floor rejects precisely what this store
        // exists to remember, and it caught none of the four junk frames. Second,
        // genuinely empty content is already refused upstream ("Content must not be
        // empty"), so the rule was unreachable on the paths that matter.
        //
        // The two rules below are the ones that actually caught all four.

        if firstMatch(
            #"(?i)(I need permission to|I cannot access|I do not have access|I don't have access|I'm not able to|I am not able to|requires explicit authorization|I do not have the ability|I don't have (that|a source|a verified source)|I do not have (that|a source|a verified source)|I have no record of|no source confirming|I can't confirm|I cannot confirm)"#,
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
