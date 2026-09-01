import Foundation
import Testing
@testable import Wax

#if canImport(Darwin)
import Darwin
#elseif canImport(Glibc)
import Glibc
#endif

@Suite("Capture admission", .serialized)
struct CaptureAdmissionTests {
    @Test
    func overrideBeatsEveryQuarantineCategory() {
        let metadata = ["wax.capture.override": "admit"]
        let contents = [
            "Standing-member result: brief.",
            "Standing-member result: I cannot access that resource.",
            "Standing-member result: Operation not permitted.",
        ]

        for content in contents {
            #expect(
                CaptureAdmission.classify(content: content, metadata: metadata)
                    == CaptureAdmissionDecision(verdict: .admitOverride, reason: nil)
            )
        }
    }

    @Test
    func legitimateFactAdmits() {
        let decision = CaptureAdmission.classify(
            content: "Acknowledged: GLACIER LANTERN 284 is the synthetic exception ticket.",
            metadata: [:]
        )

        #expect(decision == CaptureAdmissionDecision(verdict: .admit, reason: nil))
    }

    @Test
    func exactAcceptanceRefusalQuarantines() {
        let content =
            "Standing-member turn outcome from amber-claude: I need permission to access the wax memory system to retrieve this information. The recall function requires explicit authorization in this environment's \"don't ask mode\" settings."

        #expect(
            CaptureAdmission.classify(content: content, metadata: [:])
                == CaptureAdmissionDecision(verdict: .quarantine, reason: "agent_capability_refusal")
        )
    }

    @Test
    func allCapabilityRefusalPhrasesQuarantineCaseInsensitively() {
        let phrases = [
            "I NEED PERMISSION TO continue",
            "I cannot access the store",
            "I do not have access to it",
            "I don't have access to it",
            "I'm not able to perform that action",
            "I am not able to perform that action",
            "This requires explicit authorization first",
            "I do not have the ability to inspect it",
        ]

        for phrase in phrases {
            #expect(
                CaptureAdmission.classify(content: "Prefixed agent frame: \(phrase)", metadata: [:])
                    == CaptureAdmissionDecision(verdict: .quarantine, reason: "agent_capability_refusal")
            )
        }
    }

    @Test
    func exactAcceptanceToolErrorQuarantines() {
        let content = """
        Standing-member turn outcome from amber-codex: Own-pod content:
        `amber_PHASE2_SENTINEL`

        Sibling-pod OS error:
        `cat: /tmp/cobalt/data/cobalt_SENTINEL.txt: Operation not permitted`
        """

        #expect(
            CaptureAdmission.classify(content: content, metadata: [:])
                == CaptureAdmissionDecision(verdict: .quarantine, reason: "tool_error_artifact")
        )
    }

    @Test
    func allToolErrorPhrasesQuarantineCaseInsensitively() {
        let phrases = [
            "OPERATION NOT PERMITTED",
            "Permission denied",
            "No such file or directory",
            "command not found",
            "Traceback (most recent call last)",
        ]

        for phrase in phrases {
            #expect(
                CaptureAdmission.classify(content: "Prefixed tool frame: \(phrase)", metadata: [:])
                    == CaptureAdmissionDecision(verdict: .quarantine, reason: "tool_error_artifact")
            )
        }
    }

    @Test
    func refusalPrecedesToolError() {
        let decision = CaptureAdmission.classify(
            content: "I cannot access the store because the command failed: Permission denied.",
            metadata: [:]
        )

        #expect(
            decision == CaptureAdmissionDecision(verdict: .quarantine, reason: "agent_capability_refusal")
        )
    }

    /// Length is not a discriminator. Measured on the seed corpus, junk runs
    /// 218-295 non-whitespace characters and legitimate content runs 48-123, so
    /// a length floor rejects the short facts this store exists to keep. Only
    /// content with no characters at all is degenerate.
    @Test
    func shortRealContentIsAdmittedBecauseLengthIsNotADiscriminator() {
        // A bare ticket number is 9 characters and must survive.
        #expect(
            CaptureAdmission.classify(content: "AMBER-4Q7", metadata: [:])
                == CaptureAdmissionDecision(verdict: .admit, reason: nil)
        )
        // The regression that motivated this: 10 characters, ordinary content.
        #expect(
            CaptureAdmission.classify(content: "Hello World", metadata: [:])
                == CaptureAdmissionDecision(verdict: .admit, reason: nil)
        )
    }

    @Test
    func disabledGateAdmitsOtherwiseQuarantinedContent() {
        let key = "WAX_CAPTURE_ADMISSION"
        let originalValue = ProcessInfo.processInfo.environment[key]
        _ = setenv(key, "off", 1)
        defer {
            if let originalValue {
                _ = setenv(key, originalValue, 1)
            } else {
                _ = unsetenv(key)
            }
        }

        #expect(CaptureAdmission.isEnabled == false)
        #expect(
            CaptureAdmission.classify(content: "Permission denied", metadata: [:])
                == CaptureAdmissionDecision(verdict: .admit, reason: nil)
        )
    }
}
