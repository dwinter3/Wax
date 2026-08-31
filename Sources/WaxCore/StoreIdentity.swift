import Crypto
import Foundation

/// A provisioning-authority-signed identity that is embedded into a Wax store.
/// Restricted brokers hold only the public verification key and therefore
/// cannot relabel a copied store.
package struct StoreIdentityClaim: Codable, Equatable, Sendable {
    package let version: Int
    package let podID: String
    package let storeID: UUID
    package let issuedAtMs: Int64
    package let issuerKeyID: String
    package let signature: String

    package init(
        version: Int,
        podID: String,
        storeID: UUID,
        issuedAtMs: Int64,
        issuerKeyID: String,
        signature: String
    ) {
        self.version = version
        self.podID = podID
        self.storeID = storeID
        self.issuedAtMs = issuedAtMs
        self.issuerKeyID = issuerKeyID
        self.signature = signature
    }

    private enum CodingKeys: String, CodingKey {
        case version
        case podID = "pod_id"
        case storeID = "store_id"
        case issuedAtMs = "issued_at_ms"
        case issuerKeyID = "issuer_key_id"
        case signature
    }
}

package struct VerifiedStoreIdentity: Equatable, Sendable {
    package let version: Int
    package let podID: String
    package let storeID: UUID
    package let issuedAtMs: Int64
    package let issuerKeyID: String

    package init(claim: StoreIdentityClaim) {
        self.version = claim.version
        self.podID = claim.podID
        self.storeID = claim.storeID
        self.issuedAtMs = claim.issuedAtMs
        self.issuerKeyID = claim.issuerKeyID
    }
}

package enum StoreIdentityAuthority {
    package static let currentVersion = 1

    package static func generateKeyPair() -> (privateKey: Data, publicKey: Data) {
        let privateKey = Curve25519.Signing.PrivateKey()
        return (privateKey.rawRepresentation, privateKey.publicKey.rawRepresentation)
    }

    package static func publicKey(fromPrivateKey rawPrivateKey: Data) throws -> Data {
        do {
            return try Curve25519.Signing.PrivateKey(rawRepresentation: rawPrivateKey)
                .publicKey.rawRepresentation
        } catch {
            throw StoreIdentityError.untrusted("invalid Ed25519 private key")
        }
    }

    package static func issue(
        podID rawPodID: String,
        privateKey rawPrivateKey: Data,
        storeID: UUID = UUID(),
        issuedAtMs: Int64 = Int64(Date().timeIntervalSince1970 * 1000)
    ) throws -> StoreIdentityClaim {
        let podID = try normalizedPodID(rawPodID)
        let privateKey: Curve25519.Signing.PrivateKey
        do {
            privateKey = try Curve25519.Signing.PrivateKey(rawRepresentation: rawPrivateKey)
        } catch {
            throw StoreIdentityError.untrusted("invalid Ed25519 private key")
        }
        let issuerKeyID = keyID(for: privateKey.publicKey.rawRepresentation)
        let unsigned = unsignedPayload(
            version: currentVersion,
            podID: podID,
            storeID: storeID,
            issuedAtMs: issuedAtMs,
            issuerKeyID: issuerKeyID
        )
        let signature: Data
        do {
            signature = try privateKey.signature(for: unsigned)
        } catch {
            throw StoreIdentityError.untrusted("could not sign store identity")
        }
        return StoreIdentityClaim(
            version: currentVersion,
            podID: podID,
            storeID: storeID,
            issuedAtMs: issuedAtMs,
            issuerKeyID: issuerKeyID,
            signature: signature.base64EncodedString()
        )
    }

    package static func verify(
        _ claim: StoreIdentityClaim,
        publicKey rawPublicKey: Data,
        expectedPodID rawExpectedPodID: String? = nil
    ) throws -> VerifiedStoreIdentity {
        guard claim.version == currentVersion else {
            throw StoreIdentityError.untrusted("unsupported identity version \(claim.version)")
        }
        let podID = try normalizedPodID(claim.podID)
        guard podID == claim.podID else {
            throw StoreIdentityError.untrusted("pod identity is not canonical")
        }
        let publicKey: Curve25519.Signing.PublicKey
        do {
            publicKey = try Curve25519.Signing.PublicKey(rawRepresentation: rawPublicKey)
        } catch {
            throw StoreIdentityError.untrusted("invalid Ed25519 public key")
        }
        let expectedKeyID = keyID(for: rawPublicKey)
        guard claim.issuerKeyID == expectedKeyID else {
            throw StoreIdentityError.untrusted("issuer key id does not match the verification key")
        }
        guard let signature = Data(base64Encoded: claim.signature), !signature.isEmpty else {
            throw StoreIdentityError.untrusted("identity signature is not valid base64")
        }
        let unsigned = unsignedPayload(
            version: claim.version,
            podID: claim.podID,
            storeID: claim.storeID,
            issuedAtMs: claim.issuedAtMs,
            issuerKeyID: claim.issuerKeyID
        )
        guard publicKey.isValidSignature(signature, for: unsigned) else {
            throw StoreIdentityError.untrusted("identity signature verification failed")
        }
        if let rawExpectedPodID {
            let expectedPodID = try normalizedPodID(rawExpectedPodID)
            guard claim.podID == expectedPodID else {
                throw StoreIdentityError.foreign(expected: expectedPodID, observed: claim.podID)
            }
        }
        return VerifiedStoreIdentity(claim: claim)
    }

    package static func encode(_ claim: StoreIdentityClaim) throws -> Data {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys, .withoutEscapingSlashes]
        return try encoder.encode(claim)
    }

    package static func decode(_ data: Data) throws -> StoreIdentityClaim {
        do {
            return try JSONDecoder().decode(StoreIdentityClaim.self, from: data)
        } catch {
            throw StoreIdentityError.untrusted("identity claim is not valid JSON")
        }
    }

    package static func keyID(for rawPublicKey: Data) -> String {
        SHA256.hash(data: rawPublicKey)
            .prefix(12)
            .map { String(format: "%02x", $0) }
            .joined()
    }

    package static func normalizedPodID(_ raw: String) throws -> String {
        let value = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !value.isEmpty, value.utf8.count <= 128 else {
            throw StoreIdentityError.untrusted("pod id must contain 1...128 UTF-8 bytes")
        }
        let allowed = CharacterSet(charactersIn: "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._:-")
        guard value.unicodeScalars.allSatisfy(allowed.contains) else {
            throw StoreIdentityError.untrusted("pod id contains unsupported characters")
        }
        return value
    }

    private static func unsignedPayload(
        version: Int,
        podID: String,
        storeID: UUID,
        issuedAtMs: Int64,
        issuerKeyID: String
    ) -> Data {
        Data(
            "wax-store-identity\nv=\(version)\npod=\(podID)\nstore=\(storeID.uuidString.lowercased())\nissued=\(issuedAtMs)\nissuer=\(issuerKeyID)\n".utf8
        )
    }
}

package enum StoreIdentityError: LocalizedError, Equatable {
    case untrusted(String)
    case foreign(expected: String, observed: String)
    case claimMismatch(expectedStoreID: UUID, observedStoreID: UUID)
    case unlabelledNonEmptyStore
    case multipleIdentityFrames

    package var errorDescription: String? {
        switch self {
        case .untrusted(let reason):
            return "store_identity_untrusted: \(reason)"
        case .foreign(let expected, let observed):
            return "foreign_store_scope: expected=\(expected) observed=\(observed)"
        case .claimMismatch(let expectedStoreID, let observedStoreID):
            return "store_identity_claim_mismatch: expected_store=\(expectedStoreID.uuidString.lowercased()) observed_store=\(observedStoreID.uuidString.lowercased())"
        case .unlabelledNonEmptyStore:
            return "unlabelled_nonempty_store: explicit offline migration is required"
        case .multipleIdentityFrames:
            return "store_identity_untrusted: multiple active identity frames"
        }
    }
}
