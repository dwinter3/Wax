import Foundation
import WaxCore

package struct StoreIdentityRequirement: Sendable, Equatable {
    package let expectedPodID: String
    package let provisioningClaim: StoreIdentityClaim
    package let publicKey: Data

    package init(
        expectedPodID: String,
        provisioningClaim: StoreIdentityClaim,
        publicKey: Data
    ) throws {
        let normalizedPodID = try StoreIdentityAuthority.normalizedPodID(expectedPodID)
        _ = try StoreIdentityAuthority.verify(
            provisioningClaim,
            publicKey: publicKey,
            expectedPodID: normalizedPodID
        )
        self.expectedPodID = normalizedPodID
        self.provisioningClaim = provisioningClaim
        self.publicKey = publicKey
    }

    package static func load(
        expectedPodID: String,
        claimFilePath: String,
        publicKeyFilePath: String
    ) throws -> StoreIdentityRequirement {
        let claimURL = URL(fileURLWithPath: AgentBrokerPathing.expandPath(claimFilePath))
        let publicKeyURL = URL(fileURLWithPath: AgentBrokerPathing.expandPath(publicKeyFilePath))
        let claimData: Data
        let publicKey: Data
        do {
            claimData = try Data(contentsOf: claimURL)
        } catch {
            throw StoreIdentityError.untrusted("could not read claim file at \(claimURL.path)")
        }
        do {
            publicKey = try Data(contentsOf: publicKeyURL)
        } catch {
            throw StoreIdentityError.untrusted("could not read public key at \(publicKeyURL.path)")
        }
        let claim = try StoreIdentityAuthority.decode(claimData)
        return try StoreIdentityRequirement(
            expectedPodID: expectedPodID,
            provisioningClaim: claim,
            publicKey: publicKey
        )
    }
}
