import Foundation
import WaxCore

extension MemoryOrchestrator {
    private static let storeIdentityKind = "wax_store_identity"
    private static let storeIdentityMarker = "wax.store_identity.version"

    /// Verifies the provisioning claim and binds it to an empty store, or
    /// verifies that the store's embedded claim is the exact configured claim.
    /// Non-empty legacy stores are never silently adopted.
    package func bindStoreIdentity(
        provisioningClaim: StoreIdentityClaim,
        publicKey: Data,
        expectedPodID: String
    ) async throws -> VerifiedStoreIdentity {
        let provisioned = try StoreIdentityAuthority.verify(
            provisioningClaim,
            publicKey: publicKey,
            expectedPodID: expectedPodID
        )
        let frames = await wax.frameMetasIncludingPending()
        let identityFrames = frames.filter(Self.isActiveStoreIdentityFrame)

        if identityFrames.isEmpty {
            let liveFrames = frames.filter { frame in
                frame.status == .active && frame.supersededBy == nil
            }
            guard liveFrames.isEmpty else {
                throw StoreIdentityError.unlabelledNonEmptyStore
            }
            try await installStoreIdentity(provisioningClaim)
            return provisioned
        }

        guard identityFrames.count == 1, let frame = identityFrames.first else {
            throw StoreIdentityError.multipleIdentityFrames
        }
        let embeddedData = try await wax.frameContentIncludingPending(frameId: frame.id)
        let embeddedClaim = try StoreIdentityAuthority.decode(embeddedData)
        let embedded = try StoreIdentityAuthority.verify(
            embeddedClaim,
            publicKey: publicKey,
            expectedPodID: expectedPodID
        )
        guard embedded.storeID == provisioned.storeID else {
            throw StoreIdentityError.claimMismatch(
                expectedStoreID: provisioned.storeID,
                observedStoreID: embedded.storeID
            )
        }
        guard embeddedClaim == provisioningClaim else {
            throw StoreIdentityError.untrusted("embedded identity differs from the configured signed claim")
        }
        return embedded
    }

    private func installStoreIdentity(_ claim: StoreIdentityClaim) async throws {
        let data = try StoreIdentityAuthority.encode(claim)
        var metadata = Metadata()
        metadata.entries[Self.storeIdentityMarker] = String(claim.version)
        metadata.entries["wax.store_identity.pod_id"] = claim.podID
        metadata.entries["wax.store_identity.store_id"] = claim.storeID.uuidString.lowercased()
        _ = try await session.put(
            data,
            options: FrameMetaSubset(
                kind: Self.storeIdentityKind,
                role: .system,
                metadata: metadata
            )
        )
        try await session.commit()
    }

    private static func isActiveStoreIdentityFrame(_ frame: FrameMeta) -> Bool {
        frame.status == .active &&
            frame.supersededBy == nil &&
            frame.role == .system &&
            frame.kind == storeIdentityKind &&
            frame.metadata?.entries[storeIdentityMarker] != nil
    }
}
