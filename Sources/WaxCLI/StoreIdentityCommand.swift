import ArgumentParser
import Foundation
import Wax
import WaxCore
#if canImport(Darwin)
import Darwin
#elseif canImport(Glibc)
import Glibc
#endif

struct StoreIdentityCommand: ParsableCommand {
    static let configuration = CommandConfiguration(
        commandName: "store-identity",
        abstract: "Provision and inspect signed pod/store identities",
        subcommands: [Keygen.self, Issue.self, Inspect.self]
    )
}

extension StoreIdentityCommand {
    struct Keygen: ParsableCommand {
        static let configuration = CommandConfiguration(
            commandName: "keygen",
            abstract: "Generate an Ed25519 identity issuer key pair"
        )

        @Option(name: .customLong("private-key-out"), help: "New private-key output path")
        var privateKeyOut: String

        @Option(name: .customLong("public-key-out"), help: "New public-key output path")
        var publicKeyOut: String

        func run() throws {
            let privateURL = URL(fileURLWithPath: AgentBrokerPathing.expandPath(privateKeyOut))
            let publicURL = URL(fileURLWithPath: AgentBrokerPathing.expandPath(publicKeyOut))
            guard privateURL.standardizedFileURL != publicURL.standardizedFileURL else {
                throw CLIError("private and public key outputs must be different files")
            }
            try StoreIdentityFiles.requireAbsent(privateURL)
            try StoreIdentityFiles.requireAbsent(publicURL)
            let pair = StoreIdentityAuthority.generateKeyPair()
            try StoreIdentityFiles.writeNew(pair.privateKey, to: privateURL, permissions: 0o600)
            do {
                try StoreIdentityFiles.writeNew(pair.publicKey, to: publicURL, permissions: 0o600)
            } catch {
                try? FileManager.default.removeItem(at: privateURL)
                throw error
            }
            let keyID = StoreIdentityAuthority.keyID(for: pair.publicKey)
            print("{\"issuer_key_id\":\"\(keyID)\",\"private_key\":\"\(privateURL.path)\",\"public_key\":\"\(publicURL.path)\"}")
        }
    }

    struct Issue: ParsableCommand {
        static let configuration = CommandConfiguration(
            commandName: "issue",
            abstract: "Issue a signed identity claim for one new Wax store"
        )

        @Option(name: .customLong("pod-id"), help: "Stable pod identifier")
        var podID: String

        @Option(name: .customLong("private-key-file"), help: "Ed25519 issuer private key")
        var privateKeyFile: String

        @Option(name: .customLong("output"), help: "New signed JSON claim output path")
        var output: String

        func run() throws {
            let privateURL = URL(fileURLWithPath: AgentBrokerPathing.expandPath(privateKeyFile))
            let outputURL = URL(fileURLWithPath: AgentBrokerPathing.expandPath(output))
            try StoreIdentityFiles.requirePrivateRegularFile(privateURL)
            try StoreIdentityFiles.requireAbsent(outputURL)
            let privateKey = try Data(contentsOf: privateURL)
            let claim = try StoreIdentityAuthority.issue(podID: podID, privateKey: privateKey)
            try StoreIdentityFiles.writeNew(
                StoreIdentityAuthority.encode(claim),
                to: outputURL,
                permissions: 0o600
            )
            print("{\"pod_id\":\"\(claim.podID)\",\"store_id\":\"\(claim.storeID.uuidString.lowercased())\",\"issuer_key_id\":\"\(claim.issuerKeyID)\",\"claim\":\"\(outputURL.path)\"}")
        }
    }

    struct Inspect: ParsableCommand {
        static let configuration = CommandConfiguration(
            commandName: "inspect",
            abstract: "Verify and print a signed store identity claim"
        )

        @Option(name: .customLong("claim-file"), help: "Signed JSON identity claim")
        var claimFile: String

        @Option(name: .customLong("public-key-file"), help: "Ed25519 issuer public key")
        var publicKeyFile: String

        func run() throws {
            let claimURL = URL(fileURLWithPath: AgentBrokerPathing.expandPath(claimFile))
            let publicURL = URL(fileURLWithPath: AgentBrokerPathing.expandPath(publicKeyFile))
            let claim = try StoreIdentityAuthority.decode(Data(contentsOf: claimURL))
            let verified = try StoreIdentityAuthority.verify(
                claim,
                publicKey: Data(contentsOf: publicURL)
            )
            print("{\"identity_version\":\(verified.version),\"pod_id\":\"\(verified.podID)\",\"store_id\":\"\(verified.storeID.uuidString.lowercased())\",\"issuer_key_id\":\"\(verified.issuerKeyID)\",\"scope_verified\":true}")
        }
    }
}

private enum StoreIdentityFiles {
    static func requireAbsent(_ url: URL) throws {
        guard !FileManager.default.fileExists(atPath: url.path) else {
            throw CLIError("refusing to overwrite existing file at \(url.path)")
        }
    }

    static func requirePrivateRegularFile(_ url: URL) throws {
        let values = try url.resourceValues(forKeys: [.isRegularFileKey])
        guard values.isRegularFile == true else {
            throw CLIError("identity private key is not a regular file: \(url.path)")
        }
        let attributes = try FileManager.default.attributesOfItem(atPath: url.path)
        let mode = (attributes[.posixPermissions] as? NSNumber)?.intValue ?? 0o777
        guard mode & 0o077 == 0 else {
            throw CLIError("identity private key must not be accessible by group or other users: \(url.path)")
        }
    }

    static func writeNew(_ data: Data, to url: URL, permissions: Int) throws {
        try requireAbsent(url)
        let parent = url.deletingLastPathComponent()
        if !FileManager.default.fileExists(atPath: parent.path) {
            try FileManager.default.createDirectory(
                at: parent,
                withIntermediateDirectories: true,
                attributes: [.posixPermissions: 0o700]
            )
        }
        let descriptor = open(url.path, O_WRONLY | O_CREAT | O_EXCL, mode_t(permissions))
        guard descriptor >= 0 else {
            throw CLIError("could not create identity file at \(url.path): \(String(cString: strerror(errno)))")
        }
        let handle = FileHandle(fileDescriptor: descriptor, closeOnDealloc: true)
        do {
            try handle.write(contentsOf: data)
            try handle.synchronize()
            try handle.close()
        } catch {
            try? handle.close()
            try? FileManager.default.removeItem(at: url)
            throw error
        }
    }
}
