import SwiftUI
import Photos
import CryptoKit
import UniformTypeIdentifiers

private struct Selection: Decodable {
    struct Row: Decodable {
        let yong, nutmy: [String]
        let bytes: Int64
        let sha256: String
    }
    let rows: [Row]
}

private struct Evidence: Codable {
    let run: UUID
    let manifest: String
    let created: Date
    let signatures: [String]
}

private struct Candidate: Codable {
    let id: String
    let modified: Date?
    let signature: String
    let files: [String]
    let keys: [String]
    let live: Bool
    let bytes: Int64
}

private struct Review: Codable {
    let items: [Candidate]
    let unresolved: Int
}

private enum AuditError: LocalizedError {
    case unsafe(String)
    var errorDescription: String? {
        if case .unsafe(let reason) = self { return reason }
        return nil
    }
}

private struct JSONDocument: FileDocument {
    static var readableContentTypes: [UTType] { [.json] }
    var data: Data
    init(data: Data) { self.data = data }
    init(configuration: ReadConfiguration) throws {
        guard let bytes = configuration.file.regularFileContents else {
            throw AuditError.unsafe("The selected file is empty.")
        }
        data = bytes
    }
    func fileWrapper(configuration: WriteConfiguration) throws -> FileWrapper {
        FileWrapper(regularFileWithContents: data)
    }
}

private func hex<D: Sequence>(_ data: D) -> String where D.Element == UInt8 {
    data.map { String(format: "%02x", $0) }.joined()
}

private func basename(_ path: String) -> String {
    (path as NSString).lastPathComponent.lowercased()
}

private final class DigestState: @unchecked Sendable {
    private let lock = NSLock()
    private var hash = SHA256()
    private var bytes: Int64 = 0

    func add(_ data: Data) {
        lock.lock()
        defer { lock.unlock() }
        hash.update(data: data)
        bytes += Int64(data.count)
    }

    func result() -> (Int64, String) {
        lock.lock()
        defer { lock.unlock() }
        return (bytes, hex(hash.finalize()))
    }
}

private func digest(_ resource: PHAssetResource) async throws -> (Int64, String) {
    let options = PHAssetResourceRequestOptions()
    options.isNetworkAccessAllowed = false
    let state = DigestState()
    return try await withCheckedThrowingContinuation { continuation in
        PHAssetResourceManager.default().requestData(
            for: resource, options: options, dataReceivedHandler: { state.add($0) },
            completionHandler: { error in
                if let error { continuation.resume(throwing: error) }
                else { continuation.resume(returning: state.result()) }
            }
        )
    }
}

private func scan(_ selection: Selection, onYong: Bool, allowed: Set<String>?,
                  progress: @escaping @Sendable (String) async -> Void) async -> Review {
    var inventory: [String: Set<String>] = [:]
    var limits: [String: Int] = [:]
    for row in selection.rows {
        for path in onYong ? row.yong : row.nutmy {
            let name = basename(path)
            let content = "\(row.bytes):\(row.sha256)"
            inventory[name, default: []].insert(content)
            limits["\(name):\(content)", default: 0] += 1
        }
    }

    var found: [Candidate] = []
    var unresolved = 0
    let assets = PHAsset.fetchAssets(with: nil)
    for i in 0..<assets.count {
        if i % 250 == 0 { await progress("Inspected \(i) of \(assets.count) Photos items") }
        let asset = assets.object(at: i)
        guard asset.sourceType == .typeUserLibrary else { continue }
        let resources = PHAssetResource.assetResources(for: asset)
        let names = resources.map { $0.originalFilename.lowercased() }
        guard names.contains(where: { inventory[$0] != nil }) else { continue }
        let live = asset.mediaSubtypes.contains(.photoLive)
        let types = resources.map { $0.type.rawValue }.sorted()
        let photo = PHAssetResourceType.photo.rawValue
        let video = PHAssetResourceType.video.rawValue
        let paired = PHAssetResourceType.pairedVideo.rawValue
        let supported = live ? types == [photo, paired].sorted() : (types == [photo] || types == [video])
        guard supported, !onYong || asset.canPerform(.delete) else {
            unresolved += 1
            continue
        }

        var parts: [String] = []
        var keys: [String] = []
        var bytes: Int64 = 0
        for (resource, name) in zip(resources, names) {
            guard let expected = inventory[name],
                  let (size, hash) = try? await digest(resource), size > 0,
                  expected.contains("\(size):\(hash)") else { break }
            parts.append("\(resource.type.rawValue):\(size):\(hash)")
            keys.append("\(name):\(size):\(hash)")
            bytes += size
        }
        let signature = parts.sorted().joined(separator: "|")
        guard parts.count == resources.count, allowed?.contains(signature) ?? true else {
            unresolved += 1
            continue
        }
        found.append(Candidate(id: asset.localIdentifier, modified: asset.modificationDate,
                               signature: signature, files: resources.map(\.originalFilename),
                               keys: keys, live: live, bytes: bytes))
    }

    guard onYong else { return Review(items: found, unresolved: unresolved) }
    var counts: [String: Int] = [:]
    for item in found {
        for key in item.keys { counts[key, default: 0] += 1 }
    }
    let eligible = found.filter { item in item.keys.allSatisfy { counts[$0, default: 0] <= limits[$0, default: 0] } }
    return Review(items: eligible, unresolved: unresolved + found.count - eligible.count)
}

@MainActor
private final class Cleanup: ObservableObject {
    @Published var message = "Import the selection manifest to start."
    @Published var busy = false
    @Published var review: Review?
    @Published var document: JSONDocument?
    @Published var exportName = ""
    @Published var showExport = false

    @AppStorage("installation") private var installation = ""
    @AppStorage("usedForNutMy") private var usedForNutMy = false
    private var selection: Selection?
    private var manifest = ""
    private var evidence: Evidence?
    private var stagedEvidence: Evidence?

    init() {
        if installation.isEmpty { installation = UUID().uuidString }
    }

    var canScan: Bool { selection != nil && !busy }
    var canReviewYong: Bool { canScan && evidence != nil && !usedForNutMy }
    var canDelete: Bool { !busy && !usedForNutMy && !(review?.items.isEmpty ?? true) && stagedEvidence != nil }

    func load(_ result: Result<URL, Error>, proof: Bool) {
        do {
            let url = try result.get()
            let accessed = url.startAccessingSecurityScopedResource()
            defer { if accessed { url.stopAccessingSecurityScopedResource() } }
            let data = try Data(contentsOf: url)
            if proof {
                evidence = try JSONDecoder().decode(Evidence.self, from: data)
                message = "NutMy report imported. Review Yong before deleting."
            } else {
                let parsed = try JSONDecoder().decode(Selection.self, from: data)
                guard parsed.rows.count == 11_408,
                      Set(parsed.rows.compactMap { $0.yong.first }).count == parsed.rows.count,
                      parsed.rows.allSatisfy({ $0.yong.count == 1 && !$0.nutmy.isEmpty && $0.bytes > 0 && $0.sha256.count == 64 })
                else { throw AuditError.unsafe("This file is not the approved 11,408-file manifest.") }
                selection = parsed
                manifest = hex(SHA256.hash(data: data))
                message = "11,408 matched file records loaded."
            }
            review = nil
            stagedEvidence = nil
        } catch { message = error.localizedDescription }
    }

    private func verify(_ proof: Evidence) throws {
        guard proof.run.uuidString.lowercased() != installation.lowercased(),
              proof.manifest == manifest,
              Date().timeIntervalSince(proof.created) >= 0,
              Date().timeIntervalSince(proof.created) < 86400,
              !proof.signatures.isEmpty else {
            throw AuditError.unsafe("Use a fresh report from NutMy with this selection.")
        }
    }

    func run(onYong: Bool) async {
        guard let selection, !busy else { return }
        busy = true
        review = nil
        stagedEvidence = nil
        defer { busy = false }
        do {
            let permission = await PHPhotoLibrary.requestAuthorization(for: .readWrite)
            guard permission == .authorized else {
                throw AuditError.unsafe("Full Photos access is required for this comparison.")
            }
            if onYong {
                guard !usedForNutMy, let evidence else { throw AuditError.unsafe("Import NutMy’s report first.") }
                try verify(evidence)
            } else {
                // An installation used to verify NutMy never offers deletion.
                usedForNutMy = true
            }
            let allowed = onYong ? evidence.map { Set($0.signatures) } : nil
            let result = await scan(selection, onYong: onYong, allowed: allowed) { [weak self] text in
                await MainActor.run { self?.message = text }
            }
            let live = result.items.filter(\.live).count
            if onYong {
                review = result
                stagedEvidence = evidence
                message = "\(result.items.count) eligible Photos items, including \(live) Live Photos. \(result.unresolved) candidates skipped."
            } else {
                guard let run = UUID(uuidString: installation) else { throw AuditError.unsafe("Installation ID unavailable.") }
                let report = Evidence(run: run, manifest: manifest, created: Date(),
                                      signatures: Array(Set(result.items.map(\.signature))).sorted())
                document = JSONDocument(data: try JSONEncoder().encode(report))
                exportName = "NutMy Photos verification"
                message = "Verified \(result.items.count) items on NutMy, including \(live) Live Photos. Export this report to Yong."
                showExport = true
            }
        } catch { message = error.localizedDescription }
    }

    func deleteFromYong() async {
        guard canDelete, let items = review?.items, let proof = stagedEvidence else { return }
        busy = true
        review = nil
        stagedEvidence = nil
        defer { busy = false }
        do {
            try verify(proof)
            guard PHPhotoLibrary.authorizationStatus(for: .readWrite) == .authorized else {
                throw AuditError.unsafe("Photos access changed. Run the review again.")
            }
            let fetched = PHAsset.fetchAssets(withLocalIdentifiers: items.map(\.id), options: nil)
            let expected = Dictionary(uniqueKeysWithValues: items.map { ($0.id, $0) })
            var targets: [PHAsset] = []
            guard fetched.count == items.count else {
                throw AuditError.unsafe("The Photos library changed. Run the review again.")
            }
            for i in 0..<fetched.count {
                let asset = fetched.object(at: i)
                guard let previous = expected[asset.localIdentifier],
                      previous.modified == asset.modificationDate,
                      asset.sourceType == .typeUserLibrary, asset.canPerform(.delete) else {
                    throw AuditError.unsafe("A selected Photos item changed. Run the review again.")
                }
                targets.append(asset)
            }
            let changes = targets as NSArray
            try await PHPhotoLibrary.shared().performChanges {
                PHAssetChangeRequest.deleteAssets(changes)
            }
            let remaining = PHAsset.fetchAssets(withLocalIdentifiers: items.map(\.id), options: nil)
            message = "Removed \(items.count - remaining.count) items from Yong’s Photos library. Review Recently Deleted before clearing it."
        } catch { message = error.localizedDescription }
    }
}

@main
struct PhotosReview: App {
    @StateObject private var state = Cleanup()
    @State private var importing = false
    @State private var proof = false
    @State private var confirming = false
    @State private var phrase = ""

    var body: some Scene {
        WindowGroup {
            NavigationStack {
                List {
                    Section {
                        Text(state.message)
                        if state.busy { ProgressView() }
                    }
                    Section("Files") {
                        Button("Import selected files") { proof = false; importing = true }
                        Button("Import NutMy report") { proof = true; importing = true }
                    }.disabled(state.busy)
                    Section("Photos checks") {
                        Button("Verify copies on NutMy") { Task { await state.run(onYong: false) } }
                            .disabled(!state.canScan)
                        Button("Review removal from Yong’s iPhone") { Task { await state.run(onYong: true) } }
                            .disabled(!state.canReviewYong)
                    }
                    if let review = state.review {
                        Section("Eligible items") {
                            Text(ByteCountFormatter.string(fromByteCount: review.items.reduce(0) { $0 + $1.bytes }, countStyle: .file))
                            ForEach(review.items, id: \.id) { item in
                                VStack(alignment: .leading) {
                                    Text(item.live ? "Live Photo" : item.files.first ?? "")
                                    if item.live { Text(item.files.joined(separator: ", ")).foregroundStyle(.secondary) }
                                }
                            }
                        }
                        Section("Confirm on Yong’s iPhone") {
                            Text("Keep iCloud Photos off on both phones. Type DELETE FROM YONG to continue.")
                            TextField("Confirmation", text: $phrase).textInputAutocapitalization(.characters)
                            Button("Delete eligible Photos items", role: .destructive) { confirming = true }
                                .disabled(!state.canDelete || phrase != "DELETE FROM YONG")
                        }
                    }
                }
                .navigationTitle("Photos Duplicate Review")
                .fileImporter(isPresented: $importing, allowedContentTypes: [.json]) { state.load($0, proof: proof) }
                .fileExporter(isPresented: $state.showExport, document: state.document,
                              contentType: .json, defaultFilename: state.exportName) { _ in }
                .confirmationDialog("Remove verified items from Yong’s Photos library?", isPresented: $confirming) {
                    Button("Delete from Yong", role: .destructive) { Task { await state.deleteFromYong() } }
                    Button("Cancel", role: .cancel) {}
                }
            }
        }
    }
}
