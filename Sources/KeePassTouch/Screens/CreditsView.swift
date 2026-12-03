import SwiftUI

/// A third-party component (or source of ported logic) acknowledged in Credits & Licenses.
struct CreditItem: Identifiable, Hashable {
    let name: String
    let author: String
    let license: String
    let usage: String
    let licenseSummary: String
    let projectURL: URL
    let licenseURL: URL
    var id: String { name }
}

extension CreditItem {
    private static let gplv3Summary = """
        A copyleft license: you may use, study, share and modify the software. Distributed copies and \
        derived works must be licensed under the GPL as well, with their source code made available. \
        The software is provided without warranty.
        """

    static let all: [CreditItem] = [
        CreditItem(
            name: "KeePassDX",
            author: "Kunzisoft and contributors",
            license: "GNU GPL v3",
            usage: "Open source KeePass client for Android. Much of KeePassTouch's database, OTP, password generator and merge logic was ported from its source code.",
            licenseSummary: gplv3Summary,
            projectURL: URL(string: "https://github.com/Kunzisoft/KeePassDX")!,
            licenseURL: URL(string: "https://www.gnu.org/licenses/gpl-3.0.html")!),
        CreditItem(
            name: "Argon2 reference implementation",
            author: "Daniel Dinu, Dmitry Khovratovich, Jean-Philippe Aumasson, Samuel Neves",
            license: "CC0 1.0 or Apache 2.0",
            usage: "Argon2d / Argon2id key derivation, including the bundled BLAKE2b code (vendored C sources).",
            licenseSummary: """
                Dual licensed, at your option: CC0 1.0 Universal (a public domain dedication, no conditions) \
                or the Apache License 2.0 (permissive; keep copyright and license notices, state changes, \
                includes a patent grant). Provided without warranty.
                """,
            projectURL: URL(string: "https://github.com/P-H-C/phc-winner-argon2")!,
            licenseURL: URL(string: "https://creativecommons.org/publicdomain/zero/1.0/")!),
        CreditItem(
            name: "swift-crypto",
            author: "Apple Inc.",
            license: "Apache 2.0",
            usage: "SHA-256/512, HMAC and AES primitives used by the KDBX engine.",
            licenseSummary: apacheSummary,
            projectURL: URL(string: "https://github.com/apple/swift-crypto")!,
            licenseURL: URL(string: "https://www.apache.org/licenses/LICENSE-2.0")!),
        CreditItem(
            name: "swift-asn1",
            author: "Apple Inc.",
            license: "Apache 2.0",
            usage: "Dependency of swift-crypto.",
            licenseSummary: apacheSummary,
            projectURL: URL(string: "https://github.com/apple/swift-asn1")!,
            licenseURL: URL(string: "https://www.apache.org/licenses/LICENSE-2.0")!),
        CreditItem(
            name: "zlib",
            author: "Jean-loup Gailly and Mark Adler",
            license: "zlib License",
            usage: "Gzip compression of database contents (system library).",
            licenseSummary: """
                A permissive license: the software may be used for any purpose, including commercial \
                applications, and altered and redistributed freely, provided its origin is not \
                misrepresented, altered versions are marked as such, and the notice is kept in source \
                distributions. Provided without warranty.
                """,
            projectURL: URL(string: "https://zlib.net")!,
            licenseURL: URL(string: "https://zlib.net/zlib_license.html")!),
        CreditItem(
            name: "Twofish",
            author: "Bruce Schneier, John Kelsey, Doug Whiting, David Wagner, Chris Hall, Niels Ferguson",
            license: "Public domain algorithm",
            usage: "KeePassTouch's own Swift implementation of the Twofish cipher, written from the published specification.",
            licenseSummary: """
                Twofish is unpatented and placed in the public domain by its designers; anyone may \
                implement and use it free of charge. The implementation in KeePassTouch is part of \
                KeePassTouch and covered by its license.
                """,
            projectURL: URL(string: "https://www.schneier.com/academic/twofish/")!,
            licenseURL: URL(string: "https://www.schneier.com/academic/twofish/")!),
        CreditItem(
            name: "KeePassXC",
            author: "KeePassXC Team",
            license: "GNU GPL v2 or v3",
            usage: "Used as a reference for YubiKey challenge-response key derivation and database merge compatibility.",
            licenseSummary: """
                Copyleft licenses (GPL version 2 or 3, at your option): you may use, study, share and \
                modify the software; distributed derived works must remain under the GPL with source \
                available. Provided without warranty.
                """,
            projectURL: URL(string: "https://keepassxc.org")!,
            licenseURL: URL(string: "https://github.com/keepassxreboot/keepassxc/blob/develop/COPYING")!),
    ]

    private static let apacheSummary = """
        A permissive license: you may use, modify and distribute the software, including in proprietary \
        products, provided you keep the copyright and license notices and state significant changes. \
        Includes an express patent grant. Provided without warranty.
        """
}

/// Credits & Licenses: KeePassTouch's own license and the third-party components it uses.
struct CreditsView: View {
    var body: some View {
        List {
            Section {
                VStack(alignment: .leading, spacing: 6) {
                    Text("KeePassTouch").font(.headline)
                    Text("Free and open source software, licensed under the GNU General Public License v3 (GPL-3.0-or-later), as it derives from GPLv3 code.")
                        .font(.footnote)
                        .foregroundStyle(.secondary)
                }
                .padding(.vertical, 2)
                Link(destination: URL(string: "https://www.gnu.org/licenses/gpl-3.0.html")!) {
                    Label("GNU GPL v3", systemImage: "doc.text")
                }
            } header: {
                Text("License")
            }

            Section {
                ForEach(CreditItem.all) { item in
                    NavigationLink {
                        CreditDetailView(item: item)
                    } label: {
                        VStack(alignment: .leading, spacing: 2) {
                            Text(item.name)
                            Text(item.license)
                                .font(.caption)
                                .foregroundStyle(.secondary)
                        }
                    }
                }
            } header: {
                Text("Third-party components")
            } footer: {
                Text("Third-party names and trademarks belong to their respective owners. KeePassTouch is an independent project and not affiliated with or endorsed by them.")
            }
        }
        .navigationTitle("Credits & Licenses")
        .navigationBarTitleDisplayMode(.inline)
    }
}

struct CreditDetailView: View {
    let item: CreditItem

    var body: some View {
        Form {
            Section {
                LabeledContent("Author", value: item.author)
                LabeledContent("License", value: item.license)
            }
            Section("Used for") {
                Text(item.usage)
            }
            Section("License summary") {
                Text(item.licenseSummary)
                    .font(.callout)
                Link(destination: item.licenseURL) {
                    Label("Full license text", systemImage: "doc.text")
                }
            }
            Section {
                Link(destination: item.projectURL) {
                    Label("Project website", systemImage: "safari")
                }
            }
        }
        .navigationTitle(item.name)
        .navigationBarTitleDisplayMode(.inline)
    }
}
