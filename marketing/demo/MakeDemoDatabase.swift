import Foundation
import Testing
@testable import KeePassCore

// Temporary: writes the screenshot / App Review demo database when DEMO_DB_OUT is set.
@Test func makeDemoDatabase() throws {
    guard let out = ProcessInfo.processInfo.environment["DEMO_DB_OUT"] else { return }
    let key = CompositeKey(password: "demo-review-2026", keyFileData: nil)
    let db = Database.create(name: "Personal", key: key)

    func entry(_ title: String, _ user: String, _ url: String, icon: Int, otp: String? = nil,
               notes: String = "", daysAgo: Int = 3) -> Entry {
        var e = Entry()
        e.title = title
        e.username = user
        e.password = PasswordGenerator.generate(PasswordGenerator.Options())
        e.url = url
        e.notes = notes
        e.iconID = icon
        if let otp { e.fields["otp"] = ProtectedString(value: otp, isProtected: true) }
        let d = Date().addingTimeInterval(-Double(daysAgo) * 86_400)
        e.times = Times(creation: d, lastModification: d, lastAccess: d, locationChanged: d,
                        expiryTime: d, expires: false, usageCount: 0)
        return e
    }
    func totp(_ issuer: String, _ account: String) -> String {
        let secret = "JBSWY3DPEHPK3PXP" + String(issuer.count % 10)
        return "otpauth://totp/\(issuer):\(account)?secret=\(secret)&issuer=\(issuer)&period=30&digits=6"
    }

    var web = Group(name: "Internet")
    web.iconID = 1
    web.entries = [
        entry("Mailbox", "alex.morgan@mailbox.example", "https://mail.example.com", icon: 19,
              otp: totp("Mailbox", "alex.morgan"), daysAgo: 12),
        entry("CodeHub", "alexmorgan", "https://codehub.example.com", icon: 30,
              otp: totp("CodeHub", "alexmorgan"), daysAgo: 2),
        entry("Streamly", "alex.morgan@mailbox.example", "https://streamly.example.com", icon: 18, daysAgo: 40),
        entry("Shopwise", "alex.morgan@mailbox.example", "https://shopwise.example.com", icon: 66, daysAgo: 25),
        entry("Chirp", "@alexmorgan", "https://chirp.example.com", icon: 5, daysAgo: 60),
        entry("Cloud Drive", "alex.morgan@mailbox.example", "https://drive.example.com", icon: 27,
              otp: totp("CloudDrive", "alex.morgan"), daysAgo: 8),
    ]

    var finance = Group(name: "Finance")
    finance.iconID = 37
    finance.entries = [
        entry("Northwind Bank", "alex.morgan", "https://northwindbank.example.com", icon: 37,
              otp: totp("Northwind", "alex.morgan"), notes: "Customer number: 4471 2290", daysAgo: 5),
        entry("Brightline Card", "alex.morgan", "https://brightline.example.com", icon: 66, daysAgo: 30),
        entry("Tax Portal", "AM-889104", "https://tax.example.gov", icon: 67, daysAgo: 90),
    ]

    var work = Group(name: "Work")
    work.iconID = 59
    work.entries = [
        entry("Company VPN", "amorgan", "vpn.acme.example", icon: 3,
              otp: totp("AcmeVPN", "amorgan"), daysAgo: 1),
        entry("Acme Intranet", "amorgan", "https://intranet.acme.example", icon: 35, daysAgo: 14),
        entry("Build Server", "deploy", "ssh://ci.acme.example", icon: 29, daysAgo: 20),
    ]

    var home = Group(name: "Home")
    home.iconID = 60
    home.entries = [
        entry("Home Wi-Fi", "", "", icon: 12, notes: "Network: Morgan-5G", daysAgo: 100),
        entry("Router Admin", "admin", "http://192.168.1.1", icon: 3, daysAgo: 100),
        entry("Smart Lock", "alex.morgan@mailbox.example", "https://lock.example.com", icon: 51, daysAgo: 45),
    ]

    db.root.groups = [web, finance, work, home]
    db.root.entries = [
        entry("Passport", "", "", icon: 9, notes: "Number: X1234567\nExpires: 2031-04-18", daysAgo: 7),
    ]
    let data = try db.save(key: key)
    try data.write(to: URL(fileURLWithPath: out))
    // Round-trip check.
    let reopened = try Database.load(data: data, key: key)
    #expect(reopened.root.groups.count == 4)
    #expect(reopened.root.groups[0].entries[0].otp != nil)
}
