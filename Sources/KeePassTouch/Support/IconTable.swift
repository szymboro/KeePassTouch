import Foundation

/// The 69 standard KeePass icons (KeePassDX icon-pack order) mapped to SF Symbols.
enum IconTable {
    static let count = 69
    static let folderID = 48
    static let keyID = 0
    static let trashID = 43

    static let entries: [(name: String, symbol: String)] = [
        ("Key", "key.fill"),                                   // 0
        ("World", "globe"),                                    // 1
        ("Warning", "exclamationmark.triangle.fill"),          // 2
        ("Network server", "server.rack"),                     // 3
        ("Marked directory", "tray.full.fill"),                // 4
        ("User communication", "bubble.left.and.bubble.right.fill"), // 5
        ("Parts", "puzzlepiece.fill"),                         // 6
        ("Notepad", "note.text"),                              // 7
        ("World socket", "network"),                           // 8
        ("Identity", "person.text.rectangle.fill"),            // 9
        ("Paper ready", "doc.text.fill"),                      // 10
        ("Digicam", "camera.fill"),                            // 11
        ("IR communication", "antenna.radiowaves.left.and.right"), // 12
        ("Multi keys", "lock.rectangle.stack.fill"),           // 13
        ("Energy", "bolt.fill"),                               // 14
        ("Scanner", "scanner.fill"),                           // 15
        ("World star", "star.circle.fill"),                    // 16
        ("CD-ROM", "opticaldisc"),                             // 17
        ("Monitor", "display"),                                // 18
        ("Email", "envelope.fill"),                            // 19
        ("Configuration", "gearshape.fill"),                   // 20
        ("Clipboard ready", "doc.on.clipboard.fill"),          // 21
        ("Paper new", "doc.badge.plus"),                       // 22
        ("Screen", "rectangle.on.rectangle"),                  // 23
        ("Energy careful", "exclamationmark.octagon.fill"),    // 24
        ("Email box", "tray.fill"),                            // 25
        ("Disk", "externaldrive.fill"),                        // 26
        ("Drive", "internaldrive.fill"),                       // 27
        ("Paper Q", "doc.text.magnifyingglass"),               // 28
        ("Terminal encrypted", "terminal.fill"),               // 29
        ("Console", "chevron.left.forwardslash.chevron.right"),// 30
        ("Printer", "printer.fill"),                           // 31
        ("Program icons", "square.grid.2x2.fill"),             // 32
        ("Run", "play.circle.fill"),                           // 33
        ("Settings", "wrench.and.screwdriver.fill"),           // 34
        ("World computer", "desktopcomputer"),                 // 35
        ("Archive", "archivebox.fill"),                        // 36
        ("Homebanking", "building.columns.fill"),              // 37
        ("Drive Windows", "pc"),                               // 38
        ("Clock", "clock.fill"),                               // 39
        ("Email search", "magnifyingglass.circle.fill"),       // 40
        ("Paper flag", "flag.fill"),                           // 41
        ("Memory", "memorychip"),                              // 42
        ("Trash bin", "trash.fill"),                           // 43
        ("Note", "square.and.pencil"),                         // 44
        ("Expired", "xmark.circle.fill"),                      // 45
        ("Info", "info.circle.fill"),                          // 46
        ("Package", "shippingbox.fill"),                       // 47
        ("Folder", "folder.fill"),                             // 48
        ("Folder open", "folder"),                             // 49
        ("Folder package", "doc.zipper"),                      // 50
        ("Lock open", "lock.open.fill"),                       // 51
        ("Paper locked", "lock.doc.fill"),                     // 52
        ("Checked", "checkmark.circle.fill"),                  // 53
        ("Pen", "pencil"),                                     // 54
        ("Thumbnail", "photo.fill"),                           // 55
        ("Book", "book.fill"),                                 // 56
        ("List", "list.bullet"),                               // 57
        ("User key", "person.badge.key.fill"),                 // 58
        ("Tool", "hammer.fill"),                               // 59
        ("Home", "house.fill"),                                // 60
        ("Star", "star.fill"),                                 // 61
        ("Tux", "pawprint.fill"),                              // 62
        ("Feather", "leaf.fill"),                              // 63
        ("Apple", "apple.logo"),                               // 64
        ("Wiki", "w.circle.fill"),                             // 65
        ("Money", "dollarsign.circle.fill"),                   // 66
        ("Certificate", "rosette"),                            // 67
        ("BlackBerry", "iphone"),                              // 68
    ]

    static func symbol(for id: Int) -> String {
        entries.indices.contains(id) ? entries[id].symbol : "key.fill"
    }

    static func name(for id: Int) -> String {
        entries.indices.contains(id) ? entries[id].name : "Icon \(id)"
    }
}
