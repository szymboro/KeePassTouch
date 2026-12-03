import Foundation
import KeePassCore

/// A child of a group in the browser list.
enum Node: Identifiable {
    case group(DBGroup)
    case entry(Entry)

    var id: UUID {
        switch self {
        case .group(let g): return g.id
        case .entry(let e): return e.id
        }
    }

    var sortTitle: String {
        switch self {
        case .group(let g): return g.name
        case .entry(let e): return e.title
        }
    }

    var sortUsername: String {
        switch self {
        case .group(let g): return g.name
        case .entry(let e): return e.username
        }
    }

    var times: Times {
        switch self {
        case .group(let g): return g.times
        case .entry(let e): return e.times
        }
    }
}

struct NodeSorter {
    var key: SortKey
    var ascending: Bool
    var groupsFirst: Bool
    var recycleBinID: UUID?

    func sorted(_ group: DBGroup) -> [Node] {
        let nodes = group.groups.map(Node.group) + group.entries.map(Node.entry)
        return nodes.sorted(by: areInIncreasingOrder)
    }

    func sortedEntries(_ entries: [Entry]) -> [Entry] {
        entries.map(Node.entry).sorted(by: areInIncreasingOrder).compactMap {
            if case .entry(let e) = $0 { return e } else { return nil }
        }
    }

    /// Fixed position band, compared before the sort key.
    /// Groups first: regular groups (0), then the recycle bin (1), then entries (2) — i.e. the bin is the
    /// last folder, right above the entries. Mixed (groups not first): everything else (0), bin at the end (1).
    private func band(_ node: Node) -> Int {
        let isBin = recycleBinID != nil && node.id == recycleBinID
        if groupsFirst {
            if isBin { return 1 }
            if case .entry = node { return 2 }
            return 0
        }
        return isBin ? 1 : 0
    }

    private func areInIncreasingOrder(_ a: Node, _ b: Node) -> Bool {
        let bandA = band(a), bandB = band(b)
        if bandA != bandB { return bandA < bandB }
        let result: ComparisonResult
        switch key {
        case .title: result = a.sortTitle.localizedStandardCompare(b.sortTitle)
        case .username: result = a.sortUsername.localizedStandardCompare(b.sortUsername)
        case .creation: result = compare(a.times.creation, b.times.creation)
        case .modification: result = compare(a.times.lastModification, b.times.lastModification)
        case .access: result = compare(a.times.lastAccess, b.times.lastAccess)
        }
        if result == .orderedSame { return a.sortTitle.localizedStandardCompare(b.sortTitle) == .orderedAscending }
        return ascending ? result == .orderedAscending : result == .orderedDescending
    }

    private func compare(_ a: Date, _ b: Date) -> ComparisonResult {
        a < b ? .orderedAscending : (a > b ? .orderedDescending : .orderedSame)
    }
}
