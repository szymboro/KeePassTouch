import Foundation
#if canImport(FoundationXML)
import FoundationXML
#endif

/// Parses a WebDAV `multistatus` (PROPFIND) response. Namespace-aware: matches DAV: elements
/// whatever prefix the server uses. Only `propstat` blocks with a 2xx status are used.
final class PropfindParser: NSObject, XMLParserDelegate {
    private let rootPath: String

    private var items: [WebDAVItem] = []
    private var text = ""
    private var stack: [String] = []

    // Current <response>
    private var href: String?
    private var props = Props()
    private var pending = Props()
    private var propstatOK = true

    private struct Props {
        var displayName: String?
        var isCollection = false
        var etag: String?
        var lastModified: Date?
        var contentLength: Int64?
    }

    /// - Parameter rootPath: path of the WebDAV root URL (percent-encoded or not); hrefs are made relative to it.
    init(rootPath: String) {
        self.rootPath = rootPath
    }

    func parse(_ data: Data) throws -> [WebDAVItem] {
        let parser = XMLParser(data: data)
        parser.shouldProcessNamespaces = true
        parser.delegate = self
        guard parser.parse() else {
            throw WebDAVError.invalidResponse(parser.parserError?.localizedDescription ?? "Invalid XML.")
        }
        return items
    }

    func parser(_ parser: XMLParser, didStartElement elementName: String, namespaceURI: String?,
                qualifiedName qName: String?, attributes attributeDict: [String: String] = [:]) {
        let name = Self.localName(elementName)
        stack.append(name)
        text = ""
        switch name {
        case "response":
            href = nil
            props = Props()
        case "propstat":
            pending = Props()
            propstatOK = true
        case "collection":
            if stack.contains("resourcetype") { pending.isCollection = true }
        default:
            break
        }
    }

    func parser(_ parser: XMLParser, foundCharacters string: String) {
        text += string
    }

    func parser(_ parser: XMLParser, foundCDATA CDATABlock: Data) {
        text += String(decoding: CDATABlock, as: UTF8.self)
    }

    func parser(_ parser: XMLParser, didEndElement elementName: String, namespaceURI: String?, qualifiedName qName: String?) {
        let name = Self.localName(elementName)
        let value = text.trimmingCharacters(in: .whitespacesAndNewlines)
        let inProp = stack.contains("prop")
        switch name {
        case "href" where !inProp:
            href = value
        case "displayname" where inProp:
            pending.displayName = value.isEmpty ? nil : value
        case "getetag" where inProp:
            pending.etag = Self.quotedETag(value)
        case "getlastmodified" where inProp:
            pending.lastModified = HTTPDate.parse(value)
        case "getcontentlength" where inProp:
            pending.contentLength = Int64(value)
        case "status" where stack.dropLast().last == "propstat":
            // "HTTP/1.1 200 OK"
            let parts = value.split(separator: " ")
            if parts.count >= 2, let code = Int(parts[1]) { propstatOK = (200...299).contains(code) }
        case "propstat":
            if propstatOK { merge(pending) }
        case "response":
            finishResponse()
        default:
            break
        }
        if !stack.isEmpty { stack.removeLast() }
        text = ""
    }

    private func merge(_ p: Props) {
        if let v = p.displayName { props.displayName = v }
        if p.isCollection { props.isCollection = true }
        if let v = p.etag { props.etag = v }
        if let v = p.lastModified { props.lastModified = v }
        if let v = p.contentLength { props.contentLength = v }
    }

    private func finishResponse() {
        guard let href else { return }
        let path = Self.relativePath(href: href, rootPath: rootPath)
        let lastSegment = path.split(separator: "/").last.map(String.init) ?? ""
        let name = lastSegment.isEmpty ? (props.displayName ?? "") : lastSegment
        items.append(WebDAVItem(path: path, name: name, isCollection: props.isCollection,
                                etag: props.etag, lastModified: props.lastModified,
                                contentLength: props.isCollection ? nil : props.contentLength))
    }

    /// Some servers (e.g. wsgidav) return `getetag` without the quotes that the ETag header has.
    /// Normalise to the header form so it can be sent back in If-Match / If-None-Match.
    static func quotedETag(_ value: String) -> String? {
        guard !value.isEmpty else { return nil }
        if value.hasPrefix("\"") || value.hasPrefix("W/") { return value }
        return "\"\(value)\""
    }

    private static func localName(_ name: String) -> String {
        if let colon = name.lastIndex(of: ":") { return String(name[name.index(after: colon)...]).lowercased() }
        return name.lowercased()
    }

    /// Turns an href (absolute URL or absolute path, percent-encoded) into a decoded root-relative path.
    static func relativePath(href: String, rootPath: String) -> String {
        var rawPath = href
        if let components = URLComponents(string: href), components.scheme != nil {
            rawPath = components.percentEncodedPath
        }
        let decoded = rawPath.removingPercentEncoding ?? rawPath
        let root = (rootPath.removingPercentEncoding ?? rootPath)
        let normalizedRoot = WebDAVClient.normalize(root)
        let normalizedPath = WebDAVClient.normalize(decoded)
        if normalizedRoot == "/" { return normalizedPath }
        if normalizedPath == normalizedRoot { return "/" }
        if normalizedPath.hasPrefix(normalizedRoot + "/") {
            return String(normalizedPath.dropFirst(normalizedRoot.count))
        }
        return normalizedPath
    }
}
