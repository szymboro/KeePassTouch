import Foundation
#if canImport(FoundationXML)
import FoundationXML
#endif

/// Lightweight DOM node built with Foundation's XMLParser.
final class XNode {
    let name: String
    var attributes: [String: String]
    var text: String = ""
    var children: [XNode] = []
    /// Decrypted bytes of a `Protected="True"` element (set by the KDBX reader).
    var protectedData: Data?

    init(name: String, attributes: [String: String]) {
        self.name = name
        self.attributes = attributes
    }

    func child(_ name: String) -> XNode? { children.first { $0.name == name } }
    func children(_ name: String) -> [XNode] { children.filter { $0.name == name } }

    var raw: RawXMLElement {
        RawXMLElement(name: name, attributes: attributes.sorted { $0.key < $1.key }.map { ($0.key, $0.value) },
                      text: children.isEmpty ? text : "", children: children.map { $0.raw })
    }

    /// Pre-order traversal (document order).
    func forEachInDocumentOrder(_ body: (XNode) throws -> Void) rethrows {
        try body(self)
        for c in children { try c.forEachInDocumentOrder(body) }
    }
}

final class XMLTreeBuilder: NSObject, XMLParserDelegate {
    private var stack: [XNode] = []
    private(set) var root: XNode?
    private var error: Error?

    static func parse(_ data: Data) throws -> XNode {
        let parser = XMLParser(data: data)
        let builder = XMLTreeBuilder()
        parser.delegate = builder
        parser.shouldProcessNamespaces = false
        parser.shouldResolveExternalEntities = false
        let ok = parser.parse()
        if let e = builder.error { throw e }
        guard ok, let root = builder.root else {
            let reason = parser.parserError.map { "\($0)" } ?? "unknown"
            throw DatabaseError.corruptData("XML parse error: \(reason)")
        }
        return root
    }

    func parser(_ parser: XMLParser, didStartElement elementName: String, namespaceURI: String?,
                qualifiedName qName: String?, attributes attributeDict: [String: String] = [:]) {
        let node = XNode(name: elementName, attributes: attributeDict)
        if let parent = stack.last {
            parent.children.append(node)
        } else if root == nil {
            root = node
        }
        stack.append(node)
    }

    func parser(_ parser: XMLParser, didEndElement elementName: String, namespaceURI: String?,
                qualifiedName qName: String?) {
        if let node = stack.popLast(), !node.children.isEmpty {
            // Mixed whitespace between children is irrelevant.
            node.text = ""
        }
    }

    func parser(_ parser: XMLParser, foundCharacters string: String) {
        stack.last?.text += string
    }

    func parser(_ parser: XMLParser, foundCDATA CDATABlock: Data) {
        stack.last?.text += String(decoding: CDATABlock, as: UTF8.self)
    }

    func parser(_ parser: XMLParser, parseErrorOccurred parseError: Error) {
        if error == nil { error = DatabaseError.corruptData("XML parse error: \(parseError.localizedDescription)") }
    }
}

/// String-building XML writer with escaping.
struct XMLWriter {
    private(set) var output: String = ""
    private var depth = 0

    init() {
        output.reserveCapacity(64 * 1024)
        output += "<?xml version=\"1.0\" encoding=\"utf-8\" standalone=\"yes\"?>\n"
    }

    private mutating func indent() {
        for _ in 0..<depth { output += "\t" }
    }

    mutating func open(_ name: String, _ attrs: [(String, String)] = []) {
        indent()
        output += "<" + name
        for (k, v) in attrs { output += " \(k)=\"\(XMLWriter.escape(v, attribute: true))\"" }
        output += ">\n"
        depth += 1
    }

    mutating func close(_ name: String) {
        depth -= 1
        indent()
        output += "</" + name + ">\n"
    }

    mutating func element(_ name: String, _ text: String, _ attrs: [(String, String)] = []) {
        indent()
        output += "<" + name
        for (k, v) in attrs { output += " \(k)=\"\(XMLWriter.escape(v, attribute: true))\"" }
        if text.isEmpty {
            output += "/>\n"
        } else {
            output += ">" + XMLWriter.escape(text, attribute: false) + "</" + name + ">\n"
        }
    }

    mutating func raw(_ e: RawXMLElement) {
        if e.children.isEmpty {
            element(e.name, e.text, e.attributes)
        } else {
            open(e.name, e.attributes)
            for c in e.children { raw(c) }
            close(e.name)
        }
    }

    /// Escapes XML special characters and strips characters not allowed in XML 1.0.
    static func escape(_ s: String, attribute: Bool) -> String {
        var needsWork = false
        for u in s.unicodeScalars {
            switch u {
            case "<", ">", "&", "\"", "'", "\r": needsWork = true
            default:
                if !isValidXMLChar(u) { needsWork = true }
            }
            if needsWork { break }
            if attribute && (u == "\n" || u == "\t") { needsWork = true; break }
        }
        if !needsWork { return s }
        var out = String.UnicodeScalarView()
        for u in s.unicodeScalars {
            switch u {
            case "<": out.append(contentsOf: "&lt;".unicodeScalars)
            case ">": out.append(contentsOf: "&gt;".unicodeScalars)
            case "&": out.append(contentsOf: "&amp;".unicodeScalars)
            case "\"": out.append(contentsOf: "&quot;".unicodeScalars)
            case "'": out.append(contentsOf: "&apos;".unicodeScalars)
            case "\r": out.append(contentsOf: "&#xD;".unicodeScalars)
            case "\n" where attribute: out.append(contentsOf: "&#xA;".unicodeScalars)
            case "\t" where attribute: out.append(contentsOf: "&#x9;".unicodeScalars)
            default:
                if isValidXMLChar(u) { out.append(u) }
            }
        }
        return String(out)
    }

    static func isValidXMLChar(_ u: Unicode.Scalar) -> Bool {
        let v = u.value
        return v == 0x9 || v == 0xA || v == 0xD || (v >= 0x20 && v <= 0xD7FF)
            || (v >= 0xE000 && v <= 0xFFFD) || (v >= 0x10000 && v <= 0x10FFFF)
    }
}
