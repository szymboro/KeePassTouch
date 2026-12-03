import Foundation
import CZlib

/// Minimal gzip (RFC 1952) compression on top of system zlib.
enum Gzip {
    static func compress(_ input: Data, level: Int32 = 6) throws -> Data {
        var stream = z_stream()
        // windowBits 15 + 16 => gzip wrapper.
        var status = deflateInit2_(&stream, level, Z_DEFLATED, 15 + 16, 8, Z_DEFAULT_STRATEGY,
                                   zlibVersion(), Int32(MemoryLayout<z_stream>.size))
        guard status == Z_OK else { throw DatabaseError.corruptData("deflateInit failed (\(status))") }
        defer { deflateEnd(&stream) }

        var output = Data()
        let chunkSize = 64 * 1024
        var chunk = [UInt8](repeating: 0, count: chunkSize)
        try input.withUnsafeBytes { (inBuf: UnsafeRawBufferPointer) in
            stream.next_in = UnsafeMutablePointer(mutating: inBuf.bindMemory(to: Bytef.self).baseAddress)
            stream.avail_in = uInt(inBuf.count)
            repeat {
                status = chunk.withUnsafeMutableBufferPointer { outBuf -> Int32 in
                    stream.next_out = outBuf.baseAddress
                    stream.avail_out = uInt(chunkSize)
                    let s = deflate(&stream, Z_FINISH)
                    output.append(outBuf.baseAddress!, count: chunkSize - Int(stream.avail_out))
                    return s
                }
                if status != Z_OK && status != Z_STREAM_END && status != Z_BUF_ERROR {
                    throw DatabaseError.corruptData("deflate failed (\(status))")
                }
            } while status != Z_STREAM_END
        }
        return output
    }

    static func decompress(_ input: Data) throws -> Data {
        guard !input.isEmpty else { return Data() }
        var stream = z_stream()
        // 15 + 32 => auto-detect gzip / zlib header.
        var status = inflateInit2_(&stream, 15 + 32, zlibVersion(), Int32(MemoryLayout<z_stream>.size))
        guard status == Z_OK else { throw DatabaseError.corruptData("inflateInit failed (\(status))") }
        defer { inflateEnd(&stream) }

        var output = Data()
        output.reserveCapacity(input.count * 4)
        let chunkSize = 256 * 1024
        var chunk = [UInt8](repeating: 0, count: chunkSize)
        try input.withUnsafeBytes { (inBuf: UnsafeRawBufferPointer) in
            stream.next_in = UnsafeMutablePointer(mutating: inBuf.bindMemory(to: Bytef.self).baseAddress)
            stream.avail_in = uInt(inBuf.count)
            repeat {
                status = chunk.withUnsafeMutableBufferPointer { outBuf -> Int32 in
                    stream.next_out = outBuf.baseAddress
                    stream.avail_out = uInt(chunkSize)
                    let s = inflate(&stream, Z_NO_FLUSH)
                    output.append(outBuf.baseAddress!, count: chunkSize - Int(stream.avail_out))
                    return s
                }
                switch status {
                case Z_OK:
                    continue
                case Z_STREAM_END:
                    break
                case Z_BUF_ERROR where stream.avail_in == 0:
                    throw DatabaseError.corruptData("Truncated gzip stream")
                default:
                    throw DatabaseError.corruptData("Invalid gzip data (\(status))")
                }
            } while status != Z_STREAM_END
        }
        return output
    }
}
