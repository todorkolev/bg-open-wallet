import Foundation
#if canImport(Darwin)
import Darwin
#elseif canImport(Glibc)
import Glibc
#endif

/// Reference-type buffer backed by a single manually-managed allocation so secret bytes
/// (PINs, passphrases) are never silently duplicated by Swift `Data` copy-on-write and
/// are scrubbed in-place via a non-optimizable memory wipe on `erase()` and `deinit`.
public final class SecretBuffer: @unchecked Sendable {
    private let lock = NSLock()
    private var storage: UnsafeMutableRawBufferPointer
    private var erased = false

    public var count: Int { lock.withLock { erased ? 0 : storage.count } }
    public var isEmpty: Bool { count == 0 }
    public var isErased: Bool { lock.withLock { erased } }

    public init(utf8 string: String) {
        let utf8 = string.utf8
        let byteCount = utf8.count
        if byteCount == 0 {
            storage = UnsafeMutableRawBufferPointer(start: nil, count: 0)
            return
        }
        let allocated = UnsafeMutableRawBufferPointer.allocate(byteCount: byteCount, alignment: 1)
        let copied = utf8.withContiguousStorageIfAvailable { source -> Bool in
            if let base = source.baseAddress, let dest = allocated.baseAddress {
                dest.copyMemory(from: base, byteCount: byteCount)
                return true
            }
            return false
        } ?? false
        if !copied {
            var offset = 0
            for byte in utf8 {
                allocated.storeBytes(of: byte, toByteOffset: offset, as: UInt8.self)
                offset += 1
            }
        }
        storage = allocated
    }

    public init(data: Data) {
        if data.isEmpty {
            storage = UnsafeMutableRawBufferPointer(start: nil, count: 0)
            return
        }
        let allocated = UnsafeMutableRawBufferPointer.allocate(byteCount: data.count, alignment: 1)
        data.withUnsafeBytes { source in
            if let base = source.baseAddress, let dest = allocated.baseAddress {
                dest.copyMemory(from: base, byteCount: data.count)
            }
        }
        storage = allocated
    }

    public init(bytes: [UInt8]) {
        if bytes.isEmpty {
            storage = UnsafeMutableRawBufferPointer(start: nil, count: 0)
            return
        }
        let allocated = UnsafeMutableRawBufferPointer.allocate(byteCount: bytes.count, alignment: 1)
        bytes.withUnsafeBytes { source in
            if let base = source.baseAddress, let dest = allocated.baseAddress {
                dest.copyMemory(from: base, byteCount: bytes.count)
            }
        }
        storage = allocated
    }

    /// Provides a non-owning `Data` view over the underlying allocation.
    /// Callers must ensure this `SecretBuffer` stays alive (e.g., via `defer { buffer.erase() }`)
    /// for the entire lifetime of any operation using the returned view.
    public var unsafeUnownedDataView: Data {
        lock.withLock {
            guard !erased, let base = storage.baseAddress, storage.count > 0 else { return Data() }
            return Data(bytesNoCopy: base, count: storage.count, deallocator: .none)
        }
    }

    public func withUnsafeBytes<R>(_ body: (UnsafeRawBufferPointer) throws -> R) rethrows -> R {
        try lock.withLock {
            if erased {
                return try body(UnsafeRawBufferPointer(start: nil, count: 0))
            }
            return try body(UnsafeRawBufferPointer(storage))
        }
    }

    @inline(never)
    public func erase() {
        lock.withLock {
            guard !erased else { return }
            erased = true
            Self.secureZero(storage)
        }
    }

    deinit {
        if !erased {
            Self.secureZero(storage)
        }
        if storage.baseAddress != nil {
            storage.deallocate()
        }
    }

    @inline(never)
    private static func secureZero(_ buffer: UnsafeMutableRawBufferPointer) {
        guard let base = buffer.baseAddress, buffer.count > 0 else { return }
        #if canImport(Darwin)
        _ = memset_s(base, buffer.count, 0, buffer.count)
        #elseif canImport(Glibc)
        explicit_bzero(base, buffer.count)
        #else
        for index in 0..<buffer.count {
            buffer.storeBytes(of: UInt8(0), toByteOffset: index, as: UInt8.self)
        }
        #endif
    }
}
