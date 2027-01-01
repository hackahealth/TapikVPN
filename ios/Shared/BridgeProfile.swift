// SPDX-License-Identifier: MIT
import Foundation

enum ProfileError: Error { case invalid, storage, notAvailable }

struct BridgeProfile {
    let bytes: Data
    init(_ bytes: Data) throws {
        self.bytes = bytes
        _ = try field(Int32(TAP_ENDPOINT))
    }
    func field(_ id: Int32) throws -> String {
        var buffer = [CChar](repeating: 0, count: 256)
        let result = bytes.withUnsafeBytes { p in
            tapik_profile_field(p.bindMemory(to: UInt8.self).baseAddress, bytes.count, id, &buffer, 256)
        }
        guard result == 1 else { throw ProfileError.invalid }
        return String(cString: buffer)
    }
}
