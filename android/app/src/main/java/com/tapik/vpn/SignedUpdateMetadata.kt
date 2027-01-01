package com.tapik.vpn

import java.nio.ByteBuffer
import java.nio.charset.CodingErrorAction
import java.security.GeneralSecurityException
import java.security.KeyFactory
import java.security.MessageDigest
import java.security.ProviderException
import java.security.Signature
import java.security.spec.X509EncodedKeySpec
import java.util.Base64
import java.util.Collections

/**
 * Isolated TSLS schema-1 verifier. No network, installer, persistent store or legacy fallback.
 *
 * Callers must provision a trusted public key and sequence floor externally, persist [Floor]
 * atomically and authenticate its storage before activation. This class is not yet wired to the
 * Android updater. It uses the platform Ed25519 provider only and fails closed if unavailable.
 */
object SignedUpdateMetadata {
    const val MAX_METADATA = 256 * 1024
    const val MAX_SEQUENCE = 9_007_199_254_740_991L
    private const val MAX_ARTIFACT = 2L * 1024 * 1024 * 1024
    private const val MAX_VALIDITY = 31L * 86400
    private val hex = Regex("[0-9a-f]{64}")
    private val ver = Regex("(?:0|[1-9][0-9]{0,8})\\.(?:0|[1-9][0-9]{0,8})\\.(?:0|[1-9][0-9]{0,8})")
    private val name = Regex("[A-Za-z0-9][A-Za-z0-9._-]{0,127}")
    private val components = mapOf("server" to ".zip", "windows" to ".zip", "linux" to ".zip",
        "android" to ".apk", "chrome" to ".zip")
    // RFC 8410 Ed25519 SubjectPublicKeyInfo (algorithm OID 1.3.101.112, no parameters).
    private val ed25519Spki = byteArrayOf(0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00)

    class TrustException(message: String) : Exception(message)
    private fun fail(message: String): Nothing = throw TrustException(message)

    class TrustPolicy private constructor(internal val encodedKey: String, val minimumSequence: Long) {
        internal fun rawKey(): ByteArray = decodeBase64(encodedKey, 32)
        companion object {
            /** Strict, externally provisioned schema: public_key (Base64 raw key), minimum_sequence. */
            fun parse(data: ByteArray): TrustPolicy {
                val policy = objectValue(StrictJson.parse(data))
                fields(policy, "public_key", "minimum_sequence")
                val key = string(policy["public_key"])
                decodeBase64(key, 32)
                val floor = integer(policy["minimum_sequence"], 1, MAX_SEQUENCE)
                return TrustPolicy(key, floor)
            }
        }
    }

    /** Immutable verified artifact identity. The download must still check its actual bytes. */
    data class Artifact(val component: String, val version: String, val fileName: String, val size: Long, val sha256: String)
    class Release internal constructor(val sequence: Long, val version: String, val notes: String,
        val artifacts: Map<String, Artifact>, val payloadSha256: String)

    /**
     * Pure state value for a trusted atomic store. A missing or damaged persisted state must fail
     * closed in future runtime wiring. initialFloor() is an explicit owner bootstrap, never recovery.
     */
    data class Floor(val keyFingerprint: String, val initialMinimum: Long, val highest: Long, val payloadSha256: String?)
    data class Accepted(val release: Release, val nextFloor: Floor)

    /** Filename choice only. An enabled but malformed/missing policy must never be passed as null. */
    fun manifestName(optedIn: Boolean, policy: TrustPolicy?): String {
        if (optedIn) {
            if (policy == null) fail("signed update trust policy missing")
            return "latest.signed.json"
        }
        if (policy != null) fail("signed trust policy cannot silently select unsigned updates")
        return "latest.json"
    }

    fun initialFloor(policy: TrustPolicy): Floor =
        Floor(sha256(policy.rawKey()), policy.minimumSequence, policy.minimumSequence - 1, null)

    /**
     * Verify before accepting metadata. The returned state must be saved durably under a
     * process-wide transaction before using this release. This method itself performs no I/O.
     */
    fun acceptDiscovery(data: ByteArray, policy: TrustPolicy, current: Floor, nowSeconds: Long): Accepted {
        checkFloor(policy, current)
        val release = verifyEnvelope(data, policy, nowSeconds)
        if (release.sequence < current.highest) fail("release below accepted sequence floor")
        if (release.sequence == current.highest) {
            if (release.payloadSha256 != current.payloadSha256) fail("conflicting accepted release sequence")
            return Accepted(release, current)
        }
        return Accepted(release, current.copy(highest = release.sequence, payloadSha256 = release.payloadSha256))
    }

    /** Selection must reverify the exact accepted signed bytes; it cannot advance the state. */
    fun selectCurrentAndroid(data: ByteArray, policy: TrustPolicy, current: Floor, installedVersion: String,
                             nowSeconds: Long): Artifact? {
        checkFloor(policy, current)
        val release = verifyEnvelope(data, policy, nowSeconds)
        if (release.sequence != current.highest || release.payloadSha256 != current.payloadSha256)
            fail("release metadata is not the current accepted payload")
        val installed = version(installedVersion)
        val artifact = release.artifacts["android"] ?: return null
        return if (compare(version(artifact.version), installed) > 0) artifact else null
    }

    /** Bound final byte count and hash against a verified Android artifact. No install is performed. */
    fun checkAndroidArtifact(artifact: Artifact, receivedSize: Long, receivedSha256: String) {
        if (artifact.component != "android" || artifact.size != receivedSize || artifact.sha256 != receivedSha256)
            fail("Android artifact does not match signed identity, size or digest")
    }

    private fun checkFloor(policy: TrustPolicy, floor: Floor) {
        if (floor.keyFingerprint != sha256(policy.rawKey()) ||
            floor.initialMinimum !in 1..MAX_SEQUENCE || floor.highest !in (floor.initialMinimum - 1)..MAX_SEQUENCE ||
            (floor.highest == floor.initialMinimum - 1 && floor.payloadSha256 != null) ||
            (floor.highest >= floor.initialMinimum && (floor.payloadSha256 == null || !hex.matches(floor.payloadSha256)))) {
            fail("trusted release state invalid or key rotation not authorized")
        }
    }

    /** Verify the original schema-1 payload bytes, not reserialized JSON. */
    fun verifyEnvelope(data: ByteArray, policy: TrustPolicy, nowSeconds: Long): Release {
        val envelope = objectValue(StrictJson.parse(data))
        fields(envelope, "payload", "signature")
        val raw = decodeBase64(string(envelope["payload"]))
        val signature = decodeBase64(string(envelope["signature"]), 64)
        if (raw.size > MAX_METADATA) fail("metadata exceeds size limit")
        try {
            val key = KeyFactory.getInstance("Ed25519")
                .generatePublic(X509EncodedKeySpec(ed25519Spki + policy.rawKey()))
            val verifier = Signature.getInstance("Ed25519")
            verifier.initVerify(key)
            verifier.update(raw)
            if (!verifier.verify(signature)) fail("release signature is not trusted")
        } catch (_: GeneralSecurityException) {
            fail("Ed25519 verification unavailable or signature invalid")
        } catch (_: ProviderException) {
            fail("Ed25519 verification provider failed")
        }
        val payload = objectValue(StrictJson.parse(raw))
        fields(payload, "schema", "product", "channel", "sequence", "issued_at", "expires_at", "version", "notes", "files")
        if (payload["schema"] != 1L || payload["product"] != "TapikVPN" || payload["channel"] != "stable")
            fail("invalid release schema, product or channel")
        val sequence = integer(payload["sequence"], policy.minimumSequence, MAX_SEQUENCE)
        if (nowSeconds !in 1..MAX_SEQUENCE) fail("invalid verification clock")
        val issued = integer(payload["issued_at"], 1, nowSeconds)
        integer(payload["expires_at"], nowSeconds + 1, issued + MAX_VALIDITY)
        val releaseVersion = string(payload["version"])
        val releaseParts = version(releaseVersion)
        val notes = string(payload["notes"])
        if (notes.codePointCount(0, notes.length) > 32768) fail("invalid release notes")
        val files = objectValue(payload["files"])
        if (files.isEmpty() || files.keys.any { it !in components }) fail("invalid artifact components")
        val artifacts = LinkedHashMap<String, Artifact>()
        val names = HashSet<String>()
        for ((component, dataEntry) in files) {
            val entry = objectValue(dataEntry)
            fields(entry, "component", "version", "name", "size", "sha256")
            val componentVersion = string(entry["version"])
            if (entry["component"] != component || compare(version(componentVersion), releaseParts) > 0)
                fail("artifact component or version mismatch")
            val fileName = string(entry["name"])
            if (!name.matches(fileName) || !fileName.endsWith(components.getValue(component)) ||
                !names.add(fileName.lowercase(java.util.Locale.ROOT))) fail("invalid or duplicate artifact filename")
            val size = integer(entry["size"], 1, MAX_ARTIFACT)
            val sha = string(entry["sha256"])
            if (!hex.matches(sha)) fail("invalid artifact SHA-256")
            artifacts[component] = Artifact(component, componentVersion, fileName, size, sha)
        }
        return Release(sequence, releaseVersion, notes, Collections.unmodifiableMap(artifacts), sha256(raw))
    }

    private fun version(value: String): List<Int> {
        if (!ver.matches(value)) fail("expected strict x.y.z release version")
        return value.split('.').map { it.toInt() }
    }
    private fun compare(a: List<Int>, b: List<Int>): Int {
        for (i in 0..2) if (a[i] != b[i]) return a[i].compareTo(b[i])
        return 0
    }
    private fun decodeBase64(value: String, length: Int? = null): ByteArray {
        val raw = try { Base64.getDecoder().decode(value) }
                  catch (_: IllegalArgumentException) { fail("invalid base64") }
        if (Base64.getEncoder().encodeToString(raw) != value || (length != null && raw.size != length))
            fail("invalid base64 encoding or length")
        return raw
    }
    private fun sha256(data: ByteArray): String = MessageDigest.getInstance("SHA-256").digest(data)
        .joinToString("") { "%02x".format(java.util.Locale.ROOT, it.toInt() and 0xff) }

    @Suppress("UNCHECKED_CAST")
    private fun objectValue(value: Any?): Map<String, Any> = value as? Map<String, Any>
        ?: fail("metadata field must be an object")
    private fun fields(value: Map<String, Any>, vararg names: String) {
        if (value.keys != names.toSet()) fail("unexpected or missing metadata fields")
    }
    private fun string(value: Any?): String = value as? String ?: fail("metadata field must be a string")
    private fun integer(value: Any?, min: Long, max: Long): Long =
        (value as? Long)?.takeIf { it in min..max } ?: fail("invalid metadata integer")

    /**
     * Schema-specific strict JSON reader. The TSLS schema admits only object, string and integer
     * values, not arrays, booleans, null or floats. Duplicate keys (including escaped equivalents),
     * invalid UTF-8, unpaired surrogates, excess depth and trailing values are rejected.
     * Avoids org.json's permissive coercions and permits pure-JVM fixture tests.
     */
    private class StrictJson(private val text: String) {
        private var pos = 0
        companion object {
            fun parse(bytes: ByteArray): Any {
                if (bytes.size > MAX_METADATA) fail("metadata exceeds size limit")
                val text = try {
                    Charsets.UTF_8.newDecoder().onMalformedInput(CodingErrorAction.REPORT)
                        .onUnmappableCharacter(CodingErrorAction.REPORT).decode(ByteBuffer.wrap(bytes)).toString()
                } catch (_: java.nio.charset.CharacterCodingException) { fail("invalid metadata UTF-8") }
                val parser = StrictJson(text)
                val value = parser.value(0)
                parser.whitespace()
                if (parser.pos != text.length) fail("trailing metadata")
                return value
            }
        }

        private fun whitespace() {
            while (pos < text.length && text[pos] in " \t\r\n") pos++
        }
        private fun take(c: Char): Boolean {
            whitespace()
            if (pos < text.length && text[pos] == c) { pos++; return true }
            return false
        }
        private fun expect(c: Char) {
            if (!take(c)) fail("invalid metadata JSON")
        }
        private fun value(depth: Int): Any {
            if (depth > 16) fail("metadata nesting too deep")
            whitespace()
            if (pos >= text.length) fail("truncated metadata")
            return when (text[pos]) {
                '{' -> obj(depth)
                '"' -> readString()
                '-', in '0'..'9' -> readNumber()
                else -> fail("unsupported metadata JSON value")
            }
        }
        private fun obj(depth: Int): Map<String, Any> {
            expect('{')
            val result = LinkedHashMap<String, Any>()
            if (take('}')) return result
            while (true) {
                whitespace()
                val key = readString()
                if (result.containsKey(key)) fail("duplicate metadata JSON key")
                expect(':')
                result[key] = value(depth + 1)
                if (take('}')) return result
                expect(',')
            }
        }
        private fun readNumber(): Long {
            val start = pos
            if (text[pos] == '-') pos++
            if (pos >= text.length || text[pos] !in '0'..'9') fail("invalid metadata number")
            if (text[pos] == '0') {
                pos++
                if (pos < text.length && text[pos] in '0'..'9') fail("leading zero in metadata number")
            } else {
                while (pos < text.length && text[pos] in '0'..'9') pos++
            }
            return text.substring(start, pos).toLongOrNull() ?: fail("metadata integer out of range")
        }
        private fun readString(): String {
            if (pos >= text.length || text[pos++] != '"') fail("expected JSON string")
            val out = StringBuilder()
            while (pos < text.length) {
                val c = text[pos++]
                if (c == '"') {
                    val result = out.toString()
                    var i = 0
                    while (i < result.length) {
                        if (Character.isHighSurrogate(result[i])) {
                            if (++i >= result.length || !Character.isLowSurrogate(result[i])) fail("unpaired metadata surrogate")
                        } else if (Character.isLowSurrogate(result[i])) fail("unpaired metadata surrogate")
                        i++
                    }
                    return result
                }
                if (c < ' ') fail("unescaped metadata control character")
                if (c != '\\') { out.append(c); continue }
                if (pos >= text.length) fail("truncated JSON escape")
                when (val e = text[pos++]) {
                    '"', '\\', '/' -> out.append(e)
                    'b' -> out.append('\b')
                    'f' -> out.append('\u000c')
                    'n' -> out.append('\n')
                    'r' -> out.append('\r')
                    't' -> out.append('\t')
                    'u' -> {
                        if (pos + 4 > text.length) fail("truncated metadata Unicode escape")
                        val digits = text.substring(pos, pos + 4)
                        if (!digits.all { it in '0'..'9' || it in 'a'..'f' || it in 'A'..'F' })
                            fail("invalid metadata Unicode escape")
                        out.append(digits.toInt(16).toChar())
                        pos += 4
                    }
                    else -> fail("invalid JSON escape")
                }
            }
            fail("unterminated JSON string")
        }
    }
}
