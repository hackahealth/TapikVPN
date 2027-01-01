package com.tapik.vpn

import org.junit.Assert.*
import org.junit.Test
import java.security.MessageDigest
import java.util.Base64

class SignedUpdateMetadataTest {
    private val now = 1760000000L
    private val fixtures = requireNotNull(javaClass.getResourceAsStream("/tsls/schema1-fixtures.tsv"))
        .bufferedReader(Charsets.UTF_8).useLines { lines ->
            lines.filter { it.isNotBlank() }.associate { line ->
                val idx = line.indexOf('\t')
                line.substring(0, idx) to line.substring(idx + 1).toByteArray(Charsets.UTF_8)
            }
        }
    private val policy = SignedUpdateMetadata.TrustPolicy.parse(fixtures.getValue("policy"))
    private val initial = SignedUpdateMetadata.initialFloor(policy)
    private fun fixture(name: String) = fixtures.getValue(name)
    private fun reject(action: () -> Unit) {
        try {
            action()
            fail("expected a fail-closed trust exception")
        } catch (_: SignedUpdateMetadata.TrustException) { }
    }

    @Test fun pythonSignerFixtureVerifiesAndSelectsAndroid() {
        val accepted = SignedUpdateMetadata.acceptDiscovery(fixture("valid"), policy, initial, now)
        assertEquals(7L, accepted.nextFloor.highest)
        assertEquals("2.0.0", accepted.release.version)
        assertEquals("آزمون آزمایشگاهی ☀️", accepted.release.notes)
        assertEquals("1.9.9", accepted.release.artifacts.getValue("server").version)
        val selected = requireNotNull(SignedUpdateMetadata.selectCurrentAndroid(
            fixture("valid"), policy, accepted.nextFloor, "1.0.0", now))
        assertEquals("android", selected.component)
        assertEquals("android.apk", selected.fileName)
        val bytes = "fixture APK bytes only, not executable".toByteArray()
        val digest = MessageDigest.getInstance("SHA-256").digest(bytes).joinToString("") {
            "%02x".format(it.toInt() and 0xff)
        }
        SignedUpdateMetadata.checkAndroidArtifact(selected, bytes.size.toLong(), digest)
        reject { SignedUpdateMetadata.checkAndroidArtifact(selected, bytes.size.toLong() + 1, digest) }
        reject { SignedUpdateMetadata.checkAndroidArtifact(selected, bytes.size.toLong(), "0".repeat(64)) }
        assertNull(SignedUpdateMetadata.selectCurrentAndroid(fixture("valid"), policy, accepted.nextFloor, "2.0.0", now))
        assertNull(SignedUpdateMetadata.selectCurrentAndroid(fixture("valid"), policy, accepted.nextFloor, "3.0.0", now))
        reject { SignedUpdateMetadata.selectCurrentAndroid(fixture("valid"), policy, accepted.nextFloor, "02.0.0", now) }
    }

    @Test fun pythonCrossCheckedInvalidFixturesReject() {
        val invalid = listOf("expired", "future", "excess_validity", "below_floor", "wrong_channel", "unknown_schema",
            "bad_component", "bad_path", "bad_size", "too_large", "bad_hash", "bad_version", "above_release",
            "duplicate", "invalid_utf8", "float", "wrong_key")
        for (name in invalid) {
            try {
                SignedUpdateMetadata.verifyEnvelope(fixture(name), policy, now)
                fail("accepted invalid Python fixture: $name")
            } catch (_: SignedUpdateMetadata.TrustException) { }
        }
    }

    @Test fun signatureTamperAndEnvelopeSyntaxReject() {
        val original = String(fixture("valid"), Charsets.UTF_8)
        val signature = Regex("\"signature\":\"([^\"]+)\"").find(original)!!.groupValues[1]
        val mutated = Base64.getDecoder().decode(signature)
        mutated[0] = (mutated[0].toInt() xor 1).toByte()
        val changed = original.replace(signature, Base64.getEncoder().encodeToString(mutated))
        reject { SignedUpdateMetadata.verifyEnvelope(changed.toByteArray(), policy, now) }
        reject { SignedUpdateMetadata.verifyEnvelope((original + "{}").toByteArray(), policy, now) }
        reject { SignedUpdateMetadata.verifyEnvelope(ByteArray(SignedUpdateMetadata.MAX_METADATA + 1), policy, now) }
        reject { SignedUpdateMetadata.verifyEnvelope(original.replaceFirst("{", "{\"payload\":\"dup\",").toByteArray(), policy, now) }
        reject { SignedUpdateMetadata.verifyEnvelope(fixture("valid"), policy, now + 3600) }
    }

    @Test fun optInDoesNotFallBackAndPolicyIsStrict() {
        assertEquals("latest.json", SignedUpdateMetadata.manifestName(false, null))
        assertEquals("latest.signed.json", SignedUpdateMetadata.manifestName(true, policy))
        reject { SignedUpdateMetadata.manifestName(true, null) }
        reject { SignedUpdateMetadata.manifestName(false, policy) }
        reject { SignedUpdateMetadata.TrustPolicy.parse("{}".toByteArray()) }
        val valid = fixture("policy").toString(Charsets.UTF_8)
        reject { SignedUpdateMetadata.TrustPolicy.parse(valid.replace("\"minimum_sequence\":5", "\"minimum_sequence\":true").toByteArray()) }
        reject { SignedUpdateMetadata.TrustPolicy.parse((valid.dropLast(1) + ",\"minimum_sequence\":5}").toByteArray()) }
        reject { SignedUpdateMetadata.TrustPolicy.parse(valid.replace("\"minimum_sequence\":5", "\"minimum_sequence\":5.0").toByteArray()) }
        reject { SignedUpdateMetadata.TrustPolicy.parse(valid.replace("\"minimum_sequence\":5", "\"minimum_sequence\":0").toByteArray()) }
        reject { SignedUpdateMetadata.TrustPolicy.parse(valid.replace("\"minimum_sequence\":5", "\"minimum_sequence\":5,\"other\":1").toByteArray()) }
    }

    @Test fun sequencePinAndExactSamePayloadRetry() {
        assertEquals(4L, initial.highest)
        val accepted = SignedUpdateMetadata.acceptDiscovery(fixture("valid"), policy, initial, now)
        assertEquals(7L, accepted.nextFloor.highest)
        val retry = SignedUpdateMetadata.acceptDiscovery(fixture("valid"), policy, accepted.nextFloor, now)
        assertEquals(accepted.nextFloor, retry.nextFloor)
        reject { SignedUpdateMetadata.acceptDiscovery(fixture("older"), policy, retry.nextFloor, now) }
        reject { SignedUpdateMetadata.acceptDiscovery(fixture("equivocation"), policy, retry.nextFloor, now) }
        val newer = SignedUpdateMetadata.acceptDiscovery(fixture("newer"), policy, retry.nextFloor, now)
        assertEquals(8L, newer.nextFloor.highest)
        reject { SignedUpdateMetadata.selectCurrentAndroid(fixture("valid"), policy, newer.nextFloor, "1.0.0", now) }
        reject { SignedUpdateMetadata.selectCurrentAndroid(fixture("newer"), policy, initial, "1.0.0", now) }
        val noApk = SignedUpdateMetadata.acceptDiscovery(fixture("no_android"), policy, newer.nextFloor, now)
        assertEquals(9L, noApk.nextFloor.highest)
        assertNull(SignedUpdateMetadata.selectCurrentAndroid(fixture("no_android"), policy, noApk.nextFloor, "1.0.0", now))
    }

    @Test fun corruptOrWrongKeyFloorFailsClosed() {
        val accepted = SignedUpdateMetadata.acceptDiscovery(fixture("valid"), policy, initial, now)
        for (bad in listOf(
            accepted.nextFloor.copy(payloadSha256 = null),
            accepted.nextFloor.copy(payloadSha256 = "bad"),
            accepted.nextFloor.copy(keyFingerprint = "0".repeat(64)),
            accepted.nextFloor.copy(highest = 1),
            accepted.nextFloor.copy(initialMinimum = 0),
            initial.copy(payloadSha256 = "0".repeat(64))
        )) {
            reject { SignedUpdateMetadata.acceptDiscovery(fixture("newer"), policy, bad, now) }
        }
        val other = SignedUpdateMetadata.TrustPolicy.parse(
            ("{\"public_key\":\"" + Base64.getEncoder().encodeToString(ByteArray(32)) +
                "\",\"minimum_sequence\":5}").toByteArray())
        reject { SignedUpdateMetadata.acceptDiscovery(fixture("valid"), other, accepted.nextFloor, now) }
    }
}
