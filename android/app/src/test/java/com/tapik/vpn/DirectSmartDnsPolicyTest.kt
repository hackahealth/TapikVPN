package com.tapik.vpn

import org.junit.Assert.*
import org.junit.Test
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import com.tapik.vpn.DirectSmartDnsPolicy as P

class DirectSmartDnsPolicyTest {
    // Numeric example is used only as a policy fixture, never contacted or claimed to be Shecan.
    private val draft = P.Draft(
        id = "123e4567-e89b-42d3-a456-426614174000",
        provider = P.Provider.SHECAN,
        transport = P.Transport.PLAIN_UDP_TCP_53,
        resolverIpv4 = "8.8.8.8",
        domains = listOf(P.ScopeDraft("service.example.com", true), P.ScopeDraft("exact.example.com")),
        selectedPackages = setOf("com.example.selected"),
        explicitlyEnabled = true,
        providerAuthorized = true,
        directIpExposureAcknowledged = true,
        originalResolverForUnmatchedAcknowledged = true,
        plaintextDnsAcknowledged = true
    )
    private val safe = P.LiveState(
        api = 34, idle = true, anyVpnActive = false, alwaysOn = false, lockdown = false,
        protectionRequired = false, privateDns = P.PrivateDns.OFF_CONFIRMED, hotspotSharing = false,
        physicalNetworkVerified = true, providerAuthorizedForCurrentDirectEgress = true,
        exactSelectedAppsInstalled = true, networkEpoch = 1
    )
    private fun profile(d: P.Draft = draft) = P.Profile.validate(d)
    private fun reject(d: P.Draft) {
        try {
            profile(d)
            fail("invalid Direct DNS profile accepted")
        } catch (_: IllegalArgumentException) { }
    }

    @Test fun independentProviderHasNoDefaultAuthorization() {
        assertEquals(P.Provider.SHECAN, profile().provider)
        assertEquals(P.Provider.CUSTOM, profile(draft.copy(provider = P.Provider.CUSTOM)).provider)
        // Every acknowledgement is explicit. No endpoint/support was inferred from the label.
        for (invalid in listOf(
            draft.copy(explicitlyEnabled = false), draft.copy(providerAuthorized = false),
            draft.copy(directIpExposureAcknowledged = false),
            draft.copy(originalResolverForUnmatchedAcknowledged = false),
            draft.copy(plaintextDnsAcknowledged = false), draft.copy(id = "existing-VPN-index")
        )) reject(invalid)
    }

    @Test fun numericEndpointAndScopeValidation() {
        for (address in listOf("127.0.0.1", "10.1.2.3", "192.168.0.1", "100.64.0.1", "169.254.169.254",
            "224.0.0.1", "0.0.0.0", "198.18.0.1", "203.0.113.2", "resolver.example.com",
            "8.8.8.8:53", "008.8.8.8", "8.8.8.256", "::1", "2606:4700::1111", "http://8.8.8.8"))
            reject(draft.copy(resolverIpv4 = address))
        for (host in listOf("", "*.example.com", "com", "example.com/path", "https://example.com", "10.1.2.3",
            "local.local", "home.arpa", "foo.onion", "a..b.com", "test.example.invalid", "a.example.com.."))
            reject(draft.copy(domains = listOf(P.ScopeDraft(host))))
        reject(draft.copy(domains = emptyList()))
        reject(draft.copy(domains = listOf(P.ScopeDraft("EXACT.example.com."), P.ScopeDraft("exact.example.com"))))
        reject(draft.copy(selectedPackages = emptySet()))
        reject(draft.copy(selectedPackages = setOf("com.tapik.vpn")))
        reject(draft.copy(selectedPackages = setOf("com.example.selected;anything")))
        assertEquals("exact.example.com", profile(draft.copy(domains = listOf(P.ScopeDraft("EXACT.example.com.")))).scopes[0].domain)
    }

    @Test fun scopedQuestionAndNoFallback() {
        val p = profile()
        val dns = P.QueryPlan.AUTHORIZED_PROVIDER_UDP_TCP_53
        val original = P.QueryPlan.ORIGINAL_NETWORK_DNS_ONLY
        for (host in listOf("service.example.com", "sub.service.example.com", "SERVICE.example.com.", "exact.example.com")) {
            assertEquals(host, dns, P.planQuestion(p, host, 1))
            assertEquals(host, dns, P.planQuestion(p, host, 28))
        }
        for (host in listOf("other.example.com", "evilservice.example.com", "service.example.com.evil",
            "sub.exact.example.com", "_sip._tcp.other.example.com", "printer"))
            assertEquals(host, original, P.planQuestion(p, host, 33))
        assertEquals(P.QueryPlan.REFUSE, P.planQuestion(p, "service.example.com", 65))
        assertEquals(P.QueryPlan.REFUSE, P.planQuestion(p, "_sip._tcp.service.example.com", 33))
        assertEquals(P.QueryPlan.REFUSE, P.planQuestion(p, "service.example.com", 1, qclass = 3))
        assertEquals(P.QueryPlan.REFUSE, P.planQuestion(p, "service.example.com", 1, opcode = 5))
        assertEquals(P.QueryPlan.REFUSE, P.planQuestion(p, "service.example.com", 1, questionCount = 2))
        assertEquals(P.QueryPlan.REFUSE, P.planQuestion(p, "service.example.com", 0))
        assertEquals(P.QueryPlan.REFUSE, P.planQuestion(p, "https://service.example.com", 1))
        assertEquals(P.QueryPlan.REFUSE, P.failurePlan())
    }

    @Test fun authenticatedDotRequiresExplicitCapabilityNoDowngrade() {
        val dot = draft.copy(transport = P.Transport.AUTHENTICATED_DOT_853, plaintextDnsAcknowledged = false)
        reject(dot)
        reject(dot.copy(authenticatedDotCapabilityConfirmed = true))
        reject(dot.copy(authenticatedDotCapabilityConfirmed = true, dotHostname = "8.8.8.8"))
        reject(dot.copy(authenticatedDotCapabilityConfirmed = true, dotHostname = "resolver.example.com", plaintextDnsAcknowledged = true))
        reject(draft.copy(dotHostname = "resolver.example.com"))
        val p = profile(dot.copy(authenticatedDotCapabilityConfirmed = true, dotHostname = "resolver.example.com"))
        assertEquals("resolver.example.com", p.dotHostname)
        assertEquals(P.QueryPlan.AUTHORIZED_PROVIDER_DOT_853, P.planQuestion(p, "service.example.com", 1))
        assertEquals(P.QueryPlan.REFUSE, P.failurePlan())
    }

    @Test fun deniesActiveOrUnknownProtectionAndPrivateDns() {
        assertNull(P.preflight(safe))
        for (state in listOf(
            safe.copy(api = 28), safe.copy(idle = null), safe.copy(idle = false),
            safe.copy(anyVpnActive = true), safe.copy(anyVpnActive = null),
            safe.copy(alwaysOn = true), safe.copy(alwaysOn = null),
            safe.copy(lockdown = true), safe.copy(lockdown = null),
            safe.copy(protectionRequired = true), safe.copy(protectionRequired = null),
            safe.copy(privateDns = P.PrivateDns.AUTOMATIC), safe.copy(privateDns = P.PrivateDns.STRICT),
            safe.copy(privateDns = P.PrivateDns.UNKNOWN), safe.copy(hotspotSharing = true),
            safe.copy(hotspotSharing = null), safe.copy(physicalNetworkVerified = null),
            safe.copy(physicalNetworkVerified = false), safe.copy(networkEpoch = null),
            safe.copy(providerAuthorizedForCurrentDirectEgress = false),
            safe.copy(exactSelectedAppsInstalled = false)
        )) {
            assertNotNull(P.preflight(state))
            assertNull(P.preview(profile(), state, 0))
        }
    }

    @Test fun competingConfirmationsAndCallerDraftMutationDoNotChangeProfile() {
        val rules = draft.domains.toMutableList()
        val apps = draft.selectedPackages.toMutableSet()
        val p = profile(draft.copy(domains = rules, selectedPackages = apps))
        rules.clear()
        apps.clear()
        assertEquals(2, p.scopes.size)
        assertEquals(1, p.selectedPackages.size)
        val ready = requireNotNull(P.preview(p, safe, 100))
        val gate = CountDownLatch(1)
        val pool = Executors.newFixedThreadPool(2)
        try {
            val a = pool.submit<P.Consent?> { gate.await(); P.confirm(ready, true) }
            val b = pool.submit<P.Consent?> { gate.await(); P.confirm(ready, true) }
            gate.countDown()
            assertEquals(1, listOf(a.get(3, TimeUnit.SECONDS), b.get(3, TimeUnit.SECONDS)).count { it != null })
        } finally { pool.shutdownNow() }
    }

    @Test fun oneShotConsentBindsNetworkAndExactProfileOnly() {
        val p = profile()
        val preview = requireNotNull(P.preview(p, safe, 100))
        assertTrue(preview.notice.contains("original public IP"))
        assertTrue(preview.notice.contains("Not a VPN"))
        assertTrue(preview.notice.contains("not authenticated or encrypted"))
        assertNull(P.confirm(preview, false))
        assertNull(P.confirm(preview, true)) // decline consumes the preview
        val ready = requireNotNull(P.preview(p, safe, 100))
        val consent = requireNotNull(P.confirm(ready, true))
        assertNull(P.confirm(ready, true))
        assertNull(P.checkCandidate(p, safe, consent, 200))
        assertEquals(P.Refusal.CONSENT_EXPIRED_OR_CONSUMED, P.checkCandidate(p, safe, consent, 201))
        fun consent() = requireNotNull(P.confirm(requireNotNull(P.preview(p, safe, 100)), true))
        assertEquals(P.Refusal.PROFILE_OR_NETWORK_CHANGED, P.checkCandidate(p, safe.copy(networkEpoch = 2), consent(), 200))
        assertEquals(P.Refusal.PROFILE_OR_NETWORK_CHANGED, P.checkCandidate(profile(draft.copy(domains = listOf(P.ScopeDraft("changed.example.com")))), safe, consent(), 200))
        assertEquals(P.Refusal.CONSENT_EXPIRED_OR_CONSUMED, P.checkCandidate(p, safe, consent(), 60_100))
        val conflict = consent()
        assertEquals(P.Refusal.VPN_ACTIVE_OR_UNKNOWN, P.checkCandidate(p, safe.copy(anyVpnActive = true), conflict, 200))
        assertEquals(P.Refusal.CONSENT_EXPIRED_OR_CONSUMED, P.checkCandidate(p, safe, conflict, 201))
        assertEquals(P.Refusal.RUNTIME_NOT_VERIFIED, P.runtimeRefusal())
        assertEquals(P.RestartDecision.HOLD_NO_ROUTE, P.systemRestart(P.RestartMarker.DIRECT_HOLD))
        assertEquals(P.RestartDecision.HOLD_NO_ROUTE, P.systemRestart(P.RestartMarker.UNREADABLE))
        assertEquals(P.RestartDecision.EXISTING_VPN_BEHAVIOR_ONLY, P.systemRestart(P.RestartMarker.NONE))
    }
}
