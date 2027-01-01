package com.tapik.vpn

import java.security.MessageDigest
import java.util.Collections
import java.util.Locale
import java.util.UUID
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Standalone, DNS-only Direct Smart DNS profile and policy. No Bridge, DNS packets, sockets,
 * VpnService, Settings mutation, hotspot or route activation exists in this module.
 *
 * The Shecan choice is a user-facing provider label only; no endpoints, capability, subscription,
 * authentication or availability of that provider is assumed.
 */
object DirectSmartDnsPolicy {
    enum class Provider { SHECAN, CUSTOM }
    enum class Transport { PLAIN_UDP_TCP_53, AUTHENTICATED_DOT_853 }
    enum class PrivateDns { OFF_CONFIRMED, AUTOMATIC, STRICT, UNKNOWN }
    enum class Refusal {
        PLATFORM_UNVERIFIED, VPN_ACTIVE_OR_UNKNOWN, ALWAYS_ON_OR_LOCKDOWN,
        EXISTING_PROTECTION, PRIVATE_DNS_CONFLICT, SHARING_ACTIVE_OR_UNKNOWN,
        DIRECT_NETWORK_UNVERIFIED, PROVIDER_AUTHORIZATION_UNVERIFIED, APP_SCOPE_UNVERIFIED,
        PROFILE_OR_NETWORK_CHANGED, CONSENT_REQUIRED, CONSENT_EXPIRED_OR_CONSUMED,
        RUNTIME_NOT_VERIFIED
    }
    enum class QueryPlan { AUTHORIZED_PROVIDER_UDP_TCP_53, AUTHORIZED_PROVIDER_DOT_853, ORIGINAL_NETWORK_DNS_ONLY, REFUSE }
    enum class RestartMarker { NONE, DIRECT_HOLD, UNREADABLE }
    enum class RestartDecision { EXISTING_VPN_BEHAVIOR_ONLY, HOLD_NO_ROUTE }

    data class ScopeDraft(val domain: String, val includeSubdomains: Boolean = false)
    data class Draft(
        val id: String, val provider: Provider, val transport: Transport,
        val resolverIpv4: String, val dotHostname: String? = null,
        val domains: List<ScopeDraft>, val selectedPackages: Set<String>,
        val explicitlyEnabled: Boolean = false,
        val providerAuthorized: Boolean = false,
        val directIpExposureAcknowledged: Boolean = false,
        val originalResolverForUnmatchedAcknowledged: Boolean = false,
        val plaintextDnsAcknowledged: Boolean = false,
        val authenticatedDotCapabilityConfirmed: Boolean = false,
    )

    class Scope internal constructor(val domain: String, val includeSubdomains: Boolean)
    class Profile private constructor(
        val id: String, val provider: Provider, val transport: Transport, val resolverIpv4: String,
        val dotHostname: String?, val scopes: List<Scope>, val selectedPackages: Set<String>,
        internal val revision: String
    ) {
        companion object {
            /** Explicit validation only; it neither saves nor activates a profile. */
            fun validate(draft: Draft): Profile {
                if (!draft.explicitlyEnabled || !draft.providerAuthorized || !draft.directIpExposureAcknowledged ||
                    !draft.originalResolverForUnmatchedAcknowledged) invalid("explicit Direct DNS authorization and exposure acknowledgement required")
                val id = try { UUID.fromString(draft.id) } catch (_: IllegalArgumentException) { invalid("invalid saved Direct DNS profile identity") }
                if (id.version() != 4 || id.toString() != draft.id) invalid("invalid saved Direct DNS profile identity")
                val endpoint = publicIpv4(draft.resolverIpv4)
                val dot = when (draft.transport) {
                    Transport.PLAIN_UDP_TCP_53 -> {
                        if (!draft.plaintextDnsAcknowledged || draft.dotHostname != null || draft.authenticatedDotCapabilityConfirmed)
                            invalid("plaintext DNS must be explicitly selected and acknowledged without a conflicting TLS setting")
                        null
                    }
                    Transport.AUTHENTICATED_DOT_853 -> {
                        if (!draft.authenticatedDotCapabilityConfirmed || draft.plaintextDnsAcknowledged)
                            invalid("authenticated DoT capability must be separately confirmed; no plaintext fallback")
                        val host = normalized(draft.dotHostname ?: invalid("authenticated DoT hostname required"), false)
                        if (host == null || !publicScope(host)) invalid("authenticated DoT hostname required")
                        host
                    }
                }
                if (draft.domains.size !in 1..64 || draft.selectedPackages.size !in 1..100)
                    invalid("explicit nonempty domain and application scope required")
                val rules = draft.domains.map {
                    val host = normalized(it.domain, false)
                    if (host == null || !publicScope(host)) invalid("invalid explicit public domain scope")
                    Scope(host, it.includeSubdomains)
                }
                if (rules.map { it.domain }.toSet().size != rules.size) invalid("duplicate domain scopes")
                val packages = draft.selectedPackages.toSortedSet()
                if (packages.any { !packageName.matches(it) || it == "com.tapik.vpn" || it.length > 255 })
                    invalid("invalid selected application scope")
                val sorted = rules.sortedBy { it.domain }
                // No credential data exists in this independent profile. Revision is only used in memory.
                val canonical = listOf(draft.id, draft.provider.name, draft.transport.name, endpoint, dot ?: "-",
                    sorted.joinToString(",") { it.domain + ":" + it.includeSubdomains },
                    packages.joinToString(",")).joinToString("|")
                val rev = MessageDigest.getInstance("SHA-256").digest(canonical.toByteArray(Charsets.UTF_8))
                    .joinToString("") { "%02x".format(Locale.ROOT, it.toInt() and 255) }
                return Profile(draft.id, draft.provider, draft.transport, endpoint, dot,
                    Collections.unmodifiableList(sorted), Collections.unmodifiableSet(packages), rev)
            }
        }
    }

    /**
     * All flags must be independently sourced from the owning service/current underlying network.
     * Unknown is denied. The current API cannot establish all of these facts for this app yet.
     */
    data class LiveState(
        val api: Int,
        val idle: Boolean? = null,
        val anyVpnActive: Boolean? = null,
        val alwaysOn: Boolean? = null,
        val lockdown: Boolean? = null,
        val protectionRequired: Boolean? = null,
        val privateDns: PrivateDns = PrivateDns.UNKNOWN,
        val hotspotSharing: Boolean? = null,
        val physicalNetworkVerified: Boolean? = null,
        val providerAuthorizedForCurrentDirectEgress: Boolean? = null,
        val exactSelectedAppsInstalled: Boolean? = null,
        val networkEpoch: Long? = null,
    )

    /** A preview says what a user would authorize; never an active connection. */
    class Preview internal constructor(
        val profileId: String, val provider: Provider, val transport: Transport,
        val domainCount: Int, val appCount: Int, internal val revision: String,
        internal val networkEpoch: Long, internal val createdElapsedMs: Long
    ) {
        private val claimed = AtomicBoolean(false)
        internal fun claim(): Boolean = claimed.compareAndSet(false, true)
        val notice = "DNS only. Not a VPN or anonymity service. Your original public IP remains visible. " +
            "Matching DNS goes only to the approved provider; other permitted DNS uses the existing network resolver. No automatic fallback. " +
            (if (transport == Transport.PLAIN_UDP_TCP_53) "Plain DNS is not authenticated or encrypted."
             else "Only authenticated DNS-over-TLS is permitted; no plaintext fallback.")
    }
    class Consent internal constructor(internal val preview: Preview) {
        private val used = AtomicBoolean(false)
        internal fun consume(): Boolean = used.compareAndSet(false, true)
    }

    private val packageName = Regex("[A-Za-z][A-Za-z0-9_]*(?:\\.[A-Za-z][A-Za-z0-9_]*)+")
    private val publicLabel = Regex("[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")
    private val queryLabel = Regex("[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?")
    private val ipv4Part = Regex("0|[1-9][0-9]{0,2}")
    private const val CONSENT_MS = 60_000L

    private fun invalid(message: String): Nothing = throw IllegalArgumentException(message)

    /** No hostname lookup or automatic endpoint discovery; initial scope is ordinary public IPv4 only. */
    private fun publicIpv4(input: String): String {
        val parts = input.split('.')
        if (parts.size != 4 || parts.any { !ipv4Part.matches(it) }) invalid("explicit public IPv4 DNS endpoint required")
        val p = parts.map { it.toInt() }
        if (p.any { it !in 0..255 }) invalid("explicit public IPv4 DNS endpoint required")
        val (a, b, c) = p
        if (a == 0 || a == 10 || a == 127 || a >= 224 ||
            (a == 100 && b in 64..127) || (a == 169 && b == 254) ||
            (a == 172 && b in 16..31) || (a == 192 && b == 168) ||
            (a == 192 && b == 0 && c in listOf(0, 2)) || (a == 192 && b == 88 && c == 99) ||
            (a == 198 && b in 18..19) || (a == 198 && b == 51 && c == 100) ||
            (a == 203 && b == 0 && c == 113))
            invalid("non-public DNS endpoint is not accepted")
        return p.joinToString(".")
    }

    private fun normalized(input: String, query: Boolean): String? {
        if (input.isEmpty() || input.length > 254 || input.any { it.code > 127 || it.isWhitespace() }) return null
        val host = input.removeSuffix(".").lowercase(Locale.ROOT)
        val labels = host.split('.')
        if (host.length !in 1..253 || labels.any { !(if (query) queryLabel else publicLabel).matches(it) }) return null
        // A dotted numeric literal must never be classified as a domain.
        if (labels.size == 4 && labels.all { label -> label.all { it in '0'..'9' } }) return null
        return host
    }

    private fun publicScope(host: String): Boolean =
        host.contains('.') && !host.substringAfterLast('.').all { it in '0'..'9' } &&
            listOf(".local", ".localhost", ".internal", ".lan", ".arpa", ".onion", ".invalid", ".test", ".example")
                .none { host.endsWith(it) }

    /** Platform-side facts, not preferences or user assertions. Unknown or conflict always denies. */
    fun preflight(state: LiveState): Refusal? = when {
        state.api < 29 -> Refusal.PLATFORM_UNVERIFIED
        state.idle != true || state.anyVpnActive != false -> Refusal.VPN_ACTIVE_OR_UNKNOWN
        state.alwaysOn != false || state.lockdown != false -> Refusal.ALWAYS_ON_OR_LOCKDOWN
        state.protectionRequired != false -> Refusal.EXISTING_PROTECTION
        state.privateDns != PrivateDns.OFF_CONFIRMED -> Refusal.PRIVATE_DNS_CONFLICT
        state.hotspotSharing != false -> Refusal.SHARING_ACTIVE_OR_UNKNOWN
        state.physicalNetworkVerified != true || state.networkEpoch == null || state.networkEpoch <= 0 -> Refusal.DIRECT_NETWORK_UNVERIFIED
        state.providerAuthorizedForCurrentDirectEgress != true -> Refusal.PROVIDER_AUTHORIZATION_UNVERIFIED
        state.exactSelectedAppsInstalled != true -> Refusal.APP_SCOPE_UNVERIFIED
        else -> null
    }

    fun preview(profile: Profile, state: LiveState, elapsedMs: Long): Preview? {
        if (preflight(state) != null || elapsedMs < 0 || elapsedMs > Long.MAX_VALUE - CONSENT_MS) return null
        return Preview(profile.id, profile.provider, profile.transport, profile.scopes.size, profile.selectedPackages.size,
            profile.revision, state.networkEpoch!!, elapsedMs)
    }

    /** One preview can produce at most one consent; decline/cancel consumes it too. */
    fun confirm(preview: Preview?, confirmed: Boolean): Consent? {
        if (preview == null || !preview.claim() || !confirmed) return null
        return Consent(preview)
    }

    /**
     * Pure consent gate for a future independently verified service. Null means the
     * policy conditions passed in this lab model, NOT permission to activate a VPN.
     */
    fun checkCandidate(profile: Profile, state: LiveState, consent: Consent?, elapsedMs: Long): Refusal? {
        if (consent == null) return Refusal.CONSENT_REQUIRED
        if (!consent.consume()) return Refusal.CONSENT_EXPIRED_OR_CONSUMED
        preflight(state)?.let { return it }
        val p = consent.preview
        if (elapsedMs < p.createdElapsedMs || elapsedMs - p.createdElapsedMs >= CONSENT_MS)
            return Refusal.CONSENT_EXPIRED_OR_CONSUMED
        if (profile.id != p.profileId || profile.revision != p.revision || state.networkEpoch != p.networkEpoch)
            return Refusal.PROFILE_OR_NETWORK_CHANGED
        return null
    }

    /** Unconditional hard-off gate. No caller-supplied state/flag can enable runtime. */
    fun runtimeRefusal(): Refusal = Refusal.RUNTIME_NOT_VERIFIED

    /**
     * Pure policy for a future DNS question parser. Only a single ordinary IN query
     * is considered. Matching A/AAAA uses the selected provider ONLY; other matching
     * RR types are denied, not exposed to the default resolver. Unmatched names use
     * the original network resolver by explicit consent. No packets are processed here.
     */
    fun planQuestion(profile: Profile, name: String, qtype: Int, qclass: Int = 1, opcode: Int = 0,
                     questionCount: Int = 1): QueryPlan {
        if (qclass != 1 || opcode != 0 || questionCount != 1 || qtype !in 1..65535)
            return QueryPlan.REFUSE
        val host = normalized(name, true) ?: return QueryPlan.REFUSE
        val match = profile.scopes.any { host == it.domain || (it.includeSubdomains && host.endsWith("." + it.domain)) }
        if (!match) return QueryPlan.ORIGINAL_NETWORK_DNS_ONLY
        if (qtype != 1 && qtype != 28) return QueryPlan.REFUSE
        return when (profile.transport) {
            Transport.PLAIN_UDP_TCP_53 -> QueryPlan.AUTHORIZED_PROVIDER_UDP_TCP_53
            Transport.AUTHENTICATED_DOT_853 -> QueryPlan.AUTHORIZED_PROVIDER_DOT_853
        }
    }

    /** No alternate provider, ordinary DNS, direct-IP rewrite, or tunnel is tried on failure. */
    fun failurePlan(): QueryPlan = QueryPlan.REFUSE

    /** Future service must hold rather than choose another route on a system-initiated restart. */
    fun systemRestart(marker: RestartMarker): RestartDecision =
        if (marker == RestartMarker.NONE) RestartDecision.EXISTING_VPN_BEHAVIOR_ONLY else RestartDecision.HOLD_NO_ROUTE
}
