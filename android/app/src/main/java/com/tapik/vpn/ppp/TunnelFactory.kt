package com.tapik.vpn.ppp

object TunnelFactory {
    /** [extra]: SSTP certificate pin, L2TP IPsec pre-shared key, PPTP: unused. */
    fun create(kind: String, host: String, port: Int, user: String, pass: String, extra: String,
               protector: Protector, log: (String) -> Unit): PppTunnel = when (kind) {
        "sstp" -> SstpTunnel(host, port, user, pass, extra, protector, log)
        "l2tp" -> L2tpTunnel(host, port, user, pass, extra, protector, log)
        else -> throw IllegalArgumentException("unknown tunnel $kind")
    }
}
