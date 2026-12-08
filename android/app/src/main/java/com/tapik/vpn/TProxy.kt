package com.tapik.vpn

/** JNI bridge to hev-socks5-tunnel (registered for class com/tapik/vpn/TProxy in Application.mk). */
object TProxy {
    init {
        System.loadLibrary("hev-socks5-tunnel")
    }

    @JvmStatic external fun TProxyStartService(configPath: String, fd: Int): Boolean
    @JvmStatic external fun TProxyStopService(): Boolean
    @JvmStatic external fun TProxyIsRunning(): Boolean
    /** tx packets, tx bytes, rx packets, rx bytes */
    @JvmStatic external fun TProxyGetStats(): LongArray?
}
