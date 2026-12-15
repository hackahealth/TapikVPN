// Registered only while protection is armed. Runs before page scripts, in every
// HTTP(S) frame, including inherited-origin frames. Existing tabs must be reloaded.
(() => {
  const blocked = function () {
    throw new DOMException('WebRTC is disabled while Tapik VPN protection is on.', 'NotAllowedError');
  };
  for (const name of ['RTCPeerConnection', 'webkitRTCPeerConnection']) {
    try { Object.defineProperty(globalThis, name, { value: blocked, writable: false, configurable: false }); }
    catch { /* browser policy still enforces disable_non_proxied_udp */ }
  }
})();
