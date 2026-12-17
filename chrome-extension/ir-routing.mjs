// Optional "Iran direct" list (copy of tapik_bridge/ir_routing_seed.json, kept equal by tests/test_versions.py).
// Used only when the user turns on Iran direct with "full browser" routing. IP ranges match IP-literal hosts only:
// the PAC never resolves names, so a domestic site is recognised by its name.
export const IR_DOMAINS = ["aparat.com", "arvancloud.com", "bale.ai", "digikala.com", "digistyle.com", "eitaa.com", "filimo.com", "idpay.ir", "igap.net", "ir", "sheypoor.com", "telewebion.com", "torob.com", "varzesh3.com", "zarinpal.com"];
export const IR_CIDRS = [];
