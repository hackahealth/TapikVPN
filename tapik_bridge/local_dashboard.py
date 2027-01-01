"""Optional authenticated local-only aggregate Bridge status. No provider operations."""
import base64
import hmac
import html
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import secrets
import socket
import threading
import time

COUNT_FIELDS=("registered","named_candidates","accounts","enabled_accounts","named_grants",
              "service_groups","service_accounts")
ENUMS={"tls":{"configured","disabled"},"heartbeat":{"recent","not-confirmed"},
       "smart_dns":{"disabled","shecan","generic","invalid"}}
ROUTE_TYPES=("tor","socks5","openvpn-sidecar","other")
ROUTE_FIELDS=("registered","eligible","approved","grant_links")


def route_summary(config):
    """Only route category counts; do not expose route IDs, endpoints or account names."""
    from .route_access import eligible
    spec=config.get("egress_policy") or {}
    approved=set(spec.get("approved_routes") or ()) if spec.get("enabled") is True else set()
    grants=spec.get("users") or {} if spec.get("enabled") is True else {}
    candidates=eligible(config)
    rows={kind:{key:0 for key in ROUTE_FIELDS} for kind in ROUTE_TYPES}
    for entry in config.get("upstreams") or ():
        if not isinstance(entry,dict):
            continue
        name=entry.get("name")
        kind=entry.get("provider") or entry.get("type")
        if kind not in ROUTE_TYPES:kind="other"
        row=rows[kind]
        row["registered"]+=1
        if name == 'direct' or name not in candidates:
            continue
        row["eligible"]+=1
        if name in approved:
            row["approved"]+=1
            row["grant_links"]+=sum(isinstance(g,dict) and name in (g.get("allowed") or ())
                                    for g in grants.values())
    return rows


def redact(snapshot):
    """Strict field and value whitelist, never recursively forward arbitrary objects."""
    out={}
    for key in COUNT_FIELDS:
        value=snapshot.get(key)
        out[key]=value if type(value) is int and 0<=value<=10000000 else None
    for key,allowed in ENUMS.items():
        val=snapshot.get(key)
        out[key]=val if type(val) is str and val in allowed else "unavailable"
    out["provider_health"]="not-tested"
    categories=snapshot.get("route_categories")
    out["route_categories"]={}
    for kind in ROUTE_TYPES:
        row=categories.get(kind) if isinstance(categories,dict) else None
        out["route_categories"][kind]={key:row.get(key) if isinstance(row,dict) and
            type(row.get(key)) is int and 0<=row[key]<=10000000 else None for key in ROUTE_FIELDS}
    return out


class _LocalHTTP(HTTPServer):
    allow_reuse_address=False
    def get_request(self):
        conn,peer=super().get_request()
        conn.settimeout(2.0)
        return conn,peer
    def handle_error(self,request,client_address):
        # No request headers, auth token, client address, or exception details logged.
        pass


class _Handler(BaseHTTPRequestHandler):
    protocol_version="HTTP/1.0"
    server_version="TapikLocalDashboard"
    sys_version=""
    def log_message(self,*args):
        pass
    def _send(self,status,body=b"",content_type="text/plain; charset=utf-8",challenge=False):
        self.send_response(status)
        self.send_header("Content-Type",content_type)
        self.send_header("Content-Length",str(len(body)))
        self.send_header("Cache-Control","no-store, max-age=0")
        self.send_header("Pragma","no-cache")
        self.send_header("X-Content-Type-Options","nosniff")
        self.send_header("X-Frame-Options","DENY")
        self.send_header("Referrer-Policy","no-referrer")
        self.send_header("Cross-Origin-Resource-Policy","same-origin")
        self.send_header("Content-Security-Policy","default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'")
        self.send_header("Connection","close")
        if challenge:self.send_header("WWW-Authenticate",'Basic realm="Tapik local status"')
        self.end_headers()
        if self.command!="HEAD":self.wfile.write(body)
        self.close_connection=True
    def do_GET(self):
        # Exact host, path and one auth header; no origin forwarding or URL secrets.
        if self.client_address[0]!="127.0.0.1" or self.headers.get_all("Host")!=[self.server.dashboard.host]:
            self._send(403,b"Local destination only")
            return
        if self.headers.get("Origin") or self.headers.get("Transfer-Encoding") or self.headers.get("Content-Length") or self.path not in ("/","/status"):
            self._send(404,b"Not found")
            return
        values=self.headers.get_all("Authorization") or []
        if len(values)!=1 or not self.server.dashboard.authorized(values[0]):
            self._send(401,b"Local session authentication required",challenge=True)
            return
        status=self.server.dashboard.snapshot()
        if self.path=="/status":
            self._send(200,json.dumps(status,sort_keys=True).encode(),"application/json")
            return
        esc=lambda val:html.escape(str(val))
        rows="".join(f"<dt>{esc(key.replace('_',' '))}</dt><dd>{esc(value)}</dd>"
                     for key,value in status.items() if key!="route_categories")
        route_rows="".join("<tr><th>"+esc(kind)+"</th>"+"".join("<td>"+esc(row[k])+"</td>" for k in ROUTE_FIELDS)+"</tr>"
                           for kind,row in status["route_categories"].items())
        body=("<!doctype html><html lang='en'><meta charset='utf-8'><meta name='viewport' content='width=device-width'><title>Tapik Bridge · Local status</title>"
              "<style>body{font:16px system-ui;margin:2rem auto;max-width:760px;padding:0 1rem;color:#1e293b}h1{color:#075985}"
              "dl{display:grid;grid-template-columns:1fr 1fr;gap:.5rem;background:#eff6ff;padding:1rem}dt{font-weight:bold}dd{margin:0}"
              "table{border-collapse:collapse;width:100%}td,th{border:1px solid #cbd5e1;padding:.5rem;text-align:left}small{color:#475569}</style>"
              "<h1>Tapik Bridge · Local status</h1><p>Read-only, aggregated configuration. No provider connectivity test. Refresh this page for current status.</p>"
              "<dl>"+rows+"</dl><h2>External route categories</h2><table><tr><th>Type</th>"
              "<th>Registered</th><th>Eligible</th><th>Approved</th><th>Grant links</th></tr>"+route_rows+"</table>"
              "<p><small>No account names, endpoints, secrets, raw logs or configuration values. Stop this temporary web viewer in Bridge Manager.</small></p></html>").encode()
        self._send(200,body,"text/html; charset=utf-8")
    def _readonly(self):
        self._send(405,b"Read-only dashboard")
    do_HEAD=do_POST=do_PUT=do_PATCH=do_DELETE=do_OPTIONS=do_CONNECT=do_TRACE=_readonly


class LocalDashboard:
    """One temporary local session; no direct access to application configuration or files."""
    def __init__(self,initial=None, *, clock=time.monotonic):
        self._clock=clock
        self._lock=threading.Lock()
        self._state=redact(initial or {})
        self._updated=clock()
        self._http=None
        self._thread=None
        self._expected=None
        self._password=None
    @property
    def running(self):
        return self._http is not None
    @property
    def host(self):
        return "127.0.0.1:"+str(self._http.server_port) if self._http is not None else ""
    @property
    def url(self):
        return "http://"+self.host+"/" if self.running else None
    @property
    def password(self):
        # Only accessed in the operator's local GUI, never in snapshots or URL.
        return self._password
    def authorized(self,value):
        expected=self._expected
        if not isinstance(value,str) or not value.isascii() or expected is None:
            return False
        return hmac.compare_digest(value,expected)
    def update(self,snapshot):
        sanitized=redact(snapshot)
        with self._lock:
            self._state=sanitized
            self._updated=self._clock()
    def snapshot(self):
        with self._lock:
            result=dict(self._state)
            result["route_categories"]={key:dict(row) for key,row in self._state["route_categories"].items()}
            age=self._clock()-self._updated
        if not 0<=age<15:
            # Do not present stale GUI data as fresh or actual runtime.
            result=redact({})
            result["heartbeat"]="not-confirmed"
            result["configuration_status"]="stale"
        else:
            result["configuration_status"]="snapshot"
        return result
    def start(self):
        if self.running:
            return self.url
        http=_LocalHTTP(("127.0.0.1",0),_Handler)
        http.dashboard=self
        self._password=secrets.token_urlsafe(32)
        self._expected="Basic "+base64.b64encode(("bridge:"+self._password).encode()).decode()
        self._http=http
        self._thread=threading.Thread(target=http.serve_forever,kwargs={"poll_interval":0.1},
                                      name="TapikLocalDashboard",daemon=True)
        try:self._thread.start()
        except BaseException:
            self._expected=self._password=None
            self._thread=self._http=None
            http.server_close()
            raise
        return self.url
    def stop(self):
        http,thread=self._http,self._thread
        if http is None:return
        self._expected=self._password=None
        try:
            http.shutdown()
        finally:
            http.server_close()
            self._http=self._thread=None
            if thread and thread is not threading.current_thread():thread.join(timeout=3)
