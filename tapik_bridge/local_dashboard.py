"""GUI lifecycle for existing authenticated local_status_dashboard and aggregate route review."""
import threading
from . import local_status_dashboard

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



class LocalDashboard:
    """Reuse the existing bounded/redacted snapshot and hardened HTTP handler.

    No provider operations. The GUI owns the listener's lifetime; no dashboard
    URL, password or runtime state is saved into Bridge configuration.
    """
    def __init__(self,config_path, *, data_dir=None):
        self._config_path=config_path
        self._data_dir=data_dir
        self._http=None
        self._thread=None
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
        return self._password

    def start(self):
        if self.running:
            return self.url
        # Same fail-closed validation as the existing CLI, before listening.
        local_status_dashboard.snapshot(self._config_path,data_dir=self._data_dir)
        http,password=local_status_dashboard.create_dashboard(
            self._config_path,port=0,data_dir=self._data_dir)
        self._http,self._password=http,password
        self._thread=threading.Thread(target=http.serve_forever,kwargs={"poll_interval":0.1},
                                      name="TapikLocalDashboard",daemon=True)
        try:
            self._thread.start()
        except BaseException:
            self._password=self._thread=self._http=None
            http.server_close()
            raise
        return self.url

    def stop(self):
        http,thread=self._http,self._thread
        if http is None:return
        self._password=None
        try:
            http.shutdown()
        finally:
            http.server_close()
            self._http=self._thread=None
            if thread and thread is not threading.current_thread():thread.join(timeout=4)
