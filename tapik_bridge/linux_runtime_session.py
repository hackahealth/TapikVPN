"""GUI-owned background event loop for the standalone local runtime.

This controller never touches Bridge profiles or network/system actions.
Endpoint credentials are ephemeral and excluded from dataclass repr.
"""
from __future__ import annotations

import asyncio
import concurrent.futures
import threading

from .local_runtime_proxy import LocalRuntimeProxy,RuntimeProxyError,LOOPBACK

class LinuxLocalRuntimeSession:
    def __init__(self):
        self._lock=threading.RLock()
        self._thread=None
        self._loop=None
        self._task=None
        self._endpoint=None
        self._result=None
        self._closing=False
        self._closed=False

    @property
    def endpoint(self):
        with self._lock:
            return self._endpoint if not self._closing else None

    def start(self,port,*,confirmed):
        # Validate before launching a worker or probing the runtime.
        if confirmed is not True:
            raise RuntimeProxyError("Explicit local application proxy confirmation required")
        if type(port) is not int or not 1<=port<=65535:
            raise RuntimeProxyError("Enter a local SOCKS port from 1 to 65535")
        with self._lock:
            if self._closed:
                raise RuntimeProxyError("Local runtime controller has closed")
            if self._thread is not None:
                raise RuntimeProxyError("Local runtime app proxy already active or starting")
            self._closing=False
            result=concurrent.futures.Future()
            self._result=result
            worker=threading.Thread(target=self._run,args=(port,result),
                                    name="tapik-local-runtime",daemon=True)
            self._thread=worker
            worker.start()
        try:
            return result.result(timeout=13)
        except concurrent.futures.TimeoutError:
            self.stop()
            raise RuntimeProxyError("Local runtime did not acknowledge within timeout") from None
        except RuntimeProxyError:
            self.stop()
            raise

    def _run(self,port,result):
        loop=asyncio.new_event_loop()
        asyncio.set_event_loop(loop)
        proxy=LocalRuntimeProxy(LOOPBACK,port)
        async def life():
            try:
                endpoint=await proxy.start(confirmed=True)
                with self._lock:
                    if self._closing or self._closed:
                        raise RuntimeProxyError("Local runtime connection cancelled")
                    self._endpoint=endpoint
                    if not result.done(): result.set_result(endpoint)
                await asyncio.Future()
            except asyncio.CancelledError:
                if not result.done(): result.set_exception(RuntimeProxyError("Local runtime connection cancelled"))
            except (RuntimeProxyError,OSError,ValueError):
                if not result.done(): result.set_exception(RuntimeProxyError("Local SOCKS runtime refused or unavailable"))
            finally:
                await proxy.stop()
        try:
            task=loop.create_task(life())
            with self._lock:
                self._loop=loop; self._task=task
                if self._closing or self._closed:
                    task.cancel()
            loop.run_until_complete(task)
        except (asyncio.CancelledError,RuntimeError):
            if not result.done(): result.set_exception(RuntimeProxyError("Local runtime connection stopped"))
        finally:
            loop.close()
            with self._lock:
                if not result.done(): result.set_exception(RuntimeProxyError("Local runtime connection stopped"))
                self._endpoint=None
                self._loop=None
                self._task=None
                self._thread=None
                self._result=None
                self._closing=False

    def stop(self):
        with self._lock:
            self._closing=True
            self._endpoint=None
            worker=self._thread
            loop,task=self._loop,self._task
            if loop is not None and task is not None:
                try: loop.call_soon_threadsafe(task.cancel)
                except RuntimeError: pass
        if worker is not None:
            worker.join(timeout=13)
            if worker.is_alive():
                raise RuntimeProxyError("Local runtime is still stopping; do not reuse its endpoint")
        with self._lock:
            if self._thread is None: self._closing=False

    def close(self):
        """Permanently close the desktop controller when the application quits."""
        with self._lock: self._closed=True
        self.stop()
