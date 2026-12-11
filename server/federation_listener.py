"""Optional peer listener harness; never imported by the game HTTP server."""
import socket, socketserver, threading
from federation_transport import MAX_FRAME_BYTES, decode_frame, encode_frame


def _recv_exact(sock, size):
    chunks=[]; remaining=size
    while remaining:
        chunk=sock.recv(remaining)
        if not chunk: raise ConnectionError("peer disconnected mid-frame")
        chunks.append(chunk); remaining-=len(chunk)
    return b"".join(chunks)


def recv_frame(sock):
    header=_recv_exact(sock,4); size=int.from_bytes(header,"big")
    if size>MAX_FRAME_BYTES: raise ValueError("peer frame too large")
    raw=header+_recv_exact(sock,size); decode_frame(raw); return raw


class _Handler(socketserver.BaseRequestHandler):
    def setup(self):
        self.server.owner._register(self.request)
    def handle(self):
        owner=self.server.owner
        self.request.settimeout(owner.timeout)
        if owner.killed.is_set() or owner.protocol.store.mode()=="private_offline": return
        try:
            raw=recv_frame(self.request)
            if owner.killed.is_set() or owner.protocol.store.mode()=="private_offline": return
            response=owner.dispatch(raw)
            if response is not None: self.request.sendall(response)
        except (OSError,ValueError,ConnectionError):
            return
    def finish(self):
        self.server.owner._unregister(self.request)


class _TCP(socketserver.ThreadingTCPServer):
    allow_reuse_address=True
    daemon_threads=True
    def process_request(self,request,client_address):
        if not self.owner._slots.acquire(blocking=False):
            self.shutdown_request(request); return
        try: super().process_request(request,client_address)
        except Exception:
            self.owner._slots.release(); raise


class PeerListener:
    def __init__(self,protocol,host="127.0.0.1",port=0,timeout=5,max_connections=16,mode_poll_seconds=.1):
        self.protocol,self.host,self.port,self.timeout=protocol,host,int(port),float(timeout)
        self.killed=threading.Event(); self.server=None; self.thread=None; self.monitor=None
        self._slots=threading.BoundedSemaphore(max_connections); self._active=set(); self._condition=threading.Condition()
        self._gate=threading.RLock(); self._generation=0; self.mode_poll_seconds=mode_poll_seconds
    def start(self):
        if self.protocol.store.mode()=="private_offline": raise PermissionError("Private Offline peer listener is disabled")
        if self.server: return self.address
        self.killed.clear(); self.server=_TCP((self.host,self.port),_Handler); self.server.owner=self
        self.thread=threading.Thread(target=self.server.serve_forever,daemon=True); self.thread.start()
        self.monitor=threading.Thread(target=self._monitor_mode,daemon=True); self.monitor.start()
        return self.address
    @property
    def address(self): return self.server.server_address if self.server else None
    def _register(self,sock):
        with self._condition: self._active.add(sock)
    def _unregister(self,sock):
        with self._condition:
            self._active.discard(sock); self._slots.release(); self._condition.notify_all()
    def dispatch(self,raw):
        with self._gate:
            if self.killed.is_set() or self.protocol.store.mode()=="private_offline": return None
            generation=self._generation; response=self.protocol.handle_bytes(raw)
            if generation!=self._generation or self.killed.is_set() or self.protocol.store.mode()=="private_offline": return None
            return response
    def _monitor_mode(self):
        while not self.killed.wait(self.mode_poll_seconds):
            if self.protocol.store.mode()=="private_offline":
                self.stop(_from_monitor=True); return
    def stop(self,_from_monitor=False):
        with self._gate:
            self.killed.set(); self._generation+=1
        with self._condition:
            sockets=list(self._active)
        for sock in sockets:
            try: sock.shutdown(socket.SHUT_RDWR)
            except OSError: pass
            try: sock.close()
            except OSError: pass
        server=self.server; thread=self.thread; monitor=self.monitor
        if server: server.shutdown(); server.server_close()
        if thread and thread is not threading.current_thread(): thread.join(timeout=self.timeout)
        with self._condition:
            self._condition.wait_for(lambda:not self._active,timeout=self.timeout)
        if monitor and not _from_monitor and monitor is not threading.current_thread(): monitor.join(timeout=self.timeout)
        self.server=None; self.thread=None; self.monitor=None
    def set_private_offline(self):
        with self._gate:
            self.protocol.store.set_mode("private_offline"); self.killed.set(); self._generation+=1
        self.stop()


class PeerClient:
    def __init__(self,timeout=5): self.timeout=float(timeout);self._lock=threading.Condition();self._active=set();self._reservations=0
    def exchange(self,address,frame,allowed=None,gate=None):
        raw=encode_frame(frame)
        lock=gate or threading.RLock()
        with lock:
            with self._lock:
                if allowed and not allowed():raise RuntimeError("outbound exchange cancelled")
                self._reservations+=1
        try:sock=socket.create_connection(address,timeout=self.timeout)
        except Exception:
            with self._lock:self._reservations-=1;self._lock.notify_all()
            raise
        with sock:
            with lock:
                with self._lock:
                    self._reservations-=1;self._active.add(sock);self._lock.notify_all()
                    if allowed and not allowed():self._active.discard(sock);self._lock.notify_all();raise RuntimeError("outbound exchange cancelled")
            try:sock.settimeout(self.timeout); sock.sendall(raw); return decode_frame(recv_frame(sock))
            finally:
                with self._lock:self._active.discard(sock);self._lock.notify_all()
    def close_all(self):
        with self._lock:sockets=list(self._active)
        for sock in sockets:
            try:sock.shutdown(socket.SHUT_RDWR)
            except OSError:pass
            try:sock.close()
            except OSError:pass
        with self._lock:self._lock.wait_for(lambda:not self._active and self._reservations==0,timeout=self.timeout)
