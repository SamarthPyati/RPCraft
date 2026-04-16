"""
core/rpc_core.py
────────────────
The foundation of our RPC system. Implements:
  - RPCMessage  : standard wire format (JSON over TCP)
  - RPCError    : typed error codes
  - Transport   : low-level send/recv over raw sockets
  - RPCServer   : registers procedures, handles incoming calls
  - RPCClient   : creates stub proxies that look like local function calls

Wire format (newline-delimited JSON):
  REQUEST  → {"id": 1, "method": "add", "params": [2, 3], "ts": 1700000000.0}
  RESPONSE → {"id": 1, "result": 5,   "error": null,      "ts": 1700000000.1}
  ERROR    → {"id": 1, "result": null, "error": {"code": 404, "msg": "..."}}
"""

import json
import socket
import threading
import time
import traceback
import logging
from typing import Any, Callable, Dict, Optional

logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s [%(levelname)s] %(name)s: %(message)s',
    datefmt='%H:%M:%S'
)


# ─── Error Codes ──────────────────────────────────────────────────────────────

class RPCErrorCode:
    METHOD_NOT_FOUND  = 404
    INVALID_PARAMS    = 400
    INTERNAL_ERROR    = 500
    TIMEOUT           = 408
    UNAUTHORIZED      = 401
    PARSE_ERROR       = 400


class RPCException(Exception):
    def __init__(self, code: int, message: str):
        super().__init__(message)
        self.code = code
        self.message = message

    def to_dict(self):
        return {"code": self.code, "msg": self.message}

    @classmethod
    def from_dict(cls, d):
        return cls(d.get("code", 500), d.get("msg", "Unknown error"))


# ─── Wire Protocol ────────────────────────────────────────────────────────────

BUFFER_SIZE   = 65536   # 64 KB receive buffer
MESSAGE_DELIM = b'\n'   # newline-delimited framing


class Transport:
    """
    Handles raw byte I/O over a TCP socket.
    Messages are newline-delimited JSON strings.
    """

    @staticmethod
    def send(sock: socket.socket, payload: dict) -> None:
        """Serialize payload to JSON and send over socket."""
        raw = json.dumps(payload).encode('utf-8') + MESSAGE_DELIM
        sock.sendall(raw)

    @staticmethod
    def recv(sock: socket.socket, timeout: float = None) -> Optional[dict]:
        """
        Read one newline-terminated JSON message from socket.
        timeout=None → block indefinitely (used server-side).
        timeout=<float> → raise RPCException on expiry (used client-side).
        """
        sock.settimeout(timeout)
        buf = b''
        try:
            while True:
                chunk = sock.recv(BUFFER_SIZE)
                if not chunk:
                    return None   # Connection closed cleanly
                buf += chunk
                if MESSAGE_DELIM in buf:
                    line, _ = buf.split(MESSAGE_DELIM, 1)
                    return json.loads(line.decode('utf-8'))
        except socket.timeout:
            raise RPCException(RPCErrorCode.TIMEOUT, "Request timed out")
        except json.JSONDecodeError as e:
            raise RPCException(RPCErrorCode.PARSE_ERROR, f"Malformed message: {e}")


# ─── RPC Server ───────────────────────────────────────────────────────────────

class RPCServer:
    """
    Listens on a TCP port. For each incoming connection, spins up
    a thread and dispatches JSON-RPC calls to registered procedures.
    """

    def __init__(self, host: str = '0.0.0.0', port: int = 9000):
        self.host = host
        self.port = port
        self._methods: Dict[str, Callable] = {}
        self._running = False
        self._lock = threading.Lock()
        self._call_log = []          # [(ts, method, params, result_or_error)]
        self.logger = logging.getLogger('RPCServer')

    # ── Registration ──────────────────────────────────────────────────────────

    def register(self, name: str = None):
        """
        Decorator to register a Python function as a remote procedure.

        @server.register()
        def add(a, b):
            return a + b

        @server.register(name='math.multiply')
        def multiply(x, y):
            return x * y
        """
        def decorator(fn: Callable):
            method_name = name or fn.__name__
            self._methods[method_name] = fn
            self.logger.info(f"Registered procedure: '{method_name}'")
            return fn
        return decorator

    def register_fn(self, fn: Callable, name: str = None):
        """Non-decorator version of register()."""
        method_name = name or fn.__name__
        self._methods[method_name] = fn
        self.logger.info(f"Registered procedure: '{method_name}'")

    @property
    def registered_methods(self):
        return list(self._methods.keys())

    # ── Dispatch ──────────────────────────────────────────────────────────────

    def _dispatch(self, request: dict) -> dict:
        """
        Core dispatch logic:
          1. Validate request structure
          2. Look up the method
          3. Call it with provided params
          4. Return result or error response
        """
        req_id = request.get('id', 0)
        method = request.get('method')
        params = request.get('params', [])

        if not method:
            return self._error_response(req_id, RPCErrorCode.INVALID_PARAMS,
                                         "Missing 'method' field")

        if method not in self._methods:
            return self._error_response(req_id, RPCErrorCode.METHOD_NOT_FOUND,
                                         f"Method '{method}' not found")

        fn = self._methods[method]

        try:
            # Support both positional list and keyword dict params
            if isinstance(params, list):
                result = fn(*params)
            elif isinstance(params, dict):
                result = fn(**params)
            else:
                raise RPCException(RPCErrorCode.INVALID_PARAMS, "params must be list or dict")

            response = {
                "id": req_id,
                "result": result,
                "error": None,
                "ts": time.time()
            }

        except RPCException as e:
            response = self._error_response(req_id, e.code, e.message)

        except TypeError as e:
            response = self._error_response(req_id, RPCErrorCode.INVALID_PARAMS,
                                             f"Wrong arguments: {e}")

        except Exception as e:
            self.logger.error(f"Internal error in '{method}': {traceback.format_exc()}")
            response = self._error_response(req_id, RPCErrorCode.INTERNAL_ERROR, str(e))

        # Log the call
        with self._lock:
            self._call_log.append({
                "ts":     time.strftime('%H:%M:%S'),
                "method": method,
                "params": params,
                "ok":     response["error"] is None
            })

        return response

    @staticmethod
    def _error_response(req_id, code, msg):
        return {"id": req_id, "result": None,
                "error": {"code": code, "msg": msg}, "ts": time.time()}

    # ── Connection Handler ────────────────────────────────────────────────────

    def _handle_client(self, conn: socket.socket, addr):
        """Serve one client connection (runs in its own thread)."""
        self.logger.info(f"Client connected: {addr[0]}:{addr[1]}")
        try:
            while True:
                # timeout=None → block until the client sends something
                # This allows idle interactive sessions without disconnecting
                request = Transport.recv(conn, timeout=None)
                if request is None:
                    break

                self.logger.debug(f"← {request.get('method')}({request.get('params')})")
                response = self._dispatch(request)
                self.logger.debug(f"→ result={response.get('result')}")
                Transport.send(conn, response)

        except RPCException as e:
            self.logger.warning(f"RPC error from {addr}: {e}")
        except (ConnectionResetError, BrokenPipeError):
            pass
        finally:
            conn.close()
            self.logger.info(f"Client disconnected: {addr[0]}:{addr[1]}")

    # ── Main Loop ─────────────────────────────────────────────────────────────

    def start(self, blocking: bool = True):
        """Start the server. If blocking=False, runs in background thread."""
        server_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        server_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        server_sock.bind((self.host, self.port))
        server_sock.listen(10)
        self._running = True

        self.logger.info(f"RPC Server listening on {self.host}:{self.port}")
        self.logger.info(f"Registered methods: {self.registered_methods}")

        def _loop():
            while self._running:
                try:
                    server_sock.settimeout(1.0)
                    conn, addr = server_sock.accept()
                    t = threading.Thread(
                        target=self._handle_client,
                        args=(conn, addr),
                        daemon=True
                    )
                    t.start()
                except socket.timeout:
                    continue
                except OSError:
                    break
            server_sock.close()

        if blocking:
            _loop()
        else:
            t = threading.Thread(target=_loop, daemon=True)
            t.start()
            return t

    def stop(self):
        self._running = False

    def get_call_log(self):
        with self._lock:
            return list(self._call_log)


# ─── RPC Client ───────────────────────────────────────────────────────────────

class RPCClient:
    """
    Connects to an RPCServer and exposes remote procedures as
    local Python method calls via a dynamic proxy.

        client = RPCClient('127.0.0.1', 9000)
        client.connect()

        result = client.call('add', [2, 3])       # explicit
        result = client.proxy.add(2, 3)           # proxy (looks local!)
    """

    def __init__(self, host: str, port: int, timeout: float = 10.0):
        self.host = host
        self.port = port
        self.timeout = timeout
        self._sock: Optional[socket.socket] = None
        self._id_counter = 0
        self._lock = threading.Lock()
        self.logger = logging.getLogger('RPCClient')

    def connect(self):
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._sock.connect((self.host, self.port))
        self.logger.info(f"Connected to RPC server at {self.host}:{self.port}")
        return self

    def disconnect(self):
        if self._sock:
            self._sock.close()
            self._sock = None
            self.logger.info("Disconnected from RPC server")

    def __enter__(self):
        return self.connect()

    def __exit__(self, *_):
        self.disconnect()

    def _next_id(self) -> int:
        with self._lock:
            self._id_counter += 1
            return self._id_counter

    def call(self, method: str, params=None) -> Any:
        """
        Make a synchronous RPC call.
        Raises RPCException on error response from server.
        """
        if not self._sock:
            raise RuntimeError("Not connected. Call connect() first.")

        request = {
            "id":     self._next_id(),
            "method": method,
            "params": params or [],
            "ts":     time.time()
        }

        with self._lock:
            Transport.send(self._sock, request)
            # Client-side: use timeout so the call doesn't hang forever
            response = Transport.recv(self._sock, timeout=self.timeout)

        if response is None:
            raise RPCException(RPCErrorCode.TIMEOUT, "No response from server")

        if response.get('error'):
            raise RPCException.from_dict(response['error'])

        return response['result']

    @property
    def proxy(self):
        """
        Returns a magic proxy object where any attribute access becomes an RPC call.

        client.proxy.add(2, 3)  →  client.call('add', [2, 3])
        """
        return _RPCProxy(self)


class _RPCProxy:
    """Magic proxy: attribute access creates callable stubs."""

    def __init__(self, client: RPCClient):
        self._client = client

    def __getattr__(self, method_name: str):
        def stub(*args, **kwargs):
            params = list(args) if args else kwargs
            return self._client.call(method_name, params)
        stub.__name__ = method_name
        return stub


# ─── Smoke test ───────────────────────────────────────────────────────────────

if __name__ == '__main__':
    import time

    # ── Start server ──────────────────────────────────────────────────────────
    server = RPCServer(port=9900)

    @server.register()
    def add(a, b):
        return a + b

    @server.register()
    def greet(name):
        return f"Hello, {name}! (from remote server)"

    @server.register(name='math.power')
    def power(base, exp):
        return base ** exp

    server.start(blocking=False)
    time.sleep(0.2)

    # ── Connect client ────────────────────────────────────────────────────────
    with RPCClient('127.0.0.1', 9900) as client:
        print("\n=== RPC Core Smoke Test ===")

        r1 = client.proxy.add(10, 32)
        print(f"  add(10, 32)          = {r1}")          # 42

        r2 = client.proxy.greet("Alice")
        print(f"  greet('Alice')       = {r2}")

        r3 = client.call('math.power', [2, 10])
        print(f"  math.power(2, 10)    = {r3}")          # 1024

        # Test error handling
        try:
            client.proxy.nonexistent_method()
        except RPCException as e:
            print(f"  nonexistent_method() → RPCException [{e.code}]: {e.message}")

    server.stop()
    print("\n[✓] rpc_core.py OK")
