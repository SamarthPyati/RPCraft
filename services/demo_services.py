"""
services/demo_services.py
─────────────────────────
A realistic set of remote procedures used throughout the demo.
Covers: math, string ops, file-like storage, system info, auth simulation.

Register all services on a server with:
    from services.demo_services import register_all
    register_all(server)
"""

import math
import time
import hashlib
import platform
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..'))
from core.rpc_core import RPCServer, RPCException, RPCErrorCode

# ── In-memory key-value store (simulates a remote database) ──────────────────
_KV_STORE: dict = {}

# ── Simulated user accounts (username → hashed_password) ─────────────────────
_USERS = {
    "alice":   hashlib.sha256(b"password123").hexdigest(),
    "bob":     hashlib.sha256(b"securepass").hexdigest(),
    "admin":   hashlib.sha256(b"admin1234").hexdigest(),
}


# ─── Math Services ────────────────────────────────────────────────────────────

def svc_add(a, b):
    """Add two numbers."""
    return a + b

def svc_subtract(a, b):
    """Subtract b from a."""
    return a - b

def svc_multiply(a, b):
    """Multiply two numbers."""
    return a * b

def svc_divide(a, b):
    """Divide a by b. Raises error on division by zero."""
    if b == 0:
        raise RPCException(RPCErrorCode.INVALID_PARAMS, "Division by zero")
    return a / b

def svc_sqrt(n):
    """Square root."""
    if n < 0:
        raise RPCException(RPCErrorCode.INVALID_PARAMS, "Cannot sqrt negative number")
    return math.sqrt(n)

def svc_factorial(n):
    """Factorial of n (max 20)."""
    if not isinstance(n, int) or n < 0:
        raise RPCException(RPCErrorCode.INVALID_PARAMS, "n must be non-negative integer")
    if n > 20:
        raise RPCException(RPCErrorCode.INVALID_PARAMS, "n too large (max 20)")
    return math.factorial(n)


# ─── String Services ──────────────────────────────────────────────────────────

def svc_reverse(s):
    """Reverse a string."""
    return s[::-1]

def svc_uppercase(s):
    """Convert string to uppercase."""
    return s.upper()

def svc_lowercase(s):
    """Convert string to uppercase."""
    return s.lower()

def svc_word_count(s):
    """Count words in a string."""
    return len(s.split())

def svc_caesar_cipher(text, shift):
    """Apply Caesar cipher with given shift."""
    result = []
    for ch in text:
        if ch.isalpha():
            base = ord('A') if ch.isupper() else ord('a')
            result.append(chr((ord(ch) - base + shift) % 26 + base))
        else:
            result.append(ch)
    return ''.join(result)


# ─── Key-Value Store Services ─────────────────────────────────────────────────

def svc_kv_set(key, value):
    """Store a value in the remote KV store."""
    _KV_STORE[str(key)] = value
    return {"status": "ok", "key": key}

def svc_kv_get(key):
    """Retrieve a value from the remote KV store."""
    if str(key) not in _KV_STORE:
        raise RPCException(RPCErrorCode.METHOD_NOT_FOUND, f"Key '{key}' not found")
    return _KV_STORE[str(key)]

def svc_kv_delete(key):
    """Delete a key from the remote KV store."""
    if str(key) not in _KV_STORE:
        raise RPCException(RPCErrorCode.METHOD_NOT_FOUND, f"Key '{key}' not found")
    del _KV_STORE[str(key)]
    return {"status": "deleted", "key": key}

def svc_kv_list():
    """List all keys in the remote KV store."""
    return list(_KV_STORE.keys())


# ─── Authentication Simulation ────────────────────────────────────────────────
# NOTE: This is the INSECURE version — credentials travel in plaintext!
# The attack demo will sniff these off the wire.

def svc_login(username, password):
    """
    INSECURE login — credentials sent as plaintext JSON.
    Returns a simple token on success.
    Used in the attack demo to show credential sniffing.
    """
    hashed = hashlib.sha256(password.encode()).hexdigest()
    if username not in _USERS:
        raise RPCException(RPCErrorCode.UNAUTHORIZED, "User not found")
    if _USERS[username] != hashed:
        raise RPCException(RPCErrorCode.UNAUTHORIZED, "Wrong password")

    # Very weak token — just username + timestamp (no signing!)
    token = f"{username}:{int(time.time())}"
    return {"status": "ok", "token": token, "user": username}

def svc_whoami(token):
    """Decode the insecure token (no validation)."""
    try:
        username, ts = token.split(":")
        return {"user": username, "issued_at": int(ts)}
    except Exception:
        raise RPCException(RPCErrorCode.UNAUTHORIZED, "Invalid token")


# ─── System Info ──────────────────────────────────────────────────────────────

def svc_server_time():
    """Return server timestamp."""
    return {"time": time.strftime('%Y-%m-%d %H:%M:%S'), "ts": time.time()}

def svc_ping(msg=""):
    """Simple ping/pong."""
    return {"pong": True, "echo": msg, "server_ts": time.time()}

def svc_system_info():
    """Return basic server system info (for demo purposes)."""
    return {
        "os":      platform.system(),
        "python":  platform.python_version(),
        "pid":     os.getpid(),
        "uptime":  time.time(),
    }


# ─── Registration Helper ──────────────────────────────────────────────────────

SERVICE_MAP = {
    # Math
    "math.add":        svc_add,
    "math.subtract":   svc_subtract,
    "math.multiply":   svc_multiply,
    "math.divide":     svc_divide,
    "math.sqrt":       svc_sqrt,
    "math.factorial":  svc_factorial,
    # Strings
    "str.reverse":     svc_reverse,
    "str.uppercase":   svc_uppercase,
    "str.lowercase":   svc_lowercase,
    "str.word_count":  svc_word_count,
    "str.caesar":      svc_caesar_cipher,
    # KV Store
    "kv.set":          svc_kv_set,
    "kv.get":          svc_kv_get,
    "kv.delete":       svc_kv_delete,
    "kv.list":         svc_kv_list,
    # Auth (insecure — for demo)
    "auth.login":      svc_login,
    "auth.whoami":     svc_whoami,
    # System
    "sys.time":        svc_server_time,
    "sys.ping":        svc_ping,
    "sys.info":        svc_system_info,
}


def register_all(server: RPCServer):
    """Register every service on the given server instance."""
    for name, fn in SERVICE_MAP.items():
        server.register_fn(fn, name=name)
    print(f"[+] Registered {len(SERVICE_MAP)} procedures on server.")
