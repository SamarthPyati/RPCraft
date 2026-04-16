"""
client.py
─────────
Standalone RPC client REPL. Connect to a running server.py instance.

Usage:
  python client.py                        # Secure RPC → localhost:9000
  python client.py --insecure             # Plain RPC (must match server mode)
  python client.py --host 192.168.1.5     # Connect to remote server
  python client.py --port 9999            # Custom port
  python client.py --key mysecretkey     # Custom shared secret (must match server)

Available commands in the REPL:
  <method> <arg1> <arg2> ...   Call a remote procedure
  list                          Show all registered methods (fetched from server)
  help                          Show usage examples
  quit / exit / q               Disconnect and exit
"""

import sys
import os
import argparse
import shlex
import time
import json

sys.path.insert(0, os.path.dirname(__file__))

from core.rpc_core import RPCClient, RPCException
from secure.secure_rpc import SecureRPCClient

# ─── ANSI colours ─────────────────────────────────────────────────────────────
R      = '\033[0m'
BOLD   = '\033[1m'
DIM    = '\033[2m'
RED    = '\033[91m'
GREEN  = '\033[92m'
YELLOW = '\033[93m'
BLUE   = '\033[94m'
CYAN   = '\033[96m'
MAGENTA = '\033[95m'

# ─── Known methods (used for local 'list' without a server call) ───────────────
KNOWN_METHODS = [
    "math.add", "math.subtract", "math.multiply", "math.divide",
    "math.sqrt", "math.factorial",
    "str.reverse", "str.uppercase", "str.word_count", "str.caesar",
    "kv.set", "kv.get", "kv.delete", "kv.list",
    "auth.login", "auth.whoami",
    "sys.time", "sys.ping", "sys.info",
]

EXAMPLES = [
    ("math.add 10 32",                    "→ 42"),
    ("math.multiply 6 7",                 "→ 42"),
    ("math.factorial 10",                 "→ 3628800"),
    ('str.caesar "Hello World" 13',       "→ Uryyb Jbeyq"),
    ("str.reverse hello",                 "→ olleh"),
    ("kv.set mykey myvalue",              "→ stored"),
    ("kv.get mykey",                      "→ myvalue"),
    ("kv.list",                           "→ [...]"),
    ("auth.login alice password123",      "→ token"),
    ("sys.ping",                          "→ pong"),
    ("sys.time",                          "→ server timestamp"),
    ("sys.info",                          "→ OS / Python / PID"),
]


def print_banner(host, port, secure):
    width = 65
    label = f"RPC CLIENT  ─  {'SECURE' if secure else 'INSECURE'} MODE"
    colour = GREEN if secure else YELLOW

    print(f"\n{colour}{'╔' + '═'*(width-2) + '╗'}")
    pad = (width - 2 - len(label)) // 2
    print(f"║{' '*pad}{BOLD}{label}{R}{colour}{' '*(width-2-pad-len(label))}║")
    print(f"{'╚' + '═'*(width-2) + '╝'}{R}\n")
    print(f"  {BOLD}Server:{R}  {colour}{host}:{port}{R}")
    if not secure:
        print(f"  {BOLD}Mode:{R}    {RED}Insecure — traffic is plaintext{R}")
    print()


def print_help():
    print(f"\n  {BOLD}Usage:{R}  <method> [arg1] [arg2] ...\n")
    print(f"  {BOLD}Commands:{R}")
    print(f"    {CYAN}list{R}   — show all available remote procedures")
    print(f"    {CYAN}help{R}   — show this help + examples")
    print(f"    {CYAN}quit{R}   — disconnect and exit\n")
    print(f"  {BOLD}Examples:{R}")
    for cmd, hint in EXAMPLES:
        print(f"    {YELLOW}{cmd:<40}{R}  {DIM}{hint}{R}")
    print()


def parse_args(raw: str):
    """
    Parse a REPL input line into (method, params).
    Uses shlex so quoted strings like "Hello World" are kept together.
    Auto-converts args to int/float where possible.
    """
    parts = shlex.split(raw)
    if not parts:
        return None, []
    method = parts[0]
    params = []
    for a in parts[1:]:
        try:
            params.append(int(a))
        except ValueError:
            try:
                params.append(float(a))
            except ValueError:
                params.append(a)
    return method, params


def repl(client, secure: bool):
    """Main interactive REPL loop."""
    mode_tag = f"{GREEN}secure{R}" if secure else f"{YELLOW}insecure{R}"
    prompt   = f"  {CYAN}{BOLD}rpc{R}{DIM}({mode_tag}{DIM}){R}{CYAN}>{R} "

    print(f"  {DIM}Type {R}{CYAN}help{R}{DIM} for examples or {R}{CYAN}list{R}{DIM} for all methods.{R}\n")

    while True:
        try:
            line = input(prompt).strip()
        except (EOFError, KeyboardInterrupt):
            print()
            break

        if not line:
            continue

        cmd = line.lower()

        # ── Built-in commands ───────────────────────────────────────────────
        if cmd in ('quit', 'exit', 'q'):
            break

        if cmd == 'help':
            print_help()
            continue

        if cmd == 'list':
            print(f"\n  {BOLD}Available methods:{R}")
            for m in KNOWN_METHODS:
                print(f"    {YELLOW}{m}{R}")
            print()
            continue

        # ── Parse & call ────────────────────────────────────────────────────
        try:
            method, params = parse_args(line)
        except ValueError as e:
            print(f"  {RED}✗ Parse error: {e}{R}\n")
            continue

        if method is None:
            continue

        try:
            t0     = time.perf_counter()
            result = client.call(method, params)
            ms     = (time.perf_counter() - t0) * 1000

            # Pretty-print dicts/lists, scalars inline
            if isinstance(result, (dict, list)):
                formatted = json.dumps(result, indent=4)
                # indent each line
                formatted = '\n'.join('    ' + l for l in formatted.splitlines())
                print(f"\n  {GREEN}✓{R} {BOLD}{method}{R}  {DIM}({ms:.1f} ms){R}")
                print(f"{formatted}\n")
            else:
                print(f"  {GREEN}✓{R}  {GREEN}{result}{R}  {DIM}({ms:.1f} ms){R}\n")

        except RPCException as e:
            print(f"  {RED}✗ Error [{e.code}]: {e.message}{R}\n")
        except Exception as e:
            print(f"  {RED}✗ {e}{R}\n")

    print(f"\n  {DIM}Session ended. Goodbye!{R}\n")


def main():
    parser = argparse.ArgumentParser(
        description="RPC From Scratch — Interactive Client",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python client.py                         # secure, localhost:9000
  python client.py --insecure --port 9090  # insecure, custom port
  python client.py --host 192.168.1.5      # connect to remote server
  python client.py --key my_shared_secret  # custom key (must match server)
        """
    )
    parser.add_argument('--host',     default='127.0.0.1', help='Server host (default: 127.0.0.1)')
    parser.add_argument('--port',     type=int, default=9000, help='Server port (default: 9000)')
    parser.add_argument('--insecure', action='store_true', help='Connect without encryption/HMAC')
    parser.add_argument('--key',      default='cs3403_network_security_key_2024',
                        help='Shared secret for secure mode (must match server)')
    parser.add_argument('--timeout',  type=float, default=10.0,
                        help='Per-call timeout in seconds (default: 10)')
    args = parser.parse_args()

    secure = not args.insecure
    print_banner(args.host, args.port, secure)

    # Build client
    try:
        if secure:
            client = SecureRPCClient(args.host, args.port,
                                     secret_key=args.key.encode(),
                                     timeout=args.timeout)
        else:
            client = RPCClient(args.host, args.port, timeout=args.timeout)

        client.connect()
    except ConnectionRefusedError:
        print(f"  {RED}✗ Connection refused — is server.py running on {args.host}:{args.port}?{R}\n")
        sys.exit(1)
    except Exception as e:
        print(f"  {RED}✗ Could not connect: {e}{R}\n")
        sys.exit(1)

    mode = f"{'Secure' if secure else 'Insecure'} RPC"
    print(f"  {GREEN}✓ Connected via {mode}{R}  {DIM}({args.host}:{args.port}){R}\n")

    try:
        repl(client, secure)
    finally:
        client.disconnect()


if __name__ == '__main__':
    main()
