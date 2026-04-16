"""
server.py
─────────
Standalone RPC server entry point. Run this in one terminal, then
connect to it from client.py in another terminal (or another machine).

Usage:
  python server.py                        # Secure RPC on 0.0.0.0:9000
  python server.py --insecure             # Plain (unencrypted) RPC
  python server.py --port 9999            # Custom port
  python server.py --host 0.0.0.0        # Bind to all interfaces (default)
  python server.py --key mysecretkey     # Custom shared secret (must match client)
"""

import sys
import os
import argparse
import signal
import time
import logging

sys.path.insert(0, os.path.dirname(__file__))

from core.rpc_core import RPCServer
from secure.secure_rpc import SecureRPCServer
from services.demo_services import register_all

# ─── ANSI colours ─────────────────────────────────────────────────────────────
R      = '\033[0m'
BOLD   = '\033[1m'
DIM    = '\033[2m'
RED    = '\033[91m'
GREEN  = '\033[92m'
YELLOW = '\033[93m'
BLUE   = '\033[94m'
CYAN   = '\033[96m'

# Suppress the default root-level logging; we'll configure our own below
logging.basicConfig(
    level=logging.INFO,
    format=f'{DIM}%(asctime)s{R} {CYAN}[%(levelname)s]{R} %(name)s: %(message)s',
    datefmt='%H:%M:%S',
)


def print_banner(host, port, secure):
    width = 65
    mode_label = f"{'SECURE' if secure else 'INSECURE'} RPC SERVER"
    colour = GREEN if secure else YELLOW

    print(f"\n{colour}{'╔' + '═'*(width-2) + '╗'}")
    pad = (width - 2 - len(mode_label)) // 2
    print(f"║{' '*pad}{BOLD}{mode_label}{R}{colour}{' '*(width-2-pad-len(mode_label))}║")
    print(f"{'╚' + '═'*(width-2) + '╝'}{R}")
    print()
    print(f"  {BOLD}Listening:{R}  {colour}{host}:{port}{R}")
    if secure:
        print(f"  {BOLD}Security:{R}   AES-128-CTR encryption · HMAC-SHA256 · nonce replay protection")
    else:
        print(f"  {BOLD}Security:{R}   {RED}None — all traffic is plaintext (demo/insecure mode){R}")
    print()
    print(f"  {DIM}Press Ctrl+C to stop.{R}\n")


def main():
    parser = argparse.ArgumentParser(
        description="RPC From Scratch — Standalone Server",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python server.py                         # secure, port 9000
  python server.py --insecure --port 9090  # insecure, custom port
  python server.py --key my_shared_secret  # custom key (match with client)
        """
    )
    parser.add_argument('--host',     default='0.0.0.0', help='Bind address (default: 0.0.0.0)')
    parser.add_argument('--port',     type=int, default=9000, help='Listen port (default: 9000)')
    parser.add_argument('--insecure', action='store_true', help='Run without encryption/HMAC')
    parser.add_argument('--key',      default='cs3403_network_security_key_2024',
                        help='Shared secret for secure mode (must match client)')
    args = parser.parse_args()

    secure = not args.insecure
    print_banner(args.host, args.port, secure)

    # Build server
    if secure:
        secret = args.key.encode()
        server = SecureRPCServer(host=args.host, port=args.port, secret_key=secret)
    else:
        server = RPCServer(host=args.host, port=args.port)

    register_all(server)

    print(f"  {BOLD}Registered procedures ({len(server.registered_methods)}):{R}")
    for m in server.registered_methods:
        print(f"    {YELLOW}{m}{R}")
    print()

    # Graceful Ctrl+C shutdown
    def _shutdown(sig, frame):
        print(f"\n\n  {DIM}Shutting down server...{R}")
        server.stop()
        sys.exit(0)

    signal.signal(signal.SIGINT, _shutdown)
    signal.signal(signal.SIGTERM, _shutdown)

    # Start blocking — the main thread parks here until Ctrl+C
    server.start(blocking=True)


if __name__ == '__main__':
    main()
