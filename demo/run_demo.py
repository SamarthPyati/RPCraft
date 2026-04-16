"""
demo/run_demo.py
────────────────
Master interactive demo script. Run this for your presentation.
Shows all layers of the project in sequence with clear output.

Usage:
  python demo/run_demo.py              # Full demo
  python demo/run_demo.py --part 1     # Only Layer 1 (basic RPC)
  python demo/run_demo.py --part 2     # Only Layer 2 (attacks)
  python demo/run_demo.py --part 3     # Only Layer 3 (secure RPC)
  python demo/run_demo.py --interactive  # REPL mode
"""

import sys
import os
import time
import shlex
import logging
import argparse
import threading

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..'))

from core.rpc_core import RPCServer, RPCClient, RPCException
from services.demo_services import register_all
from attacks.attack_demo import run_all_attacks
from secure.secure_rpc import SecureRPCServer, SecureRPCClient, run_security_comparison

# ─── ANSI colors ──────────────────────────────────────────────────────────────
R = '\033[0m' # reset
RED    = '\033[91m'
GREEN  = '\033[92m'
YELLOW = '\033[93m'
BLUE   = '\033[94m'
CYAN   = '\033[96m'
BOLD   = '\033[1m'
DIM    = '\033[2m'


def header(text, color=BLUE):
    width = 65
    print(f"\n{color}{'╔' + '═'*(width-2) + '╗'}")
    padding = (width - 2 - len(text)) // 2
    print(f"║{' '*padding}{BOLD}{text}{R}{color}{' '*(width-2-padding-len(text))}║")
    print(f"{'╚' + '═'*(width-2) + '╝'}{R}")


def pause(msg="Press Enter to continue..."):
    input(f"\n  {DIM}{msg}{R}")


# ─── Part 1: Basic RPC Demo ───────────────────────────────────────────────────

def demo_basic_rpc():
    header("PART 1 — RPC FROM SCRATCH: BASIC DEMO")
    print(f"""
  {BOLD}What is RPC?{R}
  Remote Procedure Call lets a client call a function
  that executes on a REMOTE server — looks like a local call.

  Our implementation:
    TCP socket  →  raw byte transport
    JSON        →  serialization/deserialization
    5-tuple key →  request/response matching
    Proxy magic →  client.proxy.add(2,3) looks local
  """)

    server = RPCServer(host='127.0.0.1', port=9300)
    register_all(server)
    server.start(blocking=False)
    time.sleep(0.2)

    print(f"  {CYAN}[Server] RPC server started on port 9300{R}")
    print(f"  {CYAN}[Server] {len(server.registered_methods)} remote procedures registered{R}\n")

    with RPCClient('127.0.0.1', 9300) as client:
        print(f"  {GREEN}[Client connected]{R}")

        # Math
        print(f"\n  {BOLD}── Math Services ──{R}")
        for method, params, label in [
            ('math.add',       [17, 25],     'math.add(17, 25)'),
            ('math.multiply',  [6, 7],       'math.multiply(6, 7)'),
            ('math.factorial', [10],         'math.factorial(10)'),
            ('math.sqrt',      [144],        'math.sqrt(144)'),
        ]:
            result = client.call(method, params)
            print(f"    {YELLOW}{label:<30}{R} = {GREEN}{result}{R}")

        # String ops
        print(f"\n  {BOLD}── String Services ──{R}")
        for method, params, label in [
            ('str.reverse',    ['hello world'],    'str.reverse("hello world")'),
            ('str.caesar',     ['Attack at dawn', 3], 'str.caesar("Attack at dawn", 3)'),
            ('str.word_count', ['one two three four'], 'str.word_count(...)'),
        ]:
            result = client.call(method, params)
            print(f"    {YELLOW}{label:<40}{R} = {GREEN}{result}{R}")

        # KV Store
        print(f"\n  {BOLD}── Remote KV Store ──{R}")
        client.call('kv.set', ['university', 'RV University'])
        client.call('kv.set', ['course', 'CS3403 Network Security'])
        client.call('kv.set', ['semester', '6th'])
        keys = client.call('kv.list', [])
        print(f"    kv.list()  = {GREEN}{keys}{R}")
        val = client.call('kv.get', ['course'])
        print(f"    kv.get('course') = {GREEN}{val}{R}")

        # Auth (insecure — will be attacked in part 2)
        print(f"\n  {BOLD}── Authentication (Insecure) ──{R}")
        try:
            result = client.call('auth.login', ['alice', 'password123'])
            print(f"    auth.login('alice', 'password123') = {GREEN}{result}{R}")
        except RPCException as e:
            print(f"    {RED}Login failed: {e.message}{R}")

        # Error handling
        print(f"\n  {BOLD}── Error Handling ──{R}")
        try:
            client.call('math.divide', [10, 0])
        except RPCException as e:
            print(f"    math.divide(10, 0) → {RED}RPCException[{e.code}]: {e.message}{R}")
        try:
            client.call('unknown.method', [])
        except RPCException as e:
            print(f"    unknown.method()   → {RED}RPCException[{e.code}]: {e.message}{R}")

        # Proxy demo
        print(f"\n  {BOLD}── Magic Proxy (looks like local call) ──{R}")
        print(f"    {DIM}# This line looks like a local function call:{R}")
        print(f"    {YELLOW}result = client.proxy.math_add(10, 32){R}")
        result = client.call('math.add', [10, 32])
        print(f"    {GREEN}result = {result}  (executed on remote server!){R}")

    server.stop()

    print(f"""
  {BOLD}Layer 1 Summary:{R}
    ✓ TCP socket transport with newline-delimited JSON framing
    ✓ Server-side procedure registry (decorator pattern)
    ✓ Client-side dynamic proxy
    ✓ Request/response ID matching for concurrent calls
    ✓ Typed error codes with exception propagation
    {RED}✗ No encryption — traffic is readable by anyone on the network
    ✗ No authentication — anyone can call any procedure
    ✗ No integrity — responses can be modified in transit{R}
  """)


# ─── Part 2: Attack Demo ──────────────────────────────────────────────────────

def demo_attacks():
    header("PART 2 — SECURITY VULNERABILITIES & ATTACKS")
    print(f"""
  We now demonstrate three attacks on the insecure RPC from Part 1.
  These attacks motivate every security mechanism in Part 3.
  """)
    run_all_attacks()


# ─── Part 3: Secure RPC ───────────────────────────────────────────────────────

def demo_secure():
    header("PART 3 — SECURE RPC: DEFENSES")
    print(f"""
  We now add three cryptographic layers to block every attack from Part 2.
  The public API is IDENTICAL — security is fully transparent to callers.
  """)
    run_security_comparison()


# ─── Interactive REPL ─────────────────────────────────────────────────────────

def demo_interactive():
    header("INTERACTIVE RPC DEMO — REPL")

    SECRET = b'cs3403_network_security_key_2024'
    server = SecureRPCServer(host='127.0.0.1', port=9400, secret_key=SECRET)
    register_all(server)
    server.start(blocking=False)
    time.sleep(0.2)

    # Silence INFO logs from background threads so they don't bleed
    # into the interactive prompt line while the user is typing.
    logging.disable(logging.INFO)

    print(f"  {GREEN}Secure RPC server running on port 9400{R}")
    print(f"""
  {BOLD}Available methods:{R}
    math.add  math.subtract  math.multiply  math.divide  math.sqrt  math.factorial
    str.reverse  str.uppercase  str.word_count  str.caesar
    kv.set  kv.get  kv.delete  kv.list
    auth.login  auth.whoami  sys.ping  sys.time  sys.info

  {BOLD}Commands:{R}
    {CYAN}<method> [arg1] [arg2] ...{R}   Call a remote procedure (args auto-parsed)
    {CYAN}list{R}                          Show all registered methods
    {CYAN}quit{R}                          Disconnect and exit

  {BOLD}Examples:{R}
    {YELLOW}math.add 10 32{R}
    {YELLOW}str.caesar "Hello World" 13{R}
    {YELLOW}kv.set mykey myvalue{R}
    {YELLOW}auth.login alice password123{R}
  """)

    prompt = f"  {CYAN}{BOLD}rpc>{R} "

    with SecureRPCClient('127.0.0.1', 9400, secret_key=SECRET) as client:
        while True:
            try:
                line = input(prompt).strip()
            except (EOFError, KeyboardInterrupt):
                print()
                break

            if not line:
                continue
            if line.lower() in ('quit', 'exit', 'q'):
                break
            if line.lower() == 'list':
                print()
                for m in server.registered_methods:
                    print(f"    {YELLOW}{m}{R}")
                print()
                continue

            try:
                parts = shlex.split(line)
            except ValueError as e:
                print(f"  {RED}✗ Parse error: {e}{R}\n")
                continue

            if not parts:
                continue

            method   = parts[0]
            raw_args = parts[1:]

            # Auto-parse args: int → float → string
            params = []
            for a in raw_args:
                try:    params.append(int(a))
                except ValueError:
                    try:    params.append(float(a))
                    except ValueError:
                        params.append(a)

            try:
                t0      = time.perf_counter()
                result  = client.call(method, params)
                latency = (time.perf_counter() - t0) * 1000
                print(f"  {GREEN}✓  {result}{R}  {DIM}({latency:.1f} ms){R}\n")
            except RPCException as e:
                print(f"  {RED}✗ Error [{e.code}]: {e.message}{R}\n")
            except Exception as e:
                print(f"  {RED}✗ {e}{R}\n")

    # Restore logging
    logging.disable(logging.NOTSET)
    server.stop()
    print(f"\n  {DIM}Session ended.{R}")


# ─── Full Demo ────────────────────────────────────────────────────────────────

def run_full_demo(interactive=False):
    header("RPC FROM SCRATCH — CS3403 NETWORK SECURITY", CYAN)
    print(f"""
  {BOLD}Project:{R}  Implementation of RPC from Scratch & Security Analysis
  {BOLD}Course:{R}   CS3403 — Network Security | B.Tech 6th Semester
  {BOLD}College:{R}  RV University, Bengaluru

  {BOLD}What we will demonstrate:{R}
    Part 1 — Build RPC from scratch (TCP + JSON + proxy)
    Part 2 — Attack insecure RPC (sniff, replay, tamper)
    Part 3 — Secure RPC (AES + HMAC + nonce replay protection)
  """)

    if not interactive:
        demo_basic_rpc()
        print(f"\n  {DIM}[Part 1 complete]{R}")
        time.sleep(0.5)

        demo_attacks()
        print(f"\n  {DIM}[Part 2 complete]{R}")
        time.sleep(0.5)

        demo_secure()
        print(f"\n  {DIM}[Part 3 complete]{R}")

        header("DEMO COMPLETE", GREEN)
        print(f"""
  {BOLD}What we built:{R}
    ✓  RPCServer  — TCP listener, procedure registry, dispatcher
    ✓  RPCClient  — connection manager, dynamic proxy
    ✓  Transport  — newline-delimited JSON framing
    ✓  19 remote procedures across 5 service categories
    ✓  3 attacks demonstrated (sniff / replay / tamper)
    ✓  SecureRPCServer/Client — AES + HMAC + nonce protection
    ✓  Side-by-side comparison: insecure vs secure
        """)
    else:
        demo_interactive()


# ─── Entry Point ──────────────────────────────────────────────────────────────

if __name__ == '__main__':
    parser = argparse.ArgumentParser(description="RPC from Scratch — Demo")
    parser.add_argument('--part', type=int, choices=[1, 2, 3],
                        help="Run only a specific part")
    parser.add_argument('--interactive', action='store_true',
                        help="Interactive REPL mode")
    args = parser.parse_args()

    if args.interactive:
        demo_interactive()
    elif args.part == 1:
        demo_basic_rpc()
    elif args.part == 2:
        demo_attacks()
    elif args.part == 3:
        demo_secure()
    else:
        run_full_demo()
