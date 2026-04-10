"""
attacks/verify_attacks.py
─────────────────────────
Comprehensive attack verification and metrics collection.

Runs all three attacks and validates:
1. Attack 1 (Eavesdropping): Credentials captured in plaintext?
2. Attack 2 (Replay): Old request accepted without validation?
3. Attack 3 (Tampering): Results modified without detection?

Generates detailed metrics:
- Success/failure status
- Message counts and types
- Intercepted sensitive data
- Tampering detection rate

Usage:
    python attacks/verify_attacks.py              # Run with output
    python attacks/verify_attacks.py --json       # JSON output
    python attacks/verify_attacks.py --silent     # Minimal output
"""

import socket
import threading
import json
import time
import sys
import os
from typing import Dict, List, Tuple, Optional
from dataclasses import dataclass, asdict
from enum import Enum
import logging

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..'))

from core.rpc_core import RPCClient, RPCServer, Transport, RPCException
from services.demo_services import register_all

# ─── Cleanup Utilities ────────────────────────────────────────────────────────

def _cleanup_ports():
    """Force cleanup of listening sockets (macOS/Linux)."""
    import subprocess
    import os
    
    # Kill any Python processes still holding ports 9010-9012
    for port in [9010, 9011, 9012]:
        try:
            if os.uname().sysname == 'Darwin':  # macOS
                subprocess.run(
                    f"lsof -ti:{port} 2>/dev/null | xargs kill -9 2>/dev/null",
                    shell=True,
                    timeout=1
                )
            else:  # Linux
                subprocess.run(
                    f"fuser -k {port}/tcp 2>/dev/null",
                    shell=True,
                    timeout=1
                )
        except Exception:
            pass
    
    # Give OS time to release ports
    time.sleep(0.5)


# ─── Color & Formatting ──────────────────────────────────────────────────────

class Colors:
    RESET = '\033[0m'
    RED = '\033[91m'
    GREEN = '\033[92m'
    YELLOW = '\033[93m'
    CYAN = '\033[96m'
    BOLD = '\033[1m'
    DIM = '\033[2m'
    PASS = '\033[92m✓\033[0m'
    FAIL = '\033[91m✗\033[0m'


# ─── Cleanup Utilities ────────────────────────────────────────────────────────

def _cleanup_ports():
    """Allow OS to release ports from TIME_WAIT state."""
    # Simply wait for OS to naturally release ports
    # Using sleep instead of aggressive kill to avoid killing our own process
    time.sleep(1.5)


# ─── Result Data Classes ──────────────────────────────────────────────────────

class AttackStatus(Enum):
    PASSED = "PASSED"
    FAILED = "FAILED"
    PARTIAL = "PARTIAL"


@dataclass
class AttackMetrics:
    """Metrics for a single attack."""
    attack_name: str
    status: AttackStatus
    success: bool
    messages_intercepted: int = 0
    messages_inspected: int = 0
    sensitive_fields_found: List[str] = None
    tampering_count: int = 0
    replay_accepted: bool = False
    assertions_passed: int = 0
    assertions_failed: int = 0
    errors: List[str] = None
    duration_ms: float = 0.0

    def __post_init__(self):
        if self.sensitive_fields_found is None:
            self.sensitive_fields_found = []
        if self.errors is None:
            self.errors = []

    @property
    def total_assertions(self) -> int:
        return self.assertions_passed + self.assertions_failed

    def to_dict(self):
        d = asdict(self)
        d['status'] = self.status.value
        return d


@dataclass
class VerificationReport:
    """Overall verification report."""
    timestamp: float
    total_attacks: int = 3
    passed_attacks: int = 0
    failed_attacks: int = 0
    partial_attacks: int = 0
    attack_results: List[AttackMetrics] = None
    total_messages_intercepted: int = 0
    total_duration_ms: float = 0.0

    def __post_init__(self):
        if self.attack_results is None:
            self.attack_results = []

    @property
    def success_rate(self) -> float:
        """Percentage of attacks that passed."""
        if self.total_attacks == 0:
            return 0.0
        return (self.passed_attacks / self.total_attacks) * 100

    def to_dict(self):
        return {
            'timestamp': self.timestamp,
            'total_attacks': self.total_attacks,
            'passed': self.passed_attacks,
            'failed': self.failed_attacks,
            'partial': self.partial_attacks,
            'success_rate': self.success_rate,
            'total_messages_intercepted': self.total_messages_intercepted,
            'total_duration_ms': self.total_duration_ms,
            'attacks': [a.to_dict() for a in self.attack_results]
        }


# ─── Enhanced Proxies with Metrics ────────────────────────────────────────────

class EavesdropProxy:
    """ATTACK 1: Transparent TCP proxy that logs plaintext traffic."""

    def __init__(self, listen_port, target_host, target_port, verbose=True):
        self.listen_port = listen_port
        self.target_host = target_host
        self.target_port = target_port
        self.verbose = verbose
        self._running = False
        self.intercepted = []  # (direction, msg)
        self.metrics = {
            'requests': 0,
            'responses': 0,
            'credentials_found': [],
            'secrets_found': []
        }

    def _extract_sensitive_fields(self, msg: dict) -> Tuple[List[str], bool]:
        """Extract and identify sensitive fields in a message."""
        sensitive = []
        is_request = msg.get('method') is not None

        if is_request:
            method = msg.get('method', '')
            params = msg.get('params', [])

            # Credentials in auth.login
            if method == 'auth.login' and len(params) >= 2:
                sensitive.append(f"username={params[0]}")
                sensitive.append(f"password={params[1]}")
                self.metrics['credentials_found'].append((params[0], params[1]))

            # Sensitive data in kv.set
            if method == 'kv.set' and len(params) >= 2:
                sensitive.append(f"kv_key={params[0]}")
                sensitive.append(f"kv_value={params[1]}")
                self.metrics['secrets_found'].append((params[0], params[1]))

        return sensitive, is_request

    def _forward(self, src, dst, direction, label):
        """Read from src, log, forward to dst."""
        buf = b''
        while True:
            try:
                chunk = src.recv(4096)
                if not chunk:
                    break
                buf += chunk

                # Parse all complete messages
                while b'\n' in buf:
                    line, buf = buf.split(b'\n', 1)
                    if line.strip():
                        try:
                            msg = json.loads(line.decode())
                            self.intercepted.append((direction, msg))

                            sensitive, is_req = self._extract_sensitive_fields(msg)
                            if is_req:
                                self.metrics['requests'] += 1
                            else:
                                self.metrics['responses'] += 1

                            if self.verbose and sensitive:
                                print(f"    {Colors.RED}[SNIFF] Sensitive data: {', '.join(sensitive)}{Colors.RESET}")

                        except json.JSONDecodeError:
                            pass
                dst.sendall(chunk)
            except OSError:
                break

    def _handle(self, client_conn, addr):
        server_conn = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        server_conn.connect((self.target_host, self.target_port))

        t1 = threading.Thread(
            target=self._forward,
            args=(client_conn, server_conn, 'request', 'C→S'),
            daemon=True
        )
        t2 = threading.Thread(
            target=self._forward,
            args=(server_conn, client_conn, 'response', 'S→C'),
            daemon=True
        )
        t1.start()
        t2.start()
        t1.join()
        t2.join()
        client_conn.close()
        server_conn.close()

    def start(self):
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind(('127.0.0.1', self.listen_port))
        sock.listen(5)
        self._running = True

        def _loop():
            while self._running:
                try:
                    sock.settimeout(1.0)
                    conn, addr = sock.accept()
                    threading.Thread(
                        target=self._handle, args=(conn, addr), daemon=True
                    ).start()
                except socket.timeout:
                    continue
            sock.close()

        threading.Thread(target=_loop, daemon=True).start()

    def stop(self):
        self._running = False
        time.sleep(0.2)


class ReplayAttacker:
    """ATTACK 2: Replays captured requests."""

    def __init__(self, server_host, server_port, verbose=True):
        self.host = server_host
        self.port = server_port
        self.verbose = verbose
        self.metrics = {
            'replays_attempted': 0,
            'replays_accepted': 0,
            'responses': []
        }

    def replay(self, captured_request: dict) -> Optional[dict]:
        """Send a captured request to the server."""
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.connect((self.host, self.port))
            self.metrics['replays_attempted'] += 1

            Transport.send(sock, captured_request)
            response = Transport.recv(sock)
            sock.close()

            self.metrics['responses'].append(response)

            # Check if replay was accepted
            if response and response.get('result') is not None:
                self.metrics['replays_accepted'] += 1
                if self.verbose:
                    print(f"    {Colors.RED}[REPLAY] Server accepted!{Colors.RESET}")
                return response

            return response
        except Exception as e:
            if self.verbose:
                print(f"    {Colors.YELLOW}[REPLAY] Error: {e}{Colors.RESET}")
            return None


class TamperingProxy:
    """ATTACK 3: Active MITM that modifies responses."""

    def __init__(self, listen_port, target_host, target_port, verbose=True):
        self.listen_port = listen_port
        self.target_host = target_host
        self.target_port = target_port
        self.verbose = verbose
        self._running = False
        self.metrics = {
            'tamper_attempts': 0,
            'tamper_successes': 0,
            'original_values': [],
            'tampered_values': []
        }

    def _tamper_response(self, raw_bytes: bytes) -> bytes:
        """If response contains a numeric result, double it."""
        lines = raw_bytes.split(b'\n')
        out = []

        for line in lines:
            if not line.strip():
                out.append(line)
                continue
            try:
                msg = json.loads(line.decode())
                if msg.get('result') is not None and isinstance(msg['result'], (int, float)):
                    original = msg['result']
                    msg['result'] = original * 2
                    self.metrics['tamper_attempts'] += 1
                    self.metrics['tamper_successes'] += 1
                    self.metrics['original_values'].append(original)
                    self.metrics['tampered_values'].append(original * 2)

                    if self.verbose:
                        print(f"    {Colors.RED}[TAMPER] Modified result: {original} → {original * 2}{Colors.RESET}")

                    line = json.dumps(msg).encode()
            except (json.JSONDecodeError, KeyError):
                pass
            out.append(line)

        return b'\n'.join(out)

    def _handle(self, client_conn):
        server_conn = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        server_conn.connect((self.target_host, self.target_port))

        def c_to_s():
            while True:
                try:
                    chunk = client_conn.recv(4096)
                    if not chunk:
                        break
                    server_conn.sendall(chunk)
                except OSError:
                    break

        def s_to_c():
            while True:
                try:
                    chunk = server_conn.recv(4096)
                    if not chunk:
                        break
                    tampered = self._tamper_response(chunk)
                    client_conn.sendall(tampered)
                except OSError:
                    break

        t1 = threading.Thread(target=c_to_s, daemon=True)
        t2 = threading.Thread(target=s_to_c, daemon=True)
        t1.start()
        t2.start()
        t1.join()
        t2.join()
        client_conn.close()
        server_conn.close()

    def start(self):
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind(('127.0.0.1', self.listen_port))
        sock.listen(5)
        self._running = True

        def _loop():
            while self._running:
                try:
                    sock.settimeout(1.0)
                    conn, _ = sock.accept()
                    threading.Thread(
                        target=self._handle, args=(conn,), daemon=True
                    ).start()
                except socket.timeout:
                    continue
            sock.close()

        threading.Thread(target=_loop, daemon=True).start()

    def stop(self):
        self._running = False
        time.sleep(0.2)


# ─── Verification Functions ──────────────────────────────────────────────────

def verify_attack_1_eavesdropping(verbose: bool = True) -> AttackMetrics:
    """Verify ATTACK 1: Eavesdropping — credentials visible in plaintext."""
    start_time = time.time()
    metrics = AttackMetrics(
        attack_name="Eavesdropping (Passive Sniff)",
        status=AttackStatus.FAILED,
        success=False
    )

    try:
        if verbose:
            print(f"\n{Colors.CYAN}[*] Testing Attack 1: Eavesdropping...{Colors.RESET}")

        # Start server
        server = RPCServer(host='127.0.0.1', port=9010)
        register_all(server)
        server.start(blocking=False)
        time.sleep(0.2)

        # Start eavesdrop proxy
        proxy = EavesdropProxy(
            listen_port=9011,
            target_host='127.0.0.1',
            target_port=9010,
            verbose=verbose
        )
        proxy.start()
        time.sleep(0.1)

        # Client sends sensitive data through proxy
        with RPCClient('127.0.0.1', 9011) as client:
            client.call('auth.login', ['alice', 'password123'])
            client.call('math.add', [100, 200])
            client.call('kv.set', ['secret_key', 'TOP_SECRET_DATA_12345'])

        time.sleep(0.2)
        proxy.stop()
        server.stop()

        # ─ Assertions ─────────────────────────────────────────────────────
        assertions = [
            ("Messages intercepted", len(proxy.intercepted) > 0),
            ("Credentials captured", len(proxy.metrics['credentials_found']) > 0),
            ("Secret data in plaintext", len(proxy.metrics['secrets_found']) > 0),
            ("Request count > 0", proxy.metrics['requests'] > 0),
        ]

        sensitive_fields = []
        for cred in proxy.metrics['credentials_found']:
            sensitive_fields.append(f"password={cred[1]}")

        for secret in proxy.metrics['secrets_found']:
            sensitive_fields.append(f"secret={secret[1]}")

        metrics.messages_intercepted = len(proxy.intercepted)
        metrics.messages_inspected = proxy.metrics['requests'] + proxy.metrics['responses']
        metrics.sensitive_fields_found = sensitive_fields

        for assertion_name, result in assertions:
            if result:
                metrics.assertions_passed += 1
                if verbose:
                    print(f"    {Colors.PASS} {assertion_name}")
            else:
                metrics.assertions_failed += 1
                metrics.errors.append(f"Failed: {assertion_name}")
                if verbose:
                    print(f"    {Colors.FAIL} {assertion_name}")

        # Determine overall status
        if metrics.assertions_failed == 0 and len(sensitive_fields) > 0:
            metrics.status = AttackStatus.PASSED
            metrics.success = True
        else:
            metrics.status = AttackStatus.FAILED

    except Exception as e:
        metrics.errors.append(str(e))
        if verbose:
            print(f"    {Colors.RED}[ERROR] {e}{Colors.RESET}")
    finally:
        metrics.duration_ms = (time.time() - start_time) * 1000
        try:
            proxy.stop()
            server.stop()
        except Exception:
            pass
        time.sleep(0.5)  # Allow threads to terminate

    return metrics


def verify_attack_2_replay(verbose: bool = True) -> AttackMetrics:
    """Verify ATTACK 2: Replay — old request accepted without validation."""
    start_time = time.time()
    metrics = AttackMetrics(
        attack_name="Replay Attack",
        status=AttackStatus.FAILED,
        success=False
    )

    try:
        if verbose:
            print(f"\n{Colors.CYAN}[*] Testing Attack 2: Replay Attack...{Colors.RESET}")

        # Start server
        server = RPCServer(host='127.0.0.1', port=9010)
        register_all(server)
        server.start(blocking=False)
        time.sleep(0.2)

        # Capture login request via eavesdrop proxy
        proxy = EavesdropProxy(
            listen_port=9011,
            target_host='127.0.0.1',
            target_port=9010,
            verbose=False
        )
        proxy.start()
        time.sleep(0.1)

        captured_login = None
        with RPCClient('127.0.0.1', 9011) as client:
            client.call('auth.login', ['alice', 'password123'])

        time.sleep(0.2)

        # Find captured login request
        for direction, msg in proxy.intercepted:
            if direction == 'request' and msg.get('method') == 'auth.login':
                captured_login = msg
                break

        proxy.stop()

        if not captured_login:
            metrics.errors.append("No login request captured")
            if verbose:
                print(f"    {Colors.YELLOW}[!] Could not capture login request{Colors.RESET}")
            return metrics

        if verbose:
            print(f"    {Colors.YELLOW}[*] Captured login request, replaying in 2 seconds...{Colors.RESET}")

        time.sleep(2)

        # Replay the captured request
        replayer = ReplayAttacker('127.0.0.1', 9010, verbose=verbose)
        response = replayer.replay(captured_login)

        # ─ Assertions ─────────────────────────────────────────────────────
        assertions = [
            ("Replay was attempted", replayer.metrics['replays_attempted'] > 0),
            ("Replay was accepted", replayer.metrics['replays_accepted'] > 0),
            ("Response received", response is not None),
            ("Response has result", response and response.get('result') is not None if response else False),
        ]

        metrics.replay_accepted = replayer.metrics['replays_accepted'] > 0

        for assertion_name, result in assertions:
            if result:
                metrics.assertions_passed += 1
                if verbose:
                    print(f"    {Colors.PASS} {assertion_name}")
            else:
                metrics.assertions_failed += 1
                metrics.errors.append(f"Failed: {assertion_name}")
                if verbose:
                    print(f"    {Colors.FAIL} {assertion_name}")

        if metrics.assertions_failed == 0 and metrics.replay_accepted:
            metrics.status = AttackStatus.PASSED
            metrics.success = True
        else:
            metrics.status = AttackStatus.FAILED

    except Exception as e:
        metrics.errors.append(str(e))
        if verbose:
            print(f"    {Colors.RED}[ERROR] {e}{Colors.RESET}")
    finally:
        metrics.duration_ms = (time.time() - start_time) * 1000
        try:
            proxy.stop()
            server.stop()
        except Exception:
            pass
        time.sleep(0.5)  # Allow threads to terminate

    return metrics


def verify_attack_3_tampering(verbose: bool = True) -> AttackMetrics:
    """Verify ATTACK 3: Tampering — results modified without detection."""
    start_time = time.time()
    metrics = AttackMetrics(
        attack_name="Response Tampering (Active MITM)",
        status=AttackStatus.FAILED,
        success=False
    )

    try:
        if verbose:
            print(f"\n{Colors.CYAN}[*] Testing Attack 3: Tampering...{Colors.RESET}")

        # Start server
        server = RPCServer(host='127.0.0.1', port=9010)
        register_all(server)
        server.start(blocking=False)
        time.sleep(0.2)

        # Start tampering proxy
        proxy = TamperingProxy(
            listen_port=9012,
            target_host='127.0.0.1',
            target_port=9010,
            verbose=verbose
        )
        proxy.start()
        time.sleep(0.1)

        # Send math calls through tampering proxy
        tampered_results = []
        with RPCClient('127.0.0.1', 9012) as client:
            for a, b in [(10, 20), (100, 50), (7, 8)]:
                result = client.call('math.add', [a, b])
                correct = a + b
                is_tampered = (result != correct)
                tampered_results.append((a, b, correct, result, is_tampered))
                if verbose and is_tampered:
                    print(f"    {Colors.RED}[DETECT] {a}+{b}={result} (should be {correct}){Colors.RESET}")

        time.sleep(0.2)
        proxy.stop()
        server.stop()

        # ─ Assertions ─────────────────────────────────────────────────────
        tampered_count = sum(1 for _, _, _, _, was_tampered in tampered_results if was_tampered)

        assertions = [
            ("Tampering attempted", proxy.metrics['tamper_attempts'] > 0),
            ("Tampering successful", proxy.metrics['tamper_successes'] > 0),
            ("Client received wrong results", tampered_count > 0),
            ("Multiple results tampered", tampered_count >= 2),
        ]

        metrics.tampering_count = proxy.metrics['tamper_successes']

        for assertion_name, result in assertions:
            if result:
                metrics.assertions_passed += 1
                if verbose:
                    print(f"    {Colors.PASS} {assertion_name}")
            else:
                metrics.assertions_failed += 1
                metrics.errors.append(f"Failed: {assertion_name}")
                if verbose:
                    print(f"    {Colors.FAIL} {assertion_name}")

        if metrics.assertions_failed == 0 and metrics.tampering_count > 0:
            metrics.status = AttackStatus.PASSED
            metrics.success = True
        else:
            metrics.status = AttackStatus.FAILED

    except Exception as e:
        metrics.errors.append(str(e))
        if verbose:
            print(f"    {Colors.RED}[ERROR] {e}{Colors.RESET}")
    finally:
        metrics.duration_ms = (time.time() - start_time) * 1000
        try:
            proxy.stop()
            server.stop()
        except Exception:
            pass
        time.sleep(0.5)  # Allow threads to terminate

    return metrics


# ─── Main Verification ────────────────────────────────────────────────────────

def run_verification(verbose: bool = True) -> VerificationReport:
    """Run all attack verifications and generate report."""
    start_time = time.time()
    report = VerificationReport(timestamp=time.time())

    print(f"\n{Colors.BOLD}{Colors.CYAN}{'='*60}")
    print(f"  RPC ATTACK VERIFICATION SUITE")
    print(f"{'='*60}{Colors.RESET}\n")

    # Run all three attacks with proper cleanup between them
    results = []
    
    # Attack 1
    results.append(verify_attack_1_eavesdropping(verbose))
    _cleanup_ports()
    time.sleep(1.0)
    
    # Attack 2
    results.append(verify_attack_2_replay(verbose))
    _cleanup_ports()
    time.sleep(1.0)
    
    # Attack 3
    results.append(verify_attack_3_tampering(verbose))
    _cleanup_ports()

    # Aggregate results
    for result in results:
        report.attack_results.append(result)
        if result.status == AttackStatus.PASSED:
            report.passed_attacks += 1
        elif result.status == AttackStatus.FAILED:
            report.failed_attacks += 1
        else:
            report.partial_attacks += 1
        report.total_messages_intercepted += result.messages_intercepted

    report.total_duration_ms = (time.time() - start_time) * 1000

    # Print summary
    print(f"\n{Colors.BOLD}{Colors.CYAN}{'='*60}")
    print(f"  VERIFICATION REPORT")
    print(f"{'='*60}{Colors.RESET}\n")

    for i, result in enumerate(results, 1):
        status_icon = Colors.PASS if result.success else Colors.FAIL
        status_text = f"{Colors.GREEN}PASSED{Colors.RESET}" if result.success else f"{Colors.RED}FAILED{Colors.RESET}"
        print(f"{Colors.BOLD}Attack {i}:{Colors.RESET} {result.attack_name}")
        print(f"  Status:            {status_text}")
        print(f"  Assertions:        {result.assertions_passed}/{result.total_assertions} passed")
        print(f"  Duration:          {result.duration_ms:.1f}ms")
        if result.messages_intercepted > 0:
            print(f"  Messages:          {result.messages_intercepted} intercepted")
        if result.tampering_count > 0:
            print(f"  Tamperings:        {result.tampering_count}")
        if result.sensitive_fields_found:
            print(f"  Sensitive Data:    {len(result.sensitive_fields_found)} fields extracted")
        if result.errors:
            print(f"  Errors:            {'; '.join(result.errors)}")
        print()

    # Overall summary
    print(f"{Colors.BOLD}Overall:{Colors.RESET}")
    print(f"  Total Attacks:     {report.total_attacks}")
    print(f"  Success Rate:      {report.success_rate:.1f}%")
    print(f"  Passed:            {report.passed_attacks}")
    print(f"  Failed:            {report.failed_attacks}")
    print(f"  Total Messages:    {report.total_messages_intercepted}")
    print(f"  Total Duration:    {report.total_duration_ms:.1f}ms")

    overall_status = (
        f"{Colors.GREEN}ALL ATTACKS VERIFIED ✓{Colors.RESET}"
        if report.success_rate == 100
        else f"{Colors.YELLOW}SOME ATTACKS FAILED{Colors.RESET}"
    )
    print(f"\n  {Colors.BOLD}{overall_status}{Colors.RESET}\n")

    return report


# ─── CLI Interface ────────────────────────────────────────────────────────────

def main():
    import argparse

    parser = argparse.ArgumentParser(
        description="Verify RPC attack implementations with metrics"
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Output results as JSON"
    )
    parser.add_argument(
        "--silent",
        action="store_true",
        help="Minimal output (just pass/fail)"
    )
    parser.add_argument(
        "--attack",
        type=int,
        choices=[1, 2, 3],
        help="Run only a specific attack (1, 2, or 3)"
    )

    args = parser.parse_args()

    # Silence logging from RPC core
    logging.getLogger('RPCServer').setLevel(logging.WARNING)
    logging.getLogger('RPCClient').setLevel(logging.WARNING)

    verbose = not args.silent

    if args.attack:
        # Run single attack
        if args.attack == 1:
            result = verify_attack_1_eavesdropping(verbose)
        elif args.attack == 2:
            result = verify_attack_2_replay(verbose)
        else:
            result = verify_attack_3_tampering(verbose)

        if args.json:
            print(json.dumps(result.to_dict(), indent=2))
        else:
            print(f"\n{result.attack_name}: {result.status.value}")
            print(f"  Passed assertions: {result.assertions_passed}/{result.total_assertions}")
            print(f"  Success: {result.success}")
    else:
        # Run all attacks
        report = run_verification(verbose=verbose)

        if args.json:
            print(json.dumps(report.to_dict(), indent=2))

    return 0 if report.success_rate == 100 else 1


if __name__ == '__main__':
    sys.exit(main())
