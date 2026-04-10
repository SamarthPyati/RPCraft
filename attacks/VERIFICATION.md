# 🧪 Attack Verification & Metrics Guide

## Overview

The `verify_attacks.py` script automatically tests all three RPC attacks and measures whether they succeed. It provides:

✅ **Automated verification** — Confirms each attack works as designed  
📊 **Detailed metrics** — Message counts, data captured, tampering detected  
📋 **Structured reports** — JSON output for integration with CI/CD  
🔍 **Assertion checks** — Validates attack preconditions and results

---

## Quick Start

```bash
# Full verification with detailed output
python attacks/verify_attacks.py

# JSON output (for automation/CI)
python attacks/verify_attacks.py --json

# Silent mode (just pass/fail)
python attacks/verify_attacks.py --silent

# Test only one attack
python attacks/verify_attacks.py --attack 1    # Eavesdropping
python attacks/verify_attacks.py --attack 2    # Replay
python attacks/verify_attacks.py --attack 3    # Tampering
```

---

## What Gets Verified

### **Attack 1: Eavesdropping (Passive Sniff)**
- ✓ Proxy captures messages in plaintext
- ✓ Credentials (username/password) are visible
- ✓ Secret data (KV store values) are visible
- ✓ Authentication request/response logged

**Assertions Checked:**
```
✓ Messages intercepted > 0
✓ Credentials captured > 0
✓ Secret data in plaintext
✓ Request count > 0
```

**Metrics Collected:**
- `messages_intercepted`: Total JSON messages captured
- `messages_inspected`: Request + response count
- `sensitive_fields_found`: List of credentials/secrets found
- `assertions_passed`: How many checks passed

---

### **Attack 2: Replay Attack**
- ✓ Old login request captured from Attack 1
- ✓ Request replayed 2 seconds later (no timestamp validation)
- ✓ Server accepts the replayed request
- ✓ Attacker gets valid auth token without credentials

**Assertions Checked:**
```
✓ Replay was attempted
✓ Server accepted the replay
✓ Response received
✓ Response contains valid result
```

**Metrics Collected:**
- `replay_accepted`: Did the server accept the replayed request?
- Database: No, the insecure RPC doesn't validate timestamps/nonces

---

### **Attack 3: Tampering (Active MITM)**
- ✓ Proxy modifies server responses
- ✓ Math results are doubled (10 + 20 → 60 instead of 30)
- ✓ Client receives wrong answers
- ✓ No integrity protection detected the tampering

**Assertions Checked:**
```
✓ Tampering attempted > 0
✓ Tampering successful > 0
✓ Client received wrong results
✓ Multiple results tampered
```

**Metrics Collected:**
- `tampering_count`: Number of successful tamperings
- `original_values`: Actual server results
- `tampered_values`: Modified values sent to client

---

## Metrics Explained

### Attack Metrics (`AttackMetrics`)
```python
@dataclass
class AttackMetrics:
    attack_name: str                    # Name of the attack
    status: AttackStatus                # PASSED | FAILED | PARTIAL
    success: bool                       # True if all assertions passed
    messages_intercepted: int           # JSON messages captured
    messages_inspected: int             # Total requests + responses
    sensitive_fields_found: List[str]   # ["password=xyz", "secret=abc"]
    tampering_count: int                # Number of modifications
    replay_accepted: bool               # Did replay succeed?
    assertions_passed: int              # Successfully verified checks
    assertions_failed: int              # Failed verification checks
    errors: List[str]                   # Error messages if any
    duration_ms: float                  # Time in milliseconds
```

### Report Summary (`VerificationReport`)
```python
@dataclass
class VerificationReport:
    timestamp: float                    # When test ran
    total_attacks: int                  # Always 3
    passed_attacks: int                 # How many succeeded
    failed_attacks: int                 # How many failed
    partial_attacks: int                # Partial success
    attack_results: List[AttackMetrics] # Detailed results
    total_messages_intercepted: int     # Sum of all intercepted
    total_duration_ms: float            # Total execution time
    
    @property
    def success_rate(self) -> float:    # 0-100% success rate
```

---

## JSON Output Example

```bash
python attacks/verify_attacks.py --json
```

Output:
```json
{
  "timestamp": 1702000000.123,
  "total_attacks": 3,
  "passed": 3,
  "failed": 0,
  "partial": 0,
  "success_rate": 100.0,
  "total_messages_intercepted": 15,
  "total_duration_ms": 8450.2,
  "attacks": [
    {
      "attack_name": "Eavesdropping (Passive Sniff)",
      "status": "PASSED",
      "success": true,
      "messages_intercepted": 6,
      "messages_inspected": 6,
      "sensitive_fields_found": [
        "password=password123",
        "secret=TOP_SECRET_DATA_12345"
      ],
      "assertions_passed": 4,
      "assertions_failed": 0,
      "errors": [],
      "duration_ms": 2145.3
    },
    {
      "attack_name": "Replay Attack",
      "status": "PASSED",
      "success": true,
      "replay_accepted": true,
      "messages_intercepted": 0,
      "assertions_passed": 4,
      "assertions_failed": 0,
      "errors": [],
      "duration_ms": 2892.1
    },
    {
      "attack_name": "Response Tampering (Active MITM)",
      "status": "PASSED",
      "success": true,
      "tampering_count": 3,
      "messages_intercepted": 0,
      "assertions_passed": 4,
      "assertions_failed": 0,
      "errors": [],
      "duration_ms": 2950.8
    }
  ]
}
```

---

## Integration Examples

### CI/CD Pipeline (GitHub Actions)

```yaml
name: Verify Attacks
on: [push, pull_request]

jobs:
  verify:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v3
      - uses: actions/setup-python@v4
        with:
          python-version: '3.11'
      
      - run: pip install -r requirements.txt
      
      - name: Run Attack Verification
        run: |
          python attacks/verify_attacks.py --json > attack_results.json
          
      - name: Check Results
        run: |
          python -c "
          import json
          with open('attack_results.json') as f:
              report = json.load(f)
          if report['success_rate'] < 100:
              print(f'❌ Attack verification failed: {report[\"success_rate\"]:.1f}%')
              exit(1)
          else:
              print(f'✅ All attacks verified: {report[\"success_rate\"]:.1f}%')
          "
```

### Python Integration

```python
from attacks.verify_attacks import run_verification
import json

# Run verification
report = run_verification(verbose=False)

# Check results
if report.success_rate == 100:
    print(f"✅ All {report.total_attacks} attacks verified!")
else:
    print(f"❌ {report.failed_attacks} attacks failed")
    for result in report.attack_results:
        if not result.success:
            print(f"  - {result.attack_name}: {result.errors}")

# Export to JSON
with open('verification_report.json', 'w') as f:
    json.dump(report.to_dict(), f, indent=2)
```

### Monitoring & Logging

```python
import json
from datetime import datetime
from attacks.verify_attacks import run_verification

def log_verification_run():
    """Run verification and log results."""
    report = run_verification(verbose=False)
    
    log_entry = {
        "timestamp": datetime.fromtimestamp(report.timestamp).isoformat(),
        "success_rate": report.success_rate,
        "passed": report.passed_attacks,
        "failed": report.failed_attacks,
        "messages_intercepted": report.total_messages_intercepted,
        "duration_seconds": report.total_duration_ms / 1000,
    }
    
    # Log to file
    with open('verification_history.jsonl', 'a') as f:
        f.write(json.dumps(log_entry) + '\n')
    
    return report

# Run multiple times to track consistency
for i in range(5):
    log_verification_run()
    print(f"Run {i+1}/5 complete")

print("Results logged to verification_history.jsonl")
```

---

## How the Verification Works

### Attack 1: Eavesdropping Flow

```
1. Start RPCServer on :9010
2. Start EavesdropProxy on :9011
   └─ Transparently forwards to :9010
   └─ Captures all JSON messages
3. Client connects to :9011
   ├─ auth.login("alice", "password123")   ← CAPTURED
   ├─ math.add(100, 200)                    ← CAPTURED
   └─ kv.set("key", "SECRET")               ← CAPTURED
4. Validate:
   ✓ proxy.intercepted contains 6+ messages
   ✓ Credentials visible in plaintext
   ✓ Secret data visible in plaintext
```

### Attack 2: Replay Flow

```
1. From Attack 1, capture auth.login request:
   {
     "id": 1,
     "method": "auth.login",
     "params": ["alice", "password123"],
     "ts": 1700000000.0
   }
2. Wait 2 seconds (no time-window validation)
3. Replay exact same request to :9010
4. Validate:
   ✓ Server accepts without error
   ✓ Response contains valid authentication token
   ✓ No "timestamp too old" error
```

### Attack 3: Tampering Flow

```
1. Start RPCServer on :9010
2. Start TamperingProxy on :9012
   └─ Modifies numeric results
3. Client connects to :9012
   ├─ math.add(10, 20)  → server returns 30
   │                        proxy: 30 → 60 ← TAMPERED
   │                        client receives 60 ✗
   ├─ math.add(100, 50) → server returns 150
   │                        proxy: 150 → 300 ← TAMPERED
   │                        client receives 300 ✗
4. Validate:
   ✓ Client received wrong answers
   ✓ 3+ tamperings successful
   ✓ No integrity error detected
```

---

## Interpreting Results

### ✅ Successful Run

```
Overall:
  Total Attacks:     3
  Success Rate:      100.0%
  Passed:            3
  Failed:            0
  Total Messages:    15
  Total Duration:    8450.1ms

  ALL ATTACKS VERIFIED ✓
```

**Meaning:** All three attacks work as designed. The insecure RPC is vulnerable to all three threats.

### ⚠️ Partial Failures

```
Attack 1: Eavesdropping (Passive Sniff)
  Status:            PASSED
  Assertions:        4/4 passed

Attack 2: Replay Attack
  Status:            FAILED
  Assertions:        2/4 passed
  Errors:            Failed: Server rejected the old request
```

**Meaning:** Attack 2 failed because the server is validating timestamps (it shouldn't in insecure_rpc).

---

## Troubleshooting

### Test Hangs / Times Out

**Problem:** Script hangs when creating proxies

```bash
# Kill it and try with verbose output
python attacks/verify_attacks.py 2>&1 | tail -20
```

**Solution:** Sometimes OS limits prevent multiple socket bindings. Try:
```bash
# Reboot or increase file descriptors
ulimit -n 2048
python attacks/verify_attacks.py
```

### "Address already in use" Error

**Problem:** 
```
OSError: [Errno 48] Address already in use
```

**Solution:** 
```bash
# Kill existing Python processes on test ports
lsof -ti:9010,9011,9012 | xargs kill -9
sleep 1
python attacks/verify_attacks.py
```

### Assertion Failures

**Problem:** Some assertions fail unexpectedly

**Debug:** Run with individual attacks
```bash
python attacks/verify_attacks.py --attack 1
python attacks/verify_attacks.py --attack 2
python attacks/verify_attacks.py --attack 3
```

Check which specific assertion fails:
```
✗ Credentials captured  ← If this fails, check auth.login method
✗ Client received wrong results  ← If this fails, tampering proxy isn't working
```

---

## Adding Custom Assertions

You can extend the verification script with additional checks:

```python
# In verify_attacks.py, add to assertions list:

custom_assertions = [
    ("Message format valid JSON", all(
        isinstance(msg, dict) for _, msg in proxy.intercepted
    )),
    ("Server timestamp present", all(
        "ts" in msg for _, msg in proxy.intercepted
    )),
    ("Request IDs sequential", all(
        msg.get('id') is not None for _, msg in proxy.intercepted if msg.get('method')
    )),
]

for name, result in custom_assertions:
    if result:
        metrics.assertions_passed += 1
    else:
        metrics.assertions_failed += 1
        metrics.errors.append(f"Failed: {name}")
```

---

## Production Use

### 1. **Regression Testing**
```bash
# Run before each release to confirm attacks still work
./scripts/verify_attacks_nightly.sh
```

### 2. **Documentation**
Use JSON output for automatic README updates:
```bash
python attacks/verify_attacks.py --json | \
  jq '.attacks[] | "\(.attack_name): \(.success)"'
```

### 3. **Metrics Dashboard**
Send JSON to monitoring system:
```bash
python attacks/verify_attacks.py --json | \
  curl -X POST http://metrics.local/verify \
    -H "Content-Type: application/json" \
    -d @-
```

### 4. **Student Grading**
Verify implementations pass basic sanity checks:
```bash
python attacks/verify_attacks.py --json | \
  python grading/check_submission.py
```

---

## FAQ

**Q: Why does Attack 2 take 2 seconds?**  
A: Simulates real-world delay before replay to make time-window validation more obvious.

**Q: Can I run attacks in parallel?**  
A: No, they all use the same server port (9010) for simplicity. Run sequentially instead.

**Q: Do attacks modify the actual RPC code?**  
A: No, they only test the insecure_rpc behavior via proxies and message interception.

**Q: What's a "partial" status?**  
A: Some assertions passed but the overall attack didn't fully succeed.

**Q: How do I test against the secure RPC?**  
A: See [secure/README.md](../secure/README.md) for `verify_secure_rpc.py`

---

## Next Steps

After verification succeeds:

1. **Read the attacks** → Review [attack_demo.py](attack_demo.py) code comments
2. **Understand countermeasures** → See [secure/secure_rpc.py](../secure/secure_rpc.py)
3. **Run secure comparison** → `python demo/run_demo.py --part 3`
4. **Break it again** → Try modifying attacks to test what stops them
