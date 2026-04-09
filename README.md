# 🔌 RPC from Scratch — Network Security Project
### CS3403 | B.Tech 6th Semester | RV University

> Build Remote Procedure Call from zero using raw TCP sockets + JSON,
> demonstrate classic security attacks, then defend against all of them.

---

## 📁 Structure

```
rpc_project/
├── core/
│   └── rpc_core.py          # RPCServer, RPCClient, Transport, wire protocol
├── services/
│   └── demo_services.py     # 19 remote procedures (math, strings, KV, auth)
├── attacks/
│   └── attack_demo.py       # Eavesdrop, Replay, Tamper — 3 attacks
├── secure/
│   └── secure_rpc.py        # AES-CTR + HMAC-SHA256 + Nonce protection
├── demo/
│   └── run_demo.py          # Master demo CLI (use for presentation)
└── requirements.txt
```

---

## ⚡ Quick Start

```bash
pip install -r requirements.txt

# Full demo (all 3 parts)
python demo/run_demo.py

# Run only one part
python demo/run_demo.py --part 1    # Basic RPC
python demo/run_demo.py --part 2    # Attacks
python demo/run_demo.py --part 3    # Secure RPC

# Interactive REPL
python demo/run_demo.py --interactive
```

---

## 🏗️ Architecture

```
CLIENT                           SERVER
──────                           ──────
client.proxy.math.add(2, 3)
        │
        ▼
  _RPCProxy.__getattr__          register() decorator
        │                              │
        ▼                              ▼
  RPCClient.call()              _methods registry dict
        │                              │
        ▼                              ▼
  Transport.send()  ──JSON──►  Transport.recv()
                                       │
                               _dispatch(request)
                                       │
                                  fn(*params)
                                       │
  Transport.recv()  ◄──JSON──  Transport.send()
        │
        ▼
    return result
```

---

## 🔒 Security Layers (secure_rpc.py)

```
┌─────────────────────────────────────────────────────┐
│  Layer 3: Replay Protection                         │
│  Nonce (8 random bytes) + Timestamp (30s window)    │
├─────────────────────────────────────────────────────┤
│  Layer 2: Integrity + Authentication                │
│  HMAC-SHA256(IV + Ciphertext, mac_key)              │
├─────────────────────────────────────────────────────┤
│  Layer 1: Confidentiality                           │
│  AES-128-CTR(JSON payload, enc_key)                 │
├─────────────────────────────────────────────────────┤
│  Base: TCP Socket + JSON (from rpc_core.py)         │
└─────────────────────────────────────────────────────┘
```

---

## ⚔️ Attacks Demonstrated

| Attack | Mechanism | Countermeasure |
|---|---|---|
| Eavesdropping | TCP proxy logs all plaintext JSON | AES encryption |
| Replay | Capture + re-send old request | Nonce + timestamp window |
| Tampering | Proxy doubles numeric results | HMAC integrity check |

---

## 👥 Team Division

| Member | Files | Task |
|---|---|---|
| 1 | `core/rpc_core.py` | TCP transport, message framing, dispatcher |
| 2 | `services/demo_services.py` | Remote procedure implementations |
| 3 | `attacks/attack_demo.py` | Proxy, eavesdrop, replay, tamper demos |
| 4 | `secure/secure_rpc.py`, `demo/run_demo.py` | Crypto layer + presentation |
