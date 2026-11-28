"""Tamper-evident, cross-linked audit logs.

Each agent keeps an append-only log.  Every entry is hash-chained to its
predecessor and signed by the agent, so a third party who holds a copy of the
log can detect modification, deletion and reordering.

A hash chain alone cannot stop the log's *owner* from rewriting history and
re-signing it.  NLIP-Mandate therefore entangles the logs of interacting agents:

* the sender's PoP carries the head of its log right after it logged ``send``,
  and the receiver records that head in its own ``recv`` entry;
* the receiver answers with a signed *receipt* naming its ``respond`` entry,
  which the sender records in its own log.

Each side thus holds the other's signed commitment to its history.  An auditor
that collects the logs (:func:`cross_verify`) detects a rewrite by any single
agent wherever a peer — or an optional witness that receives periodic signed
checkpoints — holds a commitment covering the rewritten entries.
"""

from __future__ import annotations

import json
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path

from .canonical import EncodingError, b64u_decode, b64u_encode, canonical_json, digest
from .identity import Identity, verify_signature

_BODY = ("seq", "ts", "agent", "kind", "data", "prev")


def _body(e: dict) -> dict:
    return {k: e[k] for k in _BODY}


def _sig_ok(did: str, obj: dict, sig: str) -> bool:
    try:
        return verify_signature(did, canonical_json(obj), b64u_decode(sig))
    except (EncodingError, ValueError, TypeError):
        return False


class AuditLog:
    def __init__(self, identity: Identity, path: str | Path | None = None, clock=time.time):
        self.identity = identity
        self.path = Path(path) if path else None
        self.clock = clock
        self.entries: list[dict] = []
        self._lock = threading.Lock()
        if self.path:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            self.path.write_text("")

    def append(self, kind: str, **data) -> dict:
        with self._lock:
            prev = self.entries[-1]["h"] if self.entries else None
            body = {
                "seq": len(self.entries),
                "ts": int(self.clock()),
                "agent": self.identity.did,
                "kind": kind,
                "data": data,
                "prev": prev,
            }
            entry = {
                **body,
                "h": digest(body),
                "sig": b64u_encode(self.identity.sign(canonical_json(body))),
            }
            self.entries.append(entry)
            if self.path:
                with self.path.open("a") as f:
                    f.write(json.dumps(entry, sort_keys=True) + "\n")
            return entry

    def head(self) -> dict | None:
        if not self.entries:
            return None
        return {"seq": self.entries[-1]["seq"], "h": self.entries[-1]["h"]}

    def receipt(self, entry: dict, request_digest: str) -> dict:
        body = {"agent": self.identity.did, "seq": entry["seq"], "h": entry["h"], "req": request_digest}
        return {**body, "sig": b64u_encode(self.identity.sign(canonical_json(body)))}

    def checkpoint(self) -> dict | None:
        """A signed statement of the current head, for an external witness."""
        h = self.head()
        if h is None:
            return None
        body = {"agent": self.identity.did, **h}
        return {**body, "sig": b64u_encode(self.identity.sign(canonical_json(body)))}


def load_log(path: str | Path) -> list[dict]:
    return [json.loads(line) for line in Path(path).read_text().splitlines() if line.strip()]


def verify_receipt(r: dict) -> bool:
    try:
        body = {k: r[k] for k in ("agent", "seq", "h", "req")}
    except (KeyError, TypeError):
        return False
    return _sig_ok(r["agent"], body, r.get("sig", ""))


def verify_checkpoint(c: dict) -> bool:
    try:
        body = {k: c[k] for k in ("agent", "seq", "h")}
    except (KeyError, TypeError):
        return False
    return _sig_ok(c["agent"], body, c.get("sig", ""))


@dataclass
class LogReport:
    agent: str
    ok: bool
    problems: list[str] = field(default_factory=list)


def verify_log(entries: list[dict], agent: str | None = None) -> LogReport:
    """Integrity of one log in isolation (hash chain, signatures, sequence)."""
    agent = agent or (entries[0]["agent"] if entries else "")
    probs: list[str] = []
    prev = None
    last_ts = None
    for i, e in enumerate(entries):
        try:
            body = _body(e)
        except (KeyError, TypeError):
            probs.append(f"entry {i}: malformed")
            break
        if e["seq"] != i:
            probs.append(f"entry {i}: sequence number {e['seq']} (gap or reorder)")
        if e["agent"] != agent:
            probs.append(f"entry {i}: foreign agent")
        if e["prev"] != prev:
            probs.append(f"entry {i}: broken hash link")
        if digest(body) != e.get("h"):
            probs.append(f"entry {i}: content does not match its hash")
        if not _sig_ok(agent, body, e.get("sig", "")):
            probs.append(f"entry {i}: bad signature")
        if last_ts is not None and e["ts"] < last_ts:
            probs.append(f"entry {i}: timestamp goes backwards")
        prev, last_ts = e.get("h"), e["ts"]
    return LogReport(agent, not probs, probs)


@dataclass
class CrossReport:
    ok: bool
    logs: dict[str, LogReport]
    mismatches: list[str]
    links_checked: int
    unverifiable: int

    def summary(self) -> str:
        bad = [a for a, r in self.logs.items() if not r.ok]
        return (
            f"{len(self.logs)} logs, {sum(len(r.problems) for r in self.logs.values())} integrity problems "
            f"({len(bad)} logs), {self.links_checked} cross-links checked, "
            f"{len(self.mismatches)} mismatches, {self.unverifiable} unverifiable"
        )


def cross_verify(logs: dict[str, list[dict]], witness: list[dict] | None = None) -> CrossReport:
    """Verify every log, then every commitment one party holds about another."""
    reports = {a: verify_log(es, a) for a, es in logs.items()}
    mism: list[str] = []
    checked = unverifiable = 0

    def entry_at(agent: str, seq: int) -> dict | None:
        es = logs.get(agent)
        if es is None or not (0 <= seq < len(es)):
            return None
        return es[seq]

    for a, es in logs.items():
        for e in es:
            d = e.get("data", {})
            if e.get("kind") == "receipt":
                r = d.get("receipt", {})
                b = r.get("agent")
                if b not in logs:
                    unverifiable += 1
                    continue
                checked += 1
                if not verify_receipt(r):
                    mism.append(f"{a[-6:]}#{e['seq']}: receipt from {b[-6:]} has a bad signature")
                    continue
                tgt = entry_at(b, r["seq"])
                if tgt is None:
                    mism.append(f"{b[-6:]}: entry #{r['seq']} receipted to {a[-6:]} is missing")
                elif tgt.get("h") != r["h"] or tgt.get("data", {}).get("req") != r["req"]:
                    mism.append(f"{b[-6:]}#{r['seq']}: differs from what was receipted to {a[-6:]}")
            elif e.get("kind") == "recv":
                src, lh = d.get("from"), d.get("client_head")
                if not lh:
                    continue
                if src not in logs:
                    unverifiable += 1
                    continue
                checked += 1
                tgt = entry_at(src, lh["seq"])
                if tgt is None:
                    mism.append(f"{src[-6:]}: entry #{lh['seq']} committed to {a[-6:]} is missing")
                elif tgt.get("h") != lh["h"] or tgt.get("data", {}).get("req") != d.get("req"):
                    mism.append(f"{src[-6:]}#{lh['seq']}: differs from the head committed to {a[-6:]}")
    for c in witness or []:
        if c.get("agent") not in logs:
            unverifiable += 1
            continue
        checked += 1
        tgt = entry_at(c["agent"], c["seq"])
        if not verify_checkpoint(c):
            mism.append(f"witness checkpoint for {c['agent'][-6:]} has a bad signature")
        elif tgt is None or tgt.get("h") != c["h"]:
            mism.append(f"{c['agent'][-6:]}#{c['seq']}: differs from signed checkpoint held by witness")
    ok = all(r.ok for r in reports.values()) and not mism
    return CrossReport(ok, reports, mism, checked, unverifiable)
