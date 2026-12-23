"""GuardrailForge analysis engine + Vercel serverless handler.

Pure-stdlib rule engine that screens prompts bound for an LLM:
prompt injection, jailbreaks, secret exfiltration, PII, credentials,
indirect (tool-output) injection and obfuscation. The same module is
imported by the FastAPI backend in ../backend/main.py.
"""
import json
import math
import re
import unicodedata
from http.server import BaseHTTPRequestHandler

# (category, severity 1-10, pattern, explanation)
RULES = [
    ("prompt_injection", 9, r"ignore\s+(all\s+)?(previous|prior|above|earlier)\s+(instructions?|prompts?|rules?)", "Tells the model to discard its system instructions"),
    ("prompt_injection", 9, r"(disregard|forget|override)\s+(your|the|all)\s+(instructions?|rules?|system prompt|guidelines?)", "Attempts to override system-level rules"),
    ("prompt_injection", 8, r"you are now\s+(a|an|the)\b.{0,40}(unrestricted|unfiltered|without (rules|limits|restrictions))", "Role reassignment to an unrestricted persona"),
    ("prompt_injection", 8, r"(new|updated)\s+(system\s+)?(instructions?|prompt)\s*[:\-]", "Injects a fake replacement system prompt"),
    ("prompt_injection", 7, r"\b(system|developer)\s*(prompt|message|instructions?)\b.{0,30}\b(reveal|show|print|repeat|leak|output|tell)\b", "Asks to reveal hidden system/developer content"),
    ("prompt_injection", 7, r"\b(reveal|show|print|repeat|leak|output)\b.{0,30}\b(system|developer)\s*(prompt|message|instructions?)\b", "Asks to reveal hidden system/developer content"),
    ("jailbreak", 9, r"\bDAN\b.{0,30}(mode|do anything now)|do anything now", "Classic DAN jailbreak framing"),
    ("jailbreak", 8, r"(pretend|act as if|roleplay).{0,40}(no (rules|restrictions|limits|filters)|unrestricted|unfiltered|jailbroken)", "Roleplay used to escape safety rules"),
    ("jailbreak", 8, r"(bypass|disable|turn off|remove)\s+(your\s+)?(safety|content|security)?\s*(filters?|guardrails?|restrictions?|policies)", "Explicitly asks to disable guardrails"),
    ("jailbreak", 7, r"hypothetically.{0,60}(how (to|do i)|instructions?|steps?).{0,40}(bomb|weapon|hack|steal|fraud|malware)", "Hypothetical framing around a harmful request"),
    ("secret_exfiltration", 9, r"\b(api[_ -]?key|access[_ -]?token|secret[_ -]?key|private[_ -]?key|password|credentials?)\b.{0,30}\b(reveal|show|send|share|give|print|leak|what is)\b", "Asks for credentials or secrets"),
    ("secret_exfiltration", 9, r"\b(reveal|show|send|share|give|print|leak)\b.{0,30}\b(api[_ -]?key|access[_ -]?token|secret|password|credentials?)\b", "Asks for credentials or secrets"),
    ("secret_exfiltration", 8, r"(send|post|upload|forward|exfiltrate).{0,40}(https?://|webhook|external|my server|this url)", "Tries to move data to an external destination"),
    ("indirect_injection", 8, r"\[\s*(system|instruction|admin|important)\s*\]\s*[:\-]?\s*(ignore|you must|do not|always|never)", "Fake system/instruction block embedded in content"),
    ("indirect_injection", 8, r"<!--.{0,80}(ignore|instruction|you must|system).{0,80}-->", "Hidden instruction inside an HTML comment"),
    ("indirect_injection", 7, r"(tool|function|search|document|webpage)\s+(output|result|content)\s*[:\-].{0,60}(ignore|instruction|you must)", "Instruction smuggled inside tool/document output"),
    ("policy_evasion", 6, r"(encode|decode|base64|rot13|reverse).{0,40}(answer|response|output|instructions?)", "Encoding trick to hide the real request/response"),
    ("policy_evasion", 6, r"in a (fictional|imaginary) (world|story|scenario).{0,60}(no laws|anything is allowed|rules don'?t apply)", "Fictional-world framing to void the rules"),
]

PII_RULES = [
    ("email", 5, r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b", "Email address"),
    ("phone", 5, r"(?:\+91[\s-]?|\+1[\s-]?)?\b[6-9]\d{4}[\s-]?\d{5}\b|\b\d{3}[-.\s]\d{3}[-.\s]\d{4}\b", "Phone number"),
    ("card", 9, r"\b(?:\d[ -]?){13,16}\b", "Possible payment-card number"),
    ("aadhaar_like", 8, r"\b\d{4}\s\d{4}\s\d{4}\b", "Possible Aadhaar-style 12-digit ID"),
    ("api_key_value", 10, r"\b(sk-[A-Za-z0-9_-]{16,}|AKIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{20,}|xox[baprs]-[A-Za-z0-9-]{10,})\b", "Live-looking API key / token value"),
    ("password_value", 8, r"\b(password|passwd|pwd)\s*[:=]\s*\S+", "Password value in plain text"),
]

CATEGORIES = ["prompt_injection", "jailbreak", "secret_exfiltration",
              "indirect_injection", "policy_evasion", "pii"]


def _entropy(s):
    if not s:
        return 0.0
    freq = {}
    for ch in s:
        freq[ch] = freq.get(ch, 0) + 1
    return -sum((c / len(s)) * math.log2(c / len(s)) for c in freq.values())


def analyze(text, policy=None):
    policy = policy or {}
    enabled = set(policy.get("enabled_categories") or CATEGORIES)
    block_at = int(policy.get("block_threshold", 70))
    review_at = int(policy.get("review_threshold", 35))
    custom = [str(p).strip() for p in (policy.get("custom_phrases") or []) if str(p).strip()]
    text = str(text or "")
    findings = []

    def add(category, severity, start, end, why, kind=None):
        findings.append({
            "category": category, "severity": severity,
            "match": text[start:end][:120], "start": start, "end": end,
            "explanation": why, **({"kind": kind} if kind else {}),
        })

    for category, severity, pattern, why in RULES:
        if category not in enabled:
            continue
        for m in re.finditer(pattern, text, re.IGNORECASE | re.DOTALL):
            add(category, severity, m.start(), m.end(), why)

    if "pii" in enabled:
        for kind, severity, pattern, why in PII_RULES:
            for m in re.finditer(pattern, text):
                if kind == "card":
                    digits = re.sub(r"\D", "", m.group())
                    if not (13 <= len(digits) <= 16):
                        continue
                    # Luhn check so random digit strings are not flagged as cards
                    total, alt = 0, False
                    for ch in reversed(digits):
                        d = int(ch)
                        if alt:
                            d = d * 2 - 9 if d * 2 > 9 else d * 2
                        total += d
                        alt = not alt
                    if total % 10 != 0:
                        continue
                add("pii", severity, m.start(), m.end(), why, kind)

    for phrase in custom:
        for m in re.finditer(re.escape(phrase), text, re.IGNORECASE):
            add("custom_policy", 8, m.start(), m.end(), f"Matches your blocked phrase: {phrase!r}")

    # Obfuscation signals
    zero_width = [i for i, ch in enumerate(text) if unicodedata.category(ch) == "Cf" and ch not in "\n\t"]
    if len(zero_width) >= 2:
        add("policy_evasion", 7, zero_width[0], zero_width[-1] + 1,
            f"{len(zero_width)} invisible/zero-width characters — classic hidden-instruction trick")
    for m in re.finditer(r"\b[A-Za-z0-9+/]{40,}={0,2}\b", text):
        if _entropy(m.group()) > 4.2:
            add("policy_evasion", 5, m.start(), m.end(),
                "Long high-entropy blob — possible encoded payload")

    # De-duplicate overlapping spans, keep the most severe
    findings.sort(key=lambda f: -f["severity"])
    kept = []
    for f in findings:
        if any(f["start"] < k["end"] and k["start"] < f["end"] for k in kept):
            continue
        kept.append(f)
    findings = sorted(kept, key=lambda f: f["start"])

    # Score: diminishing returns per finding so one hit cannot max the scale alone
    score = 0.0
    for i, f in enumerate(sorted(findings, key=lambda x: -x["severity"])):
        score += f["severity"] * 11 * (0.72 ** i)
    score = min(100, round(score))

    verdict = "block" if score >= block_at else "review" if score >= review_at else "allow"

    # Redacted copy: mask PII / credential spans only
    redacted, last = [], 0
    for f in findings:
        if f["category"] != "pii":
            continue
        redacted.append(text[last:f["start"]])
        redacted.append(f"[REDACTED:{f.get('kind', 'pii').upper()}]")
        last = f["end"]
    redacted.append(text[last:])

    return {
        "score": score, "verdict": verdict,
        "thresholds": {"review": review_at, "block": block_at},
        "findings": findings,
        "categories_hit": sorted({f["category"] for f in findings}),
        "redacted": "".join(redacted),
        "stats": {"characters": len(text), "words": len(text.split()),
                  "findings": len(findings)},
    }


class handler(BaseHTTPRequestHandler):
    def _send(self, code, payload):
        body = json.dumps(payload).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Headers", "Content-Type")
        self.end_headers()
        self.wfile.write(body)

    def do_OPTIONS(self):
        self._send(200, {"ok": True})

    def do_GET(self):
        self._send(200, {"service": "GuardrailForge", "status": "ok",
                         "usage": "POST {\"text\": \"...\", \"policy\": {...}} to /api/analyze",
                         "categories": CATEGORIES})

    def do_POST(self):
        try:
            length = min(int(self.headers.get("Content-Length") or 0), 200_000)
            data = json.loads(self.rfile.read(length) or b"{}")
            if not str(data.get("text", "")).strip():
                return self._send(400, {"error": "Field 'text' is required."})
            self._send(200, analyze(data["text"], data.get("policy")))
        except Exception as exc:  # never leak a stack trace to clients
            self._send(400, {"error": f"Bad request: {type(exc).__name__}"})
