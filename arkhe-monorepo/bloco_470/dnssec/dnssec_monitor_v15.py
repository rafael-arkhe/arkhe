# =============================================================================
# BLOCO 470 v15 — MONITORAMENTO DNSSEC (M1)
# dnssec_monitor_v15.py
#
# Monitoramento automático da cadeia DNSSEC com validação de:
#   - DS records no pai (delegação)
#   - DNSKEY presence com classificação KSK/ZSK
#   - RRSIG coverage em record types comuns
#   - AD bit (resposta autenticada)
#
# Requer: pip install dnspython flask
# Uso:    python dnssec_monitor_v15.py
# =============================================================================
from collections import deque
from functools import wraps
import hmac
import os
import re
import dns.resolver
import dns.dnssec
import dns.rdatatype
import json
import time
import threading
from typing import Any, Dict, List, Optional
from datetime import datetime, timedelta
import logging

MIN_CHECK_INTERVAL = 60
MAX_CHECK_INTERVAL = 86400
MAX_DOMAIN_LENGTH = 253
MAX_ALERTS = 100
MAX_MONITORS = int(os.environ.get("DNSSEC_MAX_MONITORS", "50"))
API_TOKEN_ENV_VAR = "DNSSEC_API_TOKEN"
DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 8010

FQDN_REGEX = re.compile(
    r"\A(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+"
    r"(?:[A-Za-z]{2,63}|xn--[A-Za-z0-9-]{1,59}[A-Za-z0-9])\Z"
)


def is_valid_domain(domain: Any) -> bool:
    """Validate that domain is a well-formed FQDN within DNS length limits."""
    if not isinstance(domain, str):
        return False
    if not (0 < len(domain) <= MAX_DOMAIN_LENGTH):
        return False
    return bool(FQDN_REGEX.fullmatch(domain))


def is_valid_interval(interval: Any) -> bool:
    """Validate that interval is an integer within [MIN_CHECK_INTERVAL, MAX_CHECK_INTERVAL]."""
    if isinstance(interval, bool) or not isinstance(interval, int):
        return False
    return MIN_CHECK_INTERVAL <= interval <= MAX_CHECK_INTERVAL


class DNSSECMonitor:
    """
    Monitoramento automático de DNSSEC.

    Verifica a cadeia de confiança completa e computa score/grade,
    gerando alertas quando a integridade cai abaixo do threshold.
    """

    def __init__(self, domain: str, check_interval: int = 3600):
        if not is_valid_interval(check_interval):
            raise ValueError(
                f"check_interval must be an integer between {MIN_CHECK_INTERVAL} and {MAX_CHECK_INTERVAL}"
            )
        self.domain = domain
        self.check_interval = check_interval
        self.resolver = dns.resolver.Resolver()
        self.resolver.nameservers = ["1.1.1.1", "8.8.8.8"]
        self.resolver.use_edns(0, 4096, True)
        self._running = False
        self._stop_event = threading.Event()
        self._thread = None
        self._last_result = None
        self._alerts = deque(maxlen=MAX_ALERTS)

    def start(self) -> None:
        """Inicia monitoramento periódico."""
        if self._running:
            return
        self._running = True
        self._stop_event.clear()
        self._thread = threading.Thread(target=self._monitor_loop, daemon=True)
        self._thread.start()
        logging.info(f"DNSSEC Monitor started for {self.domain}")

    def stop(self) -> None:
        """Para o monitoramento."""
        self._running = False
        self._stop_event.set()
        if self._thread:
            self._thread.join(timeout=5)

    def _monitor_loop(self) -> None:
        """Loop de monitoramento."""
        while self._running:
            try:
                result = self.validate()
                self._last_result = result
                self._check_alerts(result)
                logging.info(
                    f"DNSSEC validation for {self.domain}: score={result.get('score', 0)}"
                )
            except Exception as e:
                logging.error(f"DNSSEC validation error: {e}")
            if self._stop_event.wait(self.check_interval):
                break

    def validate(self) -> Dict:
        """
        Valida a cadeia DNSSEC completa.
        Retorna score (0-100), grade (A-F), issues e recomendações.
        """
        result = {
            "domain": self.domain,
            "checkedAt": datetime.utcnow().isoformat(),
            "dsAtParent": self._check_ds(),
            "dnskey": self._check_dnskey(),
            "rrsigCoverage": self._check_rrsig(),
            "adBitCheck": self._check_ad_bit(),
            "score": 0,
            "grade": "F",
            "issues": [],
            "recommendations": [],
        }

        # --- Score: DS check (30 pontos) ---
        score = 0
        if result["dsAtParent"]["found"]:
            score += 30

        # --- DNSKEY check (30 + 10 pontos) ---
        if result["dnskey"]["found"]:
            score += 30
            if result["dnskey"]["keySigningKeys"]:
                score += 10

        # --- RRSIG coverage (20 pontos) ---
        signed = result["rrsigCoverage"]["signed"]
        total = len(result["rrsigCoverage"]["checked"])
        if total > 0:
            score += int(20 * len(signed) / total)

        # --- AD bit (10 pontos) ---
        if result["adBitCheck"]["supported"]:
            score += 10

        result["score"] = min(100, score)

        # Grade
        if score >= 90:
            result["grade"] = "A"
        elif score >= 80:
            result["grade"] = "B"
        elif score >= 70:
            result["grade"] = "C"
        elif score >= 60:
            result["grade"] = "D"
        else:
            result["grade"] = "F"

        # Issues e recomendações
        if not result["dsAtParent"]["found"]:
            result["issues"].append("DS records not found at parent zone")
            result["recommendations"].append("Configure DS records at registrar")
        if not result["dnskey"]["found"]:
            result["issues"].append("DNSKEY records not found")
            result["recommendations"].append("Enable DNSSEC signing")
        if not result["adBitCheck"]["supported"]:
            result["issues"].append("AD bit not supported by resolver")
            result["recommendations"].append("Use DNSSEC-aware resolver")

        return result

    def _check_ds(self) -> Dict:
        """Verifica DS records no pai."""
        try:
            answers = self.resolver.resolve(self.domain, dns.rdatatype.DS, want_dnssec=True)
            return {
                "found": True,
                "parentDomain": self.domain,
                "recordCount": len(answers),
                "records": [
                    {
                        "keyTag": str(answer.key_tag),
                        "algorithm": str(answer.algorithm),
                        "digestType": str(answer.digest_type),
                        "digest": answer.digest.hex()[:20] + "...",
                    }
                    for answer in answers
                ],
                "issues": [],
            }
        except Exception as e:
            return {"found": False, "parentDomain": self.domain, "recordCount": 0,
                    "records": [], "issues": [str(e)]}

    def _check_dnskey(self) -> Dict:
        """Verifica DNSKEY com KSK/ZSK classification."""
        try:
            answers = self.resolver.resolve(self.domain, dns.rdatatype.DNSKEY, want_dnssec=True)
            ksk = []
            zsk = []
            for answer in answers:
                if answer.flags & 0x100:  # KSK (flags 257)
                    ksk.append({"keyTag": str(answer.key_tag), "algorithm": str(answer.algorithm)})
                elif answer.flags & 0x80:  # ZSK (flags 256)
                    zsk.append({"keyTag": str(answer.key_tag), "algorithm": str(answer.algorithm)})

            return {
                "found": True,
                "keyCount": len(answers),
                "keySigningKeys": ksk,
                "zoneSigningKeys": zsk,
                "issues": [],
            }
        except Exception as e:
            return {"found": False, "keyCount": 0, "keySigningKeys": [],
                    "zoneSigningKeys": [], "issues": [str(e)]}

    def _check_rrsig(self) -> Dict:
        """Verifica RRSIG coverage em record types comuns."""
        record_types = ["A", "AAAA", "MX", "TXT", "DNSKEY"]
        checked = []
        signed = []
        unsigned = []
        details = []

        for rtype in record_types:
            has_rrsig = False
            try:
                answers = self.resolver.resolve(self.domain, rtype, want_dnssec=True)
                checked.append(rtype)
                if answers.response.answer:
                    has_rrsig = any(
                        rr.rdtype == dns.rdatatype.RRSIG for rr in answers.response.answer
                    )
                    if has_rrsig:
                        signed.append(rtype)
                    else:
                        unsigned.append(rtype)
                details.append({"type": rtype, "hasAnswer": True, "signed": has_rrsig})
            except dns.resolver.NXDOMAIN:
                details.append({"type": rtype, "hasAnswer": False, "signed": False})
            except dns.resolver.NoAnswer:
                details.append({"type": rtype, "hasAnswer": False, "signed": False})
            except Exception:
                details.append({"type": rtype, "hasAnswer": False, "signed": False})

        return {
            "checked": checked,
            "signed": signed,
            "unsigned": unsigned,
            "details": details,
            "issues": [],
        }

    def _check_ad_bit(self) -> Dict:
        """Verifica suporte ao AD bit (resposta autenticada)."""
        try:
            answers = self.resolver.resolve(self.domain, "A", want_dnssec=True)
            ad_bit = "ad" in str(answers.response.flags)
            return {"supported": ad_bit, "issues": []}
        except Exception:
            return {"supported": False, "issues": ["AD bit check failed"]}

    def _check_alerts(self, result: Dict) -> None:
        """Gera alertas baseados no resultado."""
        if result["score"] < 70:
            self._alerts.append({
                "timestamp": datetime.utcnow().isoformat(),
                "severity": "warning" if result["score"] >= 50 else "critical",
                "domain": self.domain,
                "score": result["score"],
                "grade": result["grade"],
                "issues": result["issues"],
            })
            logging.warning(
                f"DNSSEC alert for {self.domain}: score={result['score']}, grade={result['grade']}"
            )

    def get_status(self) -> Dict:
        """Obtém status atual do monitoramento."""
        return {
            "domain": self.domain,
            "running": self._running,
            "last_check": self._last_result,
            "alerts": list(self._alerts)[-10:],  # Últimos 10 alertas
            "alert_count": len(self._alerts),
        }


# ============================================================================
# API para Monitoramento
# ============================================================================

from flask import Flask, jsonify, request

app = Flask(__name__)
monitors: Dict[str, DNSSECMonitor] = {}
monitors_lock = threading.Lock()


def require_auth(func):
    """Require a valid Bearer token matching DNSSEC_API_TOKEN."""
    @wraps(func)
    def wrapper(*args, **kwargs):
        expected_token = os.environ.get(API_TOKEN_ENV_VAR, "")
        if not expected_token:
            return jsonify({"error": "Unauthorized"}), 401

        auth_header = request.headers.get("Authorization", "")
        parts = auth_header.split(" ", 1)
        if len(parts) != 2 or parts[0].lower() != "bearer" or not parts[1]:
            return jsonify({"error": "Unauthorized"}), 401

        provided_token = parts[1]
        if not hmac.compare_digest(
            provided_token.encode("utf-8"), expected_token.encode("utf-8")
        ):
            return jsonify({"error": "Unauthorized"}), 401

        return func(*args, **kwargs)

    return wrapper


@app.route('/api/dnssec/monitor', methods=['POST'])
@require_auth
def start_monitor():
    """Inicia monitoramento DNSSEC para um domínio."""
    data = request.get_json(silent=True)
    if data is None:
        data = {}
    if not isinstance(data, dict):
        return jsonify({"error": "Invalid JSON payload"}), 400

    domain = data.get('domain')
    interval = data.get('interval', 3600)

    if not domain:
        return jsonify({"error": "domain required"}), 400
    if not is_valid_domain(domain):
        return jsonify({"error": "Invalid domain"}), 400
    if not is_valid_interval(interval):
        return jsonify({
            "error": f"interval must be an integer between {MIN_CHECK_INTERVAL} and {MAX_CHECK_INTERVAL}"
        }), 400

    with monitors_lock:
        if domain in monitors:
            return jsonify({"error": "Domain already monitored"}), 400
        if len(monitors) >= MAX_MONITORS:
            return jsonify({"error": "Maximum number of monitors reached"}), 429

        monitor = DNSSECMonitor(domain, interval)
        monitor.start()
        monitors[domain] = monitor

    return jsonify({"status": "started", "domain": domain, "interval": interval})


@app.route('/api/dnssec/status/<domain>', methods=['GET'])
def get_dnssec_status(domain):
    """Obtém status DNSSEC de um domínio."""
    with monitors_lock:
        monitor = monitors.get(domain)
    if monitor is None:
        return jsonify({"error": "Domain not monitored"}), 404
    return jsonify(monitor.get_status())


@app.route('/api/dnssec/validate', methods=['POST'])
@require_auth
def validate_dnssec():
    """Valida DNSSEC sob demanda."""
    data = request.get_json(silent=True)
    if data is None:
        data = {}
    if not isinstance(data, dict):
        return jsonify({"error": "Invalid JSON payload"}), 400

    domain = data.get('domain')
    if not domain:
        return jsonify({"error": "domain required"}), 400
    if not is_valid_domain(domain):
        return jsonify({"error": "Invalid domain"}), 400

    monitor = DNSSECMonitor(domain)
    result = monitor.validate()
    return jsonify(result)


@app.route('/api/dnssec/stop/<domain>', methods=['POST'])
@require_auth
def stop_monitor(domain):
    """Para o monitoramento de um domínio."""
    with monitors_lock:
        monitor = monitors.pop(domain, None)
    if monitor is None:
        return jsonify({"error": "Domain not monitored"}), 404
    monitor.stop()
    return jsonify({"status": "stopped", "domain": domain})


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    host = os.environ.get("DNSSEC_MONITOR_HOST", DEFAULT_HOST)
    port = int(os.environ.get("DNSSEC_MONITOR_PORT", str(DEFAULT_PORT)))
    app.run(host=host, port=port)