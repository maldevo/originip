"""Passive email ``Received:`` header mining.

The operator supplies a local ``.eml`` file that they already possess.  The
provider never reads a mailbox and never uploads the message.  It extracts
public IP literals from the ``Received:`` chain, removes private, loopback,
link-local, multicast and known-CDN addresses, deduplicates them, and records
which header produced each observation.

An address in a mail relay chain is evidence about mail infrastructure, not
proof that the address is the web origin.  The evidence class is therefore
weighted below direct DNS or authorized validation.
"""

from __future__ import annotations

import ipaddress
import re
from email import policy
from email.parser import BytesParser
from pathlib import Path

from ..models import EvidenceClass, is_global_ip, normalize_ip
from .base import Provider, ProviderContext, ProviderResult

_IPV4 = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])")
_IPV6 = re.compile(r"(?<![0-9A-Fa-f:])(?:[0-9A-Fa-f]{0,4}:){2,7}[0-9A-Fa-f]{0,4}(?![0-9A-Fa-f:])")


def _candidate_literals(text: str) -> list[str]:
    found: list[str] = []
    for match in _IPV4.finditer(text or ""):
        found.append(match.group(0))
    for match in _IPV6.finditer(text or ""):
        value = match.group(0)
        # The loose expression can also match clock-like tokens; require at
        # least two colons and let the IP parser make the final decision.
        if value.count(":") >= 2:
            found.append(value)
    return found


class EmailHeaderProvider(Provider):
    name = "email_header"
    evidence_class = EvidenceClass.EMAIL_HEADER.value
    description = "Operator-supplied .eml Received: header analysis (local file only)"
    passive = True
    enabled_by_default = False

    def unavailable_reason(self, config) -> str | None:
        if not config.email_file:
            return "no --email-file supplied"
        path = Path(config.email_file).expanduser()
        if not path.is_file():
            return f"email file not found: {config.email_file}"
        return None

    def collect(self, context: ProviderContext) -> ProviderResult:
        result = ProviderResult(name=self.name)
        path = Path(context.config.email_file).expanduser()
        try:
            raw = path.read_bytes()
        except OSError as exc:
            result.errors.append(f"could not read email file: {exc}")
            return result
        try:
            message = BytesParser(policy=policy.default).parsebytes(raw)
        except Exception as exc:
            result.errors.append(f"could not parse email message: {type(exc).__name__}: {exc}")
            return result

        received = list(message.get_all("Received") or [])
        if not received:
            result.warnings.append("message contains no Received headers")
            return result

        seen: set[str] = set()
        inspected = 0
        rejected_private = 0
        rejected_cdn = 0
        for index, header in enumerate(received, start=1):
            text = str(header)
            for literal in _candidate_literals(text):
                inspected += 1
                ip = normalize_ip(literal)
                if ip is None:
                    continue
                address = ipaddress.ip_address(ip)
                if not is_global_ip(ip):
                    rejected_private += 1
                    continue
                if context.cdn_db is not None and context.cdn_db.check_ip(ip) is not None:
                    rejected_cdn += 1
                    continue
                if ip in seen:
                    continue
                if len(seen) >= context.config.email_max_ips:
                    result.warnings.append(
                        f"email address limit ({context.config.email_max_ips}) reached; "
                        "additional addresses ignored"
                    )
                    break
                seen.add(ip)
                summary = " ".join(text.split())[:180]
                result.add_observation(
                    self.observation(
                        context,
                        ip,
                        f"public {address.version} address in Received header #{index}: {summary}",
                        reference=f"{path.name}#Received[{index}]",
                    )
                )
            if len(seen) >= context.config.email_max_ips:
                break

        result.metadata.update(
            {
                "received_headers": len(received),
                "literals_inspected": inspected,
                "accepted": len(seen),
                "rejected_private_or_reserved": rejected_private,
                "rejected_cdn": rejected_cdn,
                "file": path.name,
            }
        )
        if not seen:
            result.warnings.append(
                "no public, non-CDN address was found in the Received headers"
            )
        return result
