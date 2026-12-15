"""Compatibility shims for the pre-2.0 ``ReconIP`` and ``ValidateIP`` classes.

The original classes are still importable, but active validation through the
legacy API is intentionally disabled: it had no authorization or scope and
probed every discovered address.  Use the CLI with ``--authorized`` and an
explicit allowlist for active checks.

``ReconIP`` remains a thin wrapper around the modular providers so existing
scripts can keep collecting passive observations.
"""

from __future__ import annotations

import argparse
import warnings
from collections import deque
from urllib.parse import urlparse

from .config import Config, DEFAULT_CONFIG_FILE, load_keys
from .dnsutil import DnsPythonResolver, normalize_hostname, resolve_hostname
from .http import HttpClient
from .models import normalize_ip, hostname_matches
from .providers import all_providers, ProviderContext
from .waf import detect_waf


class ReconIP:
    """Legacy discovery facade (deprecated)."""

    def __init__(self, ConfigFile: str = DEFAULT_CONFIG_FILE):
        warnings.warn(
            "reconip.ReconIP is deprecated; use originip.engine.DiscoveryEngine",
            DeprecationWarning,
            stacklevel=2,
        )
        self.ApiKeys = self.LoadAPIs(ConfigFile)
        self.ShodanKey = self.ApiKeys.get("shodan", "")
        self.ViewdnsKey = self.ApiKeys.get("viewdns", "")
        self.SecurityTrails = self.ApiKeys.get("securitytrails", "")
        self.AlienVault = self.ApiKeys.get("alienvault", "")
        self.VirusTotal = self.ApiKeys.get("virustotal", "")
        self.IPv4Queue: deque[str] = deque()
        self.AllSeenIPs: set[str] = set()
        self.Resolver = DnsPythonResolver()
        self.Http = HttpClient(timeout=10, retries=1, rate_limit=1)
        self._config = Config(keys=load_keys(ConfigFile), timeout=10, rate_limit=1)

    def LoadAPIs(self, filename: str) -> dict[str, str]:
        keys = load_keys(filename)
        return {name: keys.get(name) for name in ("shodan", "viewdns", "securitytrails", "alienvault", "virustotal")}

    def ParseArgs(self) -> str:
        parser = argparse.ArgumentParser(description="OriginIP legacy invocation")
        parser.add_argument("-u", "--url", required=True, help="Target full URL")
        args = parser.parse_args()
        return self.ParseURL(args.url)

    def ParseURL(self, url: str) -> str:
        parsed = urlparse(url)
        if not parsed.netloc:
            print(f"[!] Enter full FQDN (e.g., https://{url})")
            raise SystemExit(1)
        return normalize_hostname(parsed.netloc)

    def CheckAlive(self, parsed: str) -> int:
        resolution = resolve_hostname(self.Resolver, parsed)
        for ip in resolution.addresses:
            self._add_ip(ip)
        return 1 if resolution.addresses else 0

    def CheckWAF(self, parsed: str) -> str:
        result = detect_waf(self.Http, parsed, enabled=True)
        if result.detected:
            print(f"[>] WAF Detected: {result.product}")
        return result.product

    def FaviconHash(self, parsed: str) -> set[int]:
        from .favicon import fetch_favicons

        result = fetch_favicons(self.Http, parsed)
        for error in result.errors:
            print(f"[!] {error}")
        return set(result.hashes)

    def _add_ip(self, value) -> None:
        ip = normalize_ip(value)
        if ip and ip not in self.AllSeenIPs:
            self.AllSeenIPs.add(ip)
            self.IPv4Queue.append(ip)

    def _run(self, name: str, parsed: str, favicon_hashes=None):
        self._config.target = parsed
        context = ProviderContext(
            target=parsed,
            http=self.Http,
            resolver=self.Resolver,
            config=self._config,
            favicon_hashes=list(favicon_hashes or []),
        )
        provider = next((p for p in all_providers() if p.name == name), None)
        if provider is None:
            return None
        result = provider.collect(context)
        for observation in result.observations:
            self._add_ip(observation.ip)
        for error in result.errors:
            print(f"[!] {error}")
        return result

    def ShodanSearch(self, parsed: str, iconHash=None) -> None:
        self._run("shodan", parsed, favicon_hashes=iconHash)

    def ViewDNS(self, parsed: str) -> None:
        self._run("viewdns", parsed)

    def Securitytrails(self, parsed: str) -> None:
        self._run("securitytrails", parsed)

    def Virustotal(self, parsed: str) -> None:
        self._run("virustotal", parsed)

    def URLScan(self, parsed: str) -> None:
        self._run("urlscan", parsed)

    def Alienvault(self, parsed: str) -> None:
        self._run("alienvault", parsed)

    def DNSHistory(self, parsed: str) -> None:
        self._run("dnshistory", parsed)

    def SPF(self, parsed: str) -> None:
        self._run("spf", parsed)


class ValidateIP:
    """Legacy validation facade.

    ``ReverseIP`` (DNS-only) still works.  ``CheckHTTP``, ``SSLCert`` and
    ``SANs`` are no-ops with a warning because the legacy API cannot prove
    authorization or scope and previously sent target ``Host`` headers to
    every discovered address.
    """

    def __init__(self, DomainName: str, AllSeenIPs):
        warnings.warn(
            "validateip.ValidateIP is deprecated; use originip.validation.Validator "
            "with --authorized and an allowlist",
            DeprecationWarning,
            stacklevel=2,
        )
        self.DomainName = DomainName
        self.OriginIPs: set[str] = set()
        self.DeadIPs: set[str] = set()
        self.IPHostname: dict[str, str] = {}
        self._resolver = DnsPythonResolver()

    def ReverseIP(self, DomainName: str, AllSeenIPs) -> None:
        from .dnsutil import reverse_dns

        for ip in AllSeenIPs:
            for hostname in reverse_dns(self._resolver, str(ip)):
                if hostname_matches(hostname, DomainName):
                    self.OriginIPs.add(str(ip))
                    self.IPHostname[str(ip)] = hostname

    def _disabled(self, name: str) -> None:
        print(
            f"[!] Legacy {name} is disabled. Use OriginIP.py scan --authorized "
            "--allow-ip <candidate> for scoped active checks."
        )

    def CheckHTTP(self, DomainName: str, AllSeenIPs) -> None:
        self._disabled("CheckHTTP")

    def SSLCert(self, DomainName: str, AllSeenIPs) -> None:
        self._disabled("SSLCert")

    def SANs(self, DomainName: str, AllSeenIPs) -> None:
        self._disabled("SANs")
