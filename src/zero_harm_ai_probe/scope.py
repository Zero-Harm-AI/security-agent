"""Scope enforcement: the single gate every target must pass through.

Components ask the ScopeGuard whether a target is permitted before acting.
The guard fails closed: anything not explicitly in scope is denied. Targets may
be a domain, a single IP, or a CIDR network that is a subset of an authorized
range.

Exclusions override everything. An excluded domain, IP, or CIDR is never in
scope. A CIDR target that merely *contains* excluded addresses is still in
scope, but whoever acts on it must skip those addresses: ``require`` returns
them so the caller can pass them on (e.g. as ``nmap --exclude``).

Domain targets are resolved exactly once per scan, by ``pin``, and only the
addresses that pass the check are handed to tools. See ``pin`` for why.
"""

from __future__ import annotations

import ipaddress
import socket
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime

from .config import Scope, is_hostname, normalize_domain, parse_network, parse_time_window

_Network = ipaddress.IPv4Network | ipaddress.IPv6Network
Resolver = Callable[[str], list[str]]


class ScopeError(RuntimeError):
    """Raised when an action is attempted against an out-of-scope target."""


def resolve_host(name: str) -> list[str]:
    """Return the distinct addresses a hostname resolves to."""
    infos = socket.getaddrinfo(name, None, proto=socket.IPPROTO_TCP)
    return sorted({info[4][0] for info in infos})


@dataclass(frozen=True)
class PinnedTarget:
    """A target with the exact addresses a tool may be pointed at.

    ``target`` is what the engagement config names (a domain, IP, or CIDR) and
    is what findings and the report use. ``addresses`` is what goes in a tool's
    argv: for an IP or CIDR target it is the target itself; for a domain it is
    the resolved addresses that passed the scope check. ``refused`` lists
    resolved addresses that did not, with the reason, so they can be recorded
    for the tester. ``error`` is set when the domain could not be resolved.
    """

    target: str
    addresses: tuple[str, ...] = ()
    refused: tuple[tuple[str, str], ...] = ()
    resolved: tuple[str, ...] = ()
    error: str | None = None
    is_domain: bool = field(default=False)


def _overlaps(a: _Network, b: _Network) -> bool:
    return a.version == b.version and a.overlaps(b)


class ScopeGuard:
    def __init__(self, scope: Scope, resolver: Resolver = resolve_host) -> None:
        self._scope = scope
        self._resolver = resolver
        self._domains = {normalize_domain(d) for d in scope.domains}
        self._networks = [n for n in map(parse_network, scope.ip_ranges) if n is not None]
        self._excluded_networks: list[_Network] = []
        self._excluded_domains: set[str] = set()
        for entry in scope.excluded:
            net = parse_network(entry)
            if net is not None:
                self._excluded_networks.append(net)
            else:
                self._excluded_domains.add(normalize_domain(entry))

    def targets(self) -> list[str]:
        """Every authorized target, as the phases should receive them."""
        return list(self._scope.domains) + list(self._scope.ip_ranges)

    def is_in_scope(self, target: str) -> bool:
        """True only if target is explicitly authorized and not excluded."""
        net = parse_network(target)
        if net is None:
            name = normalize_domain(target)
            return name not in self._excluded_domains and name in self._domains
        # Fully covered by an exclusion: nothing left to test.
        if any(net.version == ex.version and net.subnet_of(ex) for ex in self._excluded_networks):
            return False
        return any(net.version == auth.version and net.subnet_of(auth) for auth in self._networks)

    def excluded_domain_covering(self, name: str) -> str | None:
        """The excluded domain that is ``name`` or a parent of it, or None.

        Used for names zhai-probe did not get from the config (subdomain
        suggestions): a name under an excluded domain is not even suggested.
        """
        name = normalize_domain(name)
        for excluded in sorted(self._excluded_domains):
            if name == excluded or name.endswith("." + excluded):
                return excluded
        return None

    def excluded_within(self, target: str) -> list[str]:
        """Excluded networks that overlap an IP/CIDR target (empty for domains)."""
        net = parse_network(target)
        if net is None:
            return []
        return [str(ex) for ex in self._excluded_networks if _overlaps(net, ex)]

    def require(self, target: str) -> list[str]:
        """Raise ScopeError unless the target is in scope.

        Returns the excluded addresses inside the target, which the caller
        must not touch.
        """
        if not self.is_in_scope(target):
            raise ScopeError(f"Target {target!r} is not in the authorized scope.")
        return self.excluded_within(target)

    # --- Time windows -------------------------------------------------------

    def in_time_window(self, now: datetime | None = None) -> bool:
        """True if there are no windows, or ``now`` falls inside one of them."""
        if not self._scope.time_windows:
            return True
        for window in self._scope.time_windows:
            start, end = parse_time_window(window)
            current = now or datetime.now(start.tzinfo)
            if current.tzinfo is None and start.tzinfo is not None:
                current = current.astimezone()
            elif current.tzinfo is not None and start.tzinfo is None:
                current = current.astimezone().replace(tzinfo=None)
            if start <= current < end:
                return True
        return False

    def require_time_window(self, now: datetime | None = None) -> None:
        if not self.in_time_window(now):
            raise ScopeError(
                "Outside every authorized time window: " + ", ".join(self._scope.time_windows)
            )

    # --- DNS pinning --------------------------------------------------------

    def resolution_problems(self, resolver: Resolver | None = None) -> tuple[list[str], list[str]]:
        """Check where in-scope domains resolve (preflight, advisory).

        Returns ``(blocking, warnings)``. A domain resolving into an excluded
        network blocks the run. When IP ranges are configured, a domain
        resolving outside all of them is a warning, since scanning it would
        reach infrastructure the IP scope does not cover (a CDN or another
        tenant, for example). Resolution failures are warnings.

        This runs once, before any phase, so its answer can be stale by the
        time a scan starts. It is an early warning, not the enforcement point:
        each scan re-resolves and checks through ``pin``.
        """
        resolver = resolver or self._resolver
        blocking: list[str] = []
        warnings: list[str] = []
        for domain in sorted(self._domains):
            if not is_hostname(domain):
                continue
            try:
                addresses = resolver(domain)
            except OSError as exc:
                warnings.append(f"{domain}: could not resolve ({exc}).")
                continue
            for raw in addresses:
                addr = ipaddress.ip_address(raw)
                if any(addr in ex for ex in self._excluded_networks):
                    blocking.append(f"{domain} resolves to {addr}, which is excluded.")
                elif self._networks and not any(addr in n for n in self._networks):
                    warnings.append(
                        f"{domain} resolves to {addr}, outside the authorized IP ranges."
                    )
        return blocking, warnings

    def domain_address_refusal(self, raw: str) -> str | None:
        """Why a domain target's resolved address may not be scanned, or None.

        - Excluded addresses are refused, always.
        - Addresses inside an authorized IP range are allowed.
        - Other public (globally routable) addresses are allowed: the domain
          itself is authorized and may sit behind a CDN or cloud load balancer
          outside the configured ranges. Preflight warns about these.
        - Everything else is refused: loopback (zhai-probe's own machine),
          link-local (169.254.169.254, cloud metadata), private networks
          (10/8, 172.16/12, 192.168/16, fc00::/7), CGNAT, unspecified,
          multicast, and reserved addresses. A domain has no business pointing
          zhai-probe at internal infrastructure the IP scope does not cover.
        """
        try:
            addr = ipaddress.ip_address(raw)
        except ValueError:
            return "not an IP address"
        if any(addr in ex for ex in self._excluded_networks):
            return "excluded by the engagement scope"
        if any(addr in n for n in self._networks):
            return None
        if addr.is_global:
            return None
        return "internal or special-purpose address outside the authorized IP ranges"

    def pin(self, target: str) -> PinnedTarget:
        """Resolve ``target`` once and return the addresses a tool may scan.

        Call ``require`` first; this does not re-check that the domain itself
        is authorized.

        Why the address is pinned (DNS rebinding)
        -----------------------------------------
        A domain's owner controls its DNS answers, and can change them between
        two lookups. A rebinding DNS server answers with a short TTL: first a
        harmless, in-scope address, then an internal one such as 127.0.0.1,
        169.254.169.254 (cloud metadata), or 10.x. If zhai-probe checks one
        lookup and then hands nmap the *name*, nmap does its own lookup and can
        get the second answer. The check passed, but the packets go somewhere
        it never approved: the classic time-of-check/time-of-use gap, and an
        SSRF into the network zhai-probe runs in.

        The fix is to resolve once, check every address that lookup returned,
        and give the tool those literal IPs, never the name. Nothing resolves
        the name again between the check and the scan, so there is no second
        answer to swap in. The domain stays in ``target`` so findings and the
        report still say which authorized name was tested.

        A domain can have several A/AAAA records. Each one is checked on its
        own; the ones that pass are scanned and the rest are returned in
        ``refused`` so the caller can record them. If none pass, there is
        nothing to scan.
        """
        if parse_network(target) is not None:
            return PinnedTarget(target=target, addresses=(target,))
        try:
            resolved = sorted(set(self._resolver(normalize_domain(target))))
        except OSError as exc:
            return PinnedTarget(target=target, error=f"could not resolve: {exc}", is_domain=True)
        allowed: list[str] = []
        refused: list[tuple[str, str]] = []
        for raw in resolved:
            reason = self.domain_address_refusal(raw)
            if reason is None:
                allowed.append(str(ipaddress.ip_address(raw)))
            else:
                refused.append((raw, reason))
        return PinnedTarget(
            target=target,
            addresses=tuple(allowed),
            refused=tuple(refused),
            resolved=tuple(resolved),
            is_domain=True,
        )
