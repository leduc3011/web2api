"""Networking utilities and socket optimizations for gemini-web2api.

Prioritizes IPv4 DNS resolution to prevent multi-minute connection hangs on Windows
systems where IPv6 routing is non-functional or blackholed.
"""
import socket

_orig_getaddrinfo = socket.getaddrinfo
_ipv4_applied = False


def apply_ipv4_preference() -> None:
    """Ensure socket.getaddrinfo prioritizes IPv4 over IPv6.

    On systems with unrouted or broken IPv6, resolving IPv6 addresses first causes
    sequential TCP SYN timeouts (21s per address). Since Google services often return
    up to 8 IPv6 addresses, each connection can hang for ~168s (nearly 3 minutes).
    This function ensures IPv4 addresses are tried first while still falling back to
    IPv6 if a host is IPv6-only.
    """
    global _ipv4_applied
    if _ipv4_applied:
        return

    def _ipv4_first_getaddrinfo(host, port, family=0, type=0, proto=0, flags=0):
        if family == 0 or family == socket.AF_UNSPEC:
            try:
                v4 = _orig_getaddrinfo(host, port, socket.AF_INET, type, proto, flags)
                if v4:
                    return v4
            except (socket.gaierror, OSError):
                pass
            try:
                v6 = _orig_getaddrinfo(host, port, socket.AF_INET6, type, proto, flags)
                if v6:
                    return v6
            except (socket.gaierror, OSError):
                pass
        return _orig_getaddrinfo(host, port, family, type, proto, flags)

    socket.getaddrinfo = _ipv4_first_getaddrinfo
    _ipv4_applied = True


# Auto-apply on import
apply_ipv4_preference()
