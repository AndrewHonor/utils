"""Lightweight SNTP client (UDP/123) and background worker for TOTP clock-drift detection."""

from __future__ import annotations

import socket
import struct
import time

from PySide6.QtCore import QThread, Signal

from core.logger import get_logger

log = get_logger("ntp")

NTP_SERVERS = ("time.google.com", "pool.ntp.org", "time.cloudflare.com")
NTP_DELTA = 2208988800  # seconds between 1900-01-01 and 1970-01-01
DRIFT_WARN_SECONDS = 5.0


def query_ntp_offset(servers: tuple[str, ...] = NTP_SERVERS, timeout: float = 2.5) -> float:
    """Query SNTP servers and return clock offset in seconds (ntp_time - local_time)."""
    last_err: Exception | None = None
    packet = b"\x1b" + 47 * b"\x00"  # LI=0, VN=3, Mode=3 (Client)
    for host in servers:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.settimeout(timeout)
        try:
            t1 = time.time()
            sock.sendto(packet, (host, 123))
            data, _ = sock.recvfrom(1024)
            t4 = time.time()
            if len(data) < 48:
                continue
            tx_sec, tx_frac = struct.unpack("!II", data[40:48])
            ntp_time = (tx_sec - NTP_DELTA) + (tx_frac / 2**32)
            # Round-trip compensated offset
            local_mid = (t1 + t4) / 2.0
            offset = ntp_time - local_mid
            log.info("NTP sync via %s: offset=%+.2fs", host, offset)
            return offset
        except Exception as e:
            last_err = e
        finally:
            sock.close()
    raise OSError(f"Не вдалося отримати час з NTP-серверів: {last_err}")


class NtpCheckWorker(QThread):
    checked = Signal(float)  # offset seconds
    failed = Signal(str)

    def run(self) -> None:
        try:
            offset = query_ntp_offset()
            self.checked.emit(offset)
        except Exception as e:
            log.warning("NTP check failed: %s", e)
            self.failed.emit(str(e))
