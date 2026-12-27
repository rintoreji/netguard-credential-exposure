"""Read saved lab captures through TShark and return only summary data."""

from collections import Counter
from dataclasses import dataclass
from ipaddress import ip_address
import os
from pathlib import Path
from shutil import which
import subprocess
from tempfile import TemporaryDirectory


MAX_CAPTURE_SIZE = 20 * 1024 * 1024
CAPTURE_SIGNATURES = {
    ".pcap": {b"\xd4\xc3\xb2\xa1", b"\xa1\xb2\xc3\xd4", b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d"},
    ".pcapng": {b"\x0a\x0d\x0d\x0a"},
}
PROTOCOLS = ("HTTP", "FTP", "TLS", "SSH", "Other")
PACKET_FIELDS = ("frame.protocols", "ip.src", "ip.dst", "ipv6.src", "ipv6.dst")

# Evaluate these conditions inside TShark. Only matching protocol names leave
# the process. The URLs, form data, and FTP command arguments stay in the capture.
AUTH_FILTER = (
    '!(tls || ssh) && ((http.request.method == "POST" && http.request.uri == "/login")'
    ' || ftp.request.command == "USER" || ftp.request.command == "PASS")'
)


class CaptureError(Exception):
    """A fixed, user-facing upload or analysis error."""

    def __init__(self, message, status=400):
        super().__init__(message)
        self.status = status


@dataclass
class CaptureSummary:
    total: int
    protocols: dict[str, int]
    comparison: dict[str, int]
    endpoints: list[tuple[tuple[str, str], int]]
    endpoint_count: int
    http_logins: int
    ftp_auth: int


def find_tshark():
    """Use PATH or the standard Windows Wireshark installation."""
    executable = which("tshark")
    if executable:
        return str(Path(executable).resolve())
    if os.name == "nt":
        path = Path(os.environ.get("ProgramFiles", r"C:\Program Files")) / "Wireshark" / "tshark.exe"
        if path.is_file():
            return str(path)
    return None


def read_fields(executable, capture, fields, display_filter=None):
    """Run TShark offline with a fixed field list and no name resolution."""
    command = [executable, "-n", "-r", str(capture), "-T", "fields", "-E", "occurrence=f"]
    for field in fields:
        command.extend(("-e", field))
    if display_filter:
        command.extend(("-Y", display_filter))
    try:
        return subprocess.run(
            command,
            check=True,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            encoding="utf-8",
            errors="replace",
            timeout=20,
        ).stdout
    except subprocess.TimeoutExpired as error:
        raise CaptureError("Analysis timed out. Try a smaller capture.", 422) from error
    except subprocess.CalledProcessError as error:
        raise CaptureError("TShark could not read this capture. Check that it opens in Wireshark.") from error
    except OSError as error:
        raise CaptureError("TShark could not start. Check the setup instructions in the README.", 503) from error


def packet_protocol(layers):
    """Count each frame once, giving TLS and SSH priority over inner protocols."""
    for name, protocol in (
        ("tls", "TLS"), ("ssh", "SSH"), ("http", "HTTP"), ("http2", "HTTP"),
        ("ftp", "FTP"), ("ftp-data", "FTP"),
    ):
        if name in layers:
            return protocol
    return "Other"


def summarize(packets, auth_packets):
    protocols = dict.fromkeys(PROTOCOLS, 0)
    endpoints = Counter()
    for row in packets.splitlines():
        stack, ipv4_src, ipv4_dst, ipv6_src, ipv6_dst = row.split("\t")
        layers = stack.split(":")
        protocols[packet_protocol(layers)] += 1
        # When a frame has both IP versions, show the outer IP pair.
        outer_ip = next((layer for layer in layers if layer in {"ip", "ipv6"}), None)
        src, dst = (ipv6_src, ipv6_dst) if outer_ip == "ipv6" else (ipv4_src, ipv4_dst)
        if src and dst:
            try:
                endpoints[(str(ip_address(src)), str(ip_address(dst)))] += 1
            except ValueError:
                continue

    auth = Counter(packet_protocol(row.split(":")) for row in auth_packets.splitlines())
    return CaptureSummary(
        total=sum(protocols.values()),
        protocols=protocols,
        comparison={
            "Insecure": protocols["HTTP"] + protocols["FTP"],
            "Encrypted protocols": protocols["TLS"] + protocols["SSH"],
            "Other": protocols["Other"],
        },
        endpoints=endpoints.most_common(25),
        endpoint_count=len(endpoints),
        http_logins=auth["HTTP"],
        ftp_auth=auth["FTP"],
    )


def analyze_upload(upload):
    """Validate one PCAP or PCAPNG and remove the temporary file on exit."""
    if not upload or not upload.filename:
        raise CaptureError("Choose a PCAP or PCAPNG file.")
    suffix = Path(upload.filename).suffix.lower()
    if suffix not in CAPTURE_SIGNATURES:
        raise CaptureError("Choose a file ending in .pcap or .pcapng.")

    stream = upload.stream
    stream.seek(0, os.SEEK_END)
    if stream.tell() > MAX_CAPTURE_SIZE:
        raise CaptureError("Capture files must be 20 MiB or smaller.", 413)
    stream.seek(0)
    if stream.read(4) not in CAPTURE_SIGNATURES[suffix]:
        raise CaptureError("The file header does not match its capture format.")
    stream.seek(0)

    executable = find_tshark()
    if not executable:
        raise CaptureError("TShark is required for traffic analysis. See the setup instructions in the README.", 503)

    try:
        with TemporaryDirectory(prefix="netguard-") as directory:
            capture = Path(directory) / f"capture{suffix}"
            upload.save(capture)
            packets = read_fields(executable, capture, PACKET_FIELDS)
            auth_packets = read_fields(executable, capture, ("frame.protocols",), AUTH_FILTER)
    except OSError as error:
        raise CaptureError("NetGuard could not store the temporary capture.", 503) from error

    return summarize(packets, auth_packets)
