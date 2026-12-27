"""Exercise capture validation and real TShark dissection with synthetic traffic."""

from io import BytesIO
from ipaddress import ip_address
from pathlib import Path
import re
import ssl
import struct
import subprocess
import unittest
from unittest.mock import patch

from werkzeug.datastructures import FileStorage

from app import app, configure_login
from capture_analysis import (
    AUTH_FILTER, MAX_CAPTURE_SIZE, PACKET_FIELDS, CaptureError, analyze_upload, find_tshark, summarize,
)


def tcp_frame(server_port, payload, client_port):
    ethernet = bytes.fromhex("0200000000020200000000010800")
    source = ip_address("192.0.2.10").packed
    destination = ip_address("192.0.2.20").packed
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 40 + len(payload), 0, 0, 64, 6, 0, source, destination)
    tcp = struct.pack("!HHIIHHHH", client_port, server_port, 1, 1, 0x5018, 8192, 0, 0)
    return ethernet + ip + tcp + payload


def ipv6_frame():
    ethernet = bytes.fromhex("02000000000202000000000186dd")
    source = ip_address("2001:db8::1").packed
    destination = ip_address("2001:db8::2").packed
    ip = struct.pack("!IHBB16s16s", 6 << 28, 8, 17, 64, source, destination)
    return ethernet + ip + struct.pack("!HHHH", 45000, 45001, 8, 0)


def sample_frames():
    body = b"username=fixture-user&password=fixture-secret&csrf_token=fixture-token"
    request = (
        b"POST /login HTTP/1.1\r\nHost: lab.example\r\n"
        b"Cookie: session=fixture-cookie\r\n"
        b"Content-Type: application/x-www-form-urlencoded\r\n"
        b"Content-Length: " + str(len(body)).encode() + b"\r\n\r\n" + body
    )
    outbound = ssl.MemoryBIO()
    handshake = ssl.create_default_context().wrap_bio(ssl.MemoryBIO(), outbound, server_hostname="lab.example")
    try:
        handshake.do_handshake()
    except ssl.SSLWantReadError:
        pass
    return [
        tcp_frame(8080, request, 45000),
        tcp_frame(21, b"USER fixture-user\r\n", 45001),
        tcp_frame(21, b"PASS fixture-secret\r\n", 45002),
        tcp_frame(8443, outbound.read(), 45003),
        tcp_frame(22, b"SSH-2.0-NetGuardTest\r\n", 45004),
        ipv6_frame(),
    ]


def make_capture(frames, pcapng=False):
    if not pcapng:
        header = struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
        return header + b"".join(struct.pack("<IIII", 1, 0, len(frame), len(frame)) + frame for frame in frames)

    def block(kind, data):
        size = len(data) + 12
        return struct.pack("<II", kind, size) + data + struct.pack("<I", size)

    header = block(0x0A0D0D0A, struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1))
    interfaces = block(1, struct.pack("<HHI", 1, 0, 65535))
    packets = [
        block(6, struct.pack("<IIIII", 0, 0, 0, len(frame), len(frame)) + frame + b"\0" * (-len(frame) % 4))
        for frame in frames
    ]
    return header + interfaces + b"".join(packets)


class CaptureTests(unittest.TestCase):
    def test_counts_and_uses_outer_ipv6(self):
        packets = "eth:ipv6:ip:tcp:tls:http\t192.0.2.1\t192.0.2.2\t2001:db8::1\t2001:db8::2\n"
        summary = summarize(packets, "")
        self.assertEqual(summary.total, 1)
        self.assertEqual(summary.comparison, {"Insecure": 0, "Encrypted protocols": 1, "Other": 0})
        self.assertEqual(summary.endpoints, [(("2001:db8::1", "2001:db8::2"), 1)])

    def test_rejects_wrong_extension_and_header(self):
        for name in ("capture.txt", "capture.pcapng"):
            with self.subTest(name=name):
                upload = FileStorage(BytesIO(make_capture([])), filename=name)
                with self.assertRaises(CaptureError):
                    analyze_upload(upload)

    def test_missing_tool_explains_setup(self):
        upload = FileStorage(BytesIO(make_capture([])), filename="capture.pcap")
        with patch("capture_analysis.find_tshark", return_value=None):
            with self.assertRaisesRegex(CaptureError, "TShark is required"):
                analyze_upload(upload)

    def test_removes_temporary_capture_after_timeout(self):
        upload = FileStorage(BytesIO(make_capture([])), filename="private-name.pcap")
        saved = []

        def time_out(command, **options):
            path = Path(command[command.index("-r") + 1])
            saved.append(path)
            self.assertTrue(path.is_file())
            self.assertEqual(path.name, "capture.pcap")
            raise subprocess.TimeoutExpired(command, options["timeout"])

        with patch("capture_analysis.find_tshark", return_value="tshark"):
            with patch("capture_analysis.subprocess.run", side_effect=time_out):
                with self.assertRaisesRegex(CaptureError, "timed out"):
                    analyze_upload(upload)
        self.assertFalse(saved[0].parent.exists())

    def test_removes_temporary_capture_after_success(self):
        upload = FileStorage(BytesIO(make_capture([])), filename="capture.pcap")
        saved = []

        def read(executable, capture, fields, display_filter=None):
            saved.append(capture)
            self.assertTrue(capture.is_file())
            if display_filter:
                self.assertEqual(fields, ("frame.protocols",))
                self.assertEqual(display_filter, AUTH_FILTER)
                return ""
            self.assertEqual(fields, PACKET_FIELDS)
            return "eth\t\t\t\t\n"

        with patch("capture_analysis.find_tshark", return_value="tshark"):
            with patch("capture_analysis.read_fields", side_effect=read):
                self.assertEqual(analyze_upload(upload).total, 1)
        self.assertFalse(saved[0].parent.exists())


class DashboardTests(unittest.TestCase):
    def setUp(self):
        configure_login("dashboard-test-password")
        self.client = app.test_client()
        with self.client.session_transaction() as state:
            state["username"] = "student"
            state["form_token"] = "test-form-token"

    def post_capture(self, data, filename, csrf="test-form-token"):
        return self.client.post("/traffic", data={"capture": (BytesIO(data), filename), "csrf_token": csrf})

    def test_requires_login_from_localhost(self):
        self.assertEqual(app.test_client().get("/traffic").location, "/login")
        self.assertIn(b'Traffic analysis</a>', self.client.get("/dashboard").data)

    def test_rejects_remote_connections_and_unrecognized_hosts(self):
        cases = [
            {"environ_overrides": {"REMOTE_ADDR": "192.0.2.10"}, "headers": {"X-Forwarded-For": "127.0.0.1"}},
            {"headers": {"Host": "unrelated.example"}},
        ]
        for options in cases:
            with self.subTest(options=options):
                self.assertEqual(self.client.get("/traffic", **options).status_code, 404)
                self.assertEqual(self.client.post("/traffic", **options).status_code, 404)

    def test_lab_mode_disables_analysis(self):
        with patch.dict(app.config, {"TRAFFIC_ANALYSIS": False}):
            self.assertEqual(self.client.get("/traffic").status_code, 404)
            self.assertEqual(self.client.post("/traffic").status_code, 404)
            self.assertNotIn(b'Traffic analysis</a>', self.client.get("/dashboard").data)

    def test_rejects_upload_without_valid_form_token(self):
        self.assertEqual(self.post_capture(make_capture([]), "capture.pcap", csrf="wrong").status_code, 400)

    def test_enforces_file_and_request_size_limits(self):
        for size in (MAX_CAPTURE_SIZE + 1, MAX_CAPTURE_SIZE + 70 * 1024):
            with self.subTest(size=size):
                response = self.post_capture(b"\0" * size, "large.pcap")
                self.assertEqual(response.status_code, 413)
                self.assertIn(b"20 MiB or smaller", response.data)

    @unittest.skipUnless(find_tshark(), "TShark is required for PCAP and PCAPNG integration tests")
    def test_real_captures_show_counts_addresses_and_warnings_without_secrets(self):
        frames = sample_frames()
        for pcapng, extension in ((False, "pcap"), (True, "pcapng")):
            with self.subTest(extension=extension):
                filename = f"fixture-capture.{extension}"
                response = self.post_capture(make_capture(frames, pcapng), filename)
                self.assertEqual(response.status_code, 200)
                html = response.get_data(as_text=True)
                for metric, count in (("Total packets", 6), ("Insecure", 3), ("Encrypted protocols", 2), ("Other", 1)):
                    self.assertRegex(html, rf"<dt>{re.escape(metric)}</dt><dd>{count}</dd>")
                for protocol, count in (("HTTP", 1), ("FTP", 2), ("TLS", 1), ("SSH", 1)):
                    self.assertIn(f"<span>{protocol}</span><strong>{count}</strong>", html)
                for address in ("192.0.2.10", "192.0.2.20", "2001:db8::1", "2001:db8::2"):
                    self.assertIn(f"<td>{address}</td>", html)
                for message in ("Potential credential exposure", "1 HTTP packet(s)", "2 FTP packet(s)",
                                "Use HTTPS", "Use SFTP", "TLS Communication Detected",
                                "SSH Communication Detected", "1 TLS packet observed", "1 SSH packet observed"):
                    self.assertIn(message, html)
                self.assertIn(f"<strong>{filename}</strong>", html)
                self.assertNotIn("No Insecure HTTP or FTP Detected", html)
                for secret in ("fixture-user", "fixture-secret", "fixture-token", "fixture-cookie"):
                    self.assertNotIn(secret, html)

    @unittest.skipUnless(find_tshark(), "TShark is required for malformed capture integration tests")
    def test_empty_and_malformed_captures(self):
        empty = self.post_capture(make_capture([]), "empty.pcap")
        self.assertEqual(empty.status_code, 200)
        self.assertIn(b"<dt>Total packets</dt><dd>0</dd>", empty.data)
        self.assertIn(b"No Insecure HTTP or FTP Detected", empty.data)
        self.assertNotIn(b"TLS Communication Detected", empty.data)
        self.assertNotIn(b"SSH Communication Detected", empty.data)
        broken = self.post_capture(make_capture([]) + b"truncated-packet", "broken.pcap")
        self.assertEqual(broken.status_code, 400)
        self.assertIn(b"could not read this capture", broken.data)
        self.assertNotIn(b"broken.pcap", broken.data)

    @unittest.skipUnless(find_tshark(), "TShark is required for HTTP warning integration tests")
    def test_http_browsing_is_not_reported_as_a_login_submission(self):
        frames = [
            tcp_frame(8080, b"GET /login HTTP/1.1\r\nHost: lab.example\r\n\r\n", 45005),
        ]
        response = self.post_capture(make_capture(frames), "browsing.pcap")
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"Unencrypted HTTP", response.data)
        self.assertIn(b"No recognized plaintext login indicators", response.data)
        self.assertNotIn(b"Potential credential exposure", response.data)

    @unittest.skipUnless(find_tshark(), "TShark is required for encrypted findings integration tests")
    def test_encrypted_capture_shows_positive_findings_and_safe_filename(self):
        _, _, _, tls, ssh, _ = sample_frames()
        frames = [tls, tcp_frame(8443, tls[54:], 45006), ssh]
        response = self.post_capture(make_capture(frames), "private-folder/capture <demo>.pcap")
        self.assertEqual(response.status_code, 200)
        html = response.get_data(as_text=True)
        self.assertIn("<strong>capture &lt;demo&gt;.pcap</strong>", html)
        self.assertNotIn("private-folder", html)
        self.assertIn("No Insecure HTTP or FTP Detected", html)
        self.assertIn("No HTTP or FTP packets were identified in this capture.", html)
        self.assertIn("2 TLS packets observed. TLS protects application data through encryption.", html)
        self.assertIn("1 SSH packet observed. SSH protects authentication and communication through encryption.", html)
        self.assertIn("TLS and SSH include handshake packets.", html)
        self.assertIn("They do not establish whether someone was sniffing the network.", html)
