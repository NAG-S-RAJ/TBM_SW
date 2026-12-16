"""Loopback tests for the TBM's DNS, TCP/TLS observation, DoIP, and campaign paths."""

import contextlib
import hashlib
import io
import json
import queue
import shutil
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

from dnslib import DNSRecord, RCODE
from dnslib.server import DNSLogger, DNSServer
from doipclient import DoIPClient
from doipclient.client import Parser
from doipclient.messages import VehicleIdentificationRequest, VehicleIdentificationResponse

import sgw_network_test as diagnostic
import run as launcher
from tbm import network_setup, output_paths, tbm_monitor, server_com, sgw_com, sgw_decoder, sgw_responder


class DiagnosticTests(unittest.TestCase):
    def test_network_setup_updates_profile_then_neighbor(self):
        commands = []
        current = {"method": "auto", "addresses": "", "mac": "", "live": False}

        def run(*command):
            commands.append(command)
            if command[:4] == ("nmcli", "--escape", "no", "-g"):
                field = command[4]
                return {"GENERAL.CONNECTION": "Wired connection 1", "ipv4.method": current["method"],
                        "ipv4.addresses": current["addresses"],
                        "802-3-ethernet.cloned-mac-address": current["mac"]}[field]
            if command[:3] == ("nmcli", "connection", "modify"):
                current.update(method="manual", addresses=network_setup.TBM_ADDRESS, mac=network_setup.TBM_MAC)
            elif command[:3] == ("nmcli", "connection", "up"):
                current["live"] = True
            elif command[:4] == ("ip", "-j", "link", "show"):
                return json.dumps([{"address": network_setup.TBM_MAC if current["live"] else "00:00:00:00:00:00"}])
            elif command[:5] == ("ip", "-j", "-4", "addr", "show"):
                return json.dumps([{"addr_info": [{"local": "192.168.4.35", "prefixlen": 24}]}])
            elif command[:4] == ("ip", "-j", "route", "get"):
                return json.dumps([{"dev": "eth0"}])
            return ""

        with patch.object(network_setup.os, "geteuid", return_value=0, create=True), \
                patch.object(network_setup, "_run", side_effect=run):
            network_setup.configure_network(Mock())
            modify = next(i for i, call in enumerate(commands) if call[:3] == ("nmcli", "connection", "modify"))
            activate = next(i for i, call in enumerate(commands) if call[:3] == ("nmcli", "connection", "up"))
            neighbor = next(i for i, call in enumerate(commands) if call[:3] == ("ip", "neigh", "replace"))
            self.assertLess(modify, activate)
            self.assertLess(activate, neighbor)
            self.assertIn("192.168.4.35/24", commands[modify])
            self.assertIn("ec:fa:03:00:cb:11", commands[neighbor])
            commands.clear()
            network_setup.configure_network(Mock())
            self.assertFalse(any(call[:3] in (("nmcli", "connection", "modify"), ("nmcli", "connection", "up"))
                                 for call in commands))
            self.assertTrue(any(call[:3] == ("ip", "neigh", "replace") for call in commands))

    def test_network_setup_refuses_other_active_profile(self):
        with patch.object(network_setup.os, "geteuid", return_value=0, create=True), \
                patch.object(network_setup, "_run", return_value="Other connection") as run:
            with self.assertRaisesRegex(RuntimeError, "refusing to replace"):
                network_setup.configure_network(Mock())
        self.assertEqual(run.call_count, 1)

    def test_network_setup_rejects_gateway_route(self):
        with patch.object(network_setup.os, "geteuid", return_value=0, create=True), \
                patch.object(network_setup, "_run", return_value="Wired connection 1") as run, \
                patch.object(network_setup, "_profile_value", side_effect=[
                    "manual", network_setup.TBM_ADDRESS, network_setup.TBM_MAC]), \
                patch.object(network_setup, "_live_configuration_matches", return_value=True), \
                patch.object(network_setup, "_ip_data", return_value={"dev": "eth0", "gateway": "192.168.4.1"}):
            with self.assertRaisesRegex(RuntimeError, "not directly routed"):
                network_setup.configure_network(Mock())
        self.assertFalse(any(call.args[:3] == ("ip", "neigh", "replace") for call in run.call_args_list))

    def test_network_setup_requires_sudo(self):
        with patch.object(network_setup.os, "geteuid", return_value=1000, create=True), \
                patch.object(network_setup, "_run") as run:
            with self.assertRaisesRegex(RuntimeError, "requires sudo"):
                network_setup.configure_network(Mock())
            run.assert_not_called()

    def test_launcher_skips_or_rejects_conflicting_network_setup(self):
        args = SimpleNamespace(skip_network_setup=True, local_ip="192.168.4.99", sgw_ip=None)
        with patch.object(network_setup, "is_raspberry_pi", return_value=True), \
                patch.object(network_setup, "configure_network") as configure:
            launcher.prepare_network(args)
            configure.assert_not_called()
            args.skip_network_setup = False
            with self.assertRaisesRegex(ValueError, "conflicts"):
                launcher.prepare_network(args)
            configure.assert_not_called()

    def test_network_setup_failure_stops_launcher(self):
        monitor = Mock()
        with patch.object(network_setup, "is_raspberry_pi", return_value=True), \
                patch.object(network_setup, "configure_network", side_effect=RuntimeError("profile missing")), \
                patch.object(tbm_monitor, "TbmMonitor", return_value=monitor) as create_monitor, \
                contextlib.redirect_stdout(io.StringIO()) as output:
            result = launcher.main(["--sgw-responder"])
        self.assertEqual(result, 1)
        self.assertIn("profile missing", output.getvalue())
        create_monitor.assert_not_called()

    def test_network_command_reports_subprocess_errors(self):
        error = subprocess.CalledProcessError(1, ["nmcli"], stderr="profile unavailable")
        with patch.object(network_setup.subprocess, "run", side_effect=error):
            with self.assertRaisesRegex(RuntimeError, "nmcli failed: profile unavailable"):
                network_setup._run("nmcli", "connection", "show")

    def test_monitor_identifies_tls_client_hello_header(self):
        payload = b"\x16\x03\x03\x00\x04\x01\x00\x00\x00"
        self.assertEqual(sgw_decoder.decode_application(payload, 48909, 443, "TCP"),
                         "TLS ClientHello (record header observed)")
        tcp_header = struct.pack("!HHIIHHHH", 48909, 443, 0, 0, 0x5018, 0, 0, 0)
        self.assertEqual(sgw_decoder.decode_transport(6, tcp_header + payload)[3],
                         "TLS ClientHello (record header observed)")
        self.assertEqual(sgw_decoder.decode_application(payload[:5], 48909, 443, "TCP"), "HTTPS")
        self.assertEqual(sgw_decoder.decode_application(payload, 48909, 443, "UDP"), "HTTPS")
        self.assertEqual(sgw_decoder.decode_application(b"\x16\x03\x03\x00\x04\x02", 443, 48909, "TCP"),
                         "HTTPS")

    def test_tbm_dns_responder_matches_sample_without_standalone(self):
        resolver = sgw_responder.SgwDNSResolver("10.187.104.92", Mock())
        query = DNSRecord.question(sgw_responder.HOSTNAME, "A")
        query.header.id = 0x9359
        with patch.dict(sys.modules, {"sgw_network_test": None}):
            response = DNSRecord.parse(resolver.resolve(query, None).pack())
        self.assertEqual(response.header.id, 0x9359)
        self.assertEqual(response.header.bitmap, 0x8180)
        self.assertEqual(str(response.rr[0].rdata), "10.187.104.92")
        self.assertEqual(response.rr[0].ttl, 300)

    def test_tbm_dns_responder_refuses_unconfigured_host(self):
        resolver = sgw_responder.SgwDNSResolver("10.187.104.92", Mock())
        response = resolver.resolve(DNSRecord.question("other.example", "A"), None)
        self.assertEqual(response.header.rcode, RCODE.REFUSED)
        self.assertEqual(response.rr, [])

    def test_tbm_dns_responder_supports_additional_records_and_ttl(self):
        resolver = sgw_responder.SgwDNSResolver(
            "10.187.104.92", Mock(), records={"testota.globalfota.fcagsdp.com": "10.189.126.7"}, ttl=60,
        )
        response = resolver.resolve(DNSRecord.question("testota.globalfota.fcagsdp.com", "A"), None)
        self.assertEqual(str(response.rr[0].rdata), "10.189.126.7")
        self.assertEqual(response.rr[0].ttl, 60)

    def test_tbm_responder_binds_default_tcp_port(self):
        responder = sgw_responder.SgwResponder(Mock(), endpoint_ip="127.0.0.1")
        with patch.object(sgw_responder.socket, "socket") as create_socket, \
                patch.object(sgw_responder, "DNSServer"), \
                patch.object(sgw_responder.threading, "Thread"):
            responder.start()
            try:
                create_socket.return_value.bind.assert_called_once_with(("127.0.0.1", 5000))
            finally:
                responder.stop()

    def test_tbm_responder_dns_and_tcp_over_loopback(self):
        reports = []
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        responder = sgw_responder.SgwResponder(
            reports.append, dns_ip="127.0.0.1", endpoint_ip="127.0.0.1",
            sgw_ip="127.0.0.1", dns_port=0, tcp_port=0, receive_dir=directory.name,
        )
        with patch.dict(sys.modules, {"sgw_network_test": None}):
            responder.start()
            try:
                dns_address = responder.dns_servers[0].server.server_address
                query = DNSRecord.question(sgw_responder.HOSTNAME, "A")
                query.header.id = 0x9359
                with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
                    client.settimeout(3)
                    client.sendto(query.pack(), dns_address)
                    packet, source = client.recvfrom(4096)
                response = DNSRecord.parse(packet)
                self.assertEqual(source, dns_address)
                self.assertEqual(response.header.id, 0x9359)
                self.assertEqual(response.header.bitmap, 0x8180)
                self.assertEqual(str(response.rr[0].rdata), "10.187.104.92")
                self.assertEqual(response.rr[0].ttl, 300)

                dns_tcp_address = responder.dns_servers[1].server.server_address
                with socket.create_connection(dns_tcp_address, timeout=3) as client:
                    payload = query.pack()
                    client.sendall(len(payload).to_bytes(2, "big") + payload)
                    with client.makefile("rb") as stream:
                        length = int.from_bytes(stream.read(2), "big")
                        tcp_response = DNSRecord.parse(stream.read(length))
                self.assertEqual(tcp_response.header.id, 0x9359)
                self.assertEqual(str(tcp_response.rr[0].rdata), "10.187.104.92")

                with socket.create_connection(responder.listener.getsockname(), timeout=3) as client:
                    client.settimeout(3)
                    client.sendall(b"firmware data")
                    client.shutdown(socket.SHUT_WR)
                    self.assertEqual(client.recv(1), b"")
                self.assertTrue(any("TCP 3-way handshake complete" in entry for entry in reports))
                self.assertTrue(any("TCP file received" in entry for entry in reports))
                files = list(Path(directory.name).glob("*.bin"))
                self.assertEqual(len(files), 1)
                self.assertEqual(files[0].read_bytes(), b"firmware data")
            finally:
                responder.stop()
        self.assertFalse(responder.dns_servers)
        self.assertEqual(responder.listener.fileno(), -1)

    def test_tbm_tcp_receiver_waits_and_preserves_binary_across_timeouts(self):
        reports = []
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        responder = sgw_responder.SgwResponder(
            reports.append, dns_ip="127.0.0.1", endpoint_ip="127.0.0.1",
            sgw_ip="127.0.0.1", dns_port=0, tcp_port=0, receive_dir=directory.name,
        )
        responder.start()
        try:
            with socket.create_connection(responder.listener.getsockname(), timeout=3) as client:
                client.sendall(b"\x00\xfffirst")
                client.settimeout(1.5)
                with self.assertRaises(socket.timeout):
                    client.recv(1)
                self.assertFalse(list(Path(directory.name).glob("*.bin")))
                client.sendall(b"\x00last")
                client.settimeout(3)
                client.shutdown(socket.SHUT_WR)
                self.assertEqual(client.recv(1), b"")
            files = list(Path(directory.name).glob("*.bin"))
            self.assertEqual(len(files), 1)
            self.assertEqual(files[0].read_bytes(), b"\x00\xfffirst\x00last")
            self.assertFalse(list(Path(directory.name).glob("*.part")))
            self.assertTrue(any("no acknowledgement sent" in entry for entry in reports))
        finally:
            responder.stop()

    def test_tbm_tcp_receiver_discards_incomplete_file_on_stop(self):
        writing = threading.Event()
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        responder = sgw_responder.SgwResponder(
            Mock(), dns_ip="127.0.0.1", endpoint_ip="127.0.0.1",
            sgw_ip="127.0.0.1", dns_port=0, tcp_port=0, receive_dir=directory.name,
        )
        original = sgw_responder.tempfile.NamedTemporaryFile

        def create_file(*args, **kwargs):
            output = original(*args, **kwargs)
            writing.set()
            return output

        with patch.object(sgw_responder.tempfile, "NamedTemporaryFile", side_effect=create_file):
            responder.start()
            try:
                with socket.create_connection(responder.listener.getsockname(), timeout=3) as client:
                    client.sendall(b"incomplete")
                    self.assertTrue(writing.wait(3))
                    responder.stop()
                self.assertEqual(list(Path(directory.name).iterdir()), [])
            finally:
                responder.stop()

    def test_tbm_tcp_receiver_handles_multiple_and_empty_connections(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        responder = sgw_responder.SgwResponder(
            Mock(), dns_ip="127.0.0.1", endpoint_ip="127.0.0.1",
            sgw_ip="127.0.0.1", dns_port=0, tcp_port=0, receive_dir=directory.name,
        )
        responder.start()
        try:
            for content in (b"first", b"second", b""):
                with socket.create_connection(responder.listener.getsockname(), timeout=3) as client:
                    client.settimeout(3)
                    if content:
                        client.sendall(content)
                    client.shutdown(socket.SHUT_WR)
                    self.assertEqual(client.recv(1), b"")
            files = list(Path(directory.name).glob("*.bin"))
            self.assertEqual(len(files), 2)
            self.assertEqual({file.read_bytes() for file in files}, {b"first", b"second"})
            self.assertFalse(list(Path(directory.name).glob("*.part")))
        finally:
            responder.stop()

    def test_tbm_tcp_receiver_reports_save_failure(self):
        reports = []
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        responder = sgw_responder.SgwResponder(
            reports.append, dns_ip="127.0.0.1", endpoint_ip="127.0.0.1",
            sgw_ip="127.0.0.1", dns_port=0, tcp_port=0, receive_dir=directory.name,
        )
        with patch.object(sgw_responder.os, "link", side_effect=OSError("save failed")):
            responder.start()
            try:
                with socket.create_connection(responder.listener.getsockname(), timeout=3) as client:
                    client.settimeout(3)
                    client.sendall(b"data")
                    client.shutdown(socket.SHUT_WR)
                    self.assertEqual(client.recv(1), b"")
                self.assertTrue(any("ERROR TCP file reception failed: save failed" in item for item in reports))
                self.assertEqual(list(Path(directory.name).iterdir()), [])
            finally:
                responder.stop()

    def test_tbm_responder_closes_listener_if_dns_bind_fails(self):
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as occupied:
            occupied.bind(("127.0.0.1", 0))
            responder = sgw_responder.SgwResponder(
                Mock(), dns_ip="127.0.0.1", endpoint_ip="127.0.0.1",
                dns_port=occupied.getsockname()[1], tcp_port=0,
            )
            with self.assertRaises(OSError):
                responder.start()
        self.assertEqual(responder.listener.fileno(), -1)
        self.assertFalse(responder.dns_servers)

    def test_tbm_responder_does_not_overwrite_existing_capture(self):
        with tempfile.TemporaryDirectory() as directory:
            capture = Path(directory) / "capture.pcap"
            capture.write_bytes(b"existing")
            responder = sgw_responder.SgwResponder(
                Mock(), dns_ip="127.0.0.1", endpoint_ip="127.0.0.1",
                dns_port=0, tcp_port=0, capture=capture,
            )
            with patch.object(sgw_responder.shutil, "which", return_value="tcpdump"), \
                    patch.object(sgw_responder.subprocess, "Popen") as launch, \
                    self.assertRaises(FileExistsError):
                responder.start()
            launch.assert_not_called()
            self.assertEqual(capture.read_bytes(), b"existing")
            self.assertEqual(responder.listener.fileno(), -1)

    def test_tbm_responder_manages_capture_process(self):
        done = threading.Event()
        process = Mock()
        process.poll.side_effect = lambda: 0 if done.is_set() else None
        process.terminate.side_effect = done.set

        def wait(timeout=None):
            if not done.wait(timeout):
                raise subprocess.TimeoutExpired("tcpdump", timeout)
            return 0

        process.wait.side_effect = wait
        with tempfile.TemporaryDirectory() as directory:
            capture = Path(directory) / "capture.pcap"
            responder = sgw_responder.SgwResponder(
                Mock(), dns_ip="127.0.0.1", endpoint_ip="127.0.0.1", sgw_ip="127.0.0.1",
                dns_port=0, tcp_port=0, interface="eth-test", capture=capture,
            )
            with patch.object(sgw_responder.shutil, "which", return_value="tcpdump"), \
                    patch.object(sgw_responder.subprocess, "Popen", return_value=process) as launch:
                responder.start()
                try:
                    command = launch.call_args.args[0]
                    self.assertEqual(command[0:3], ["tcpdump", "-i", "eth-test"])
                    self.assertIn("host 127.0.0.1", command[-1])
                    self.assertTrue(capture.exists())
                finally:
                    responder.stop()
            process.terminate.assert_called_once()
            self.assertIsNone(responder.capture_worker)

    def test_tbm_reports_unexpected_capture_exit(self):
        reports = []
        stopped = threading.Event()
        process = Mock()
        process.wait.return_value = 7
        responder = sgw_responder.SgwResponder(reports.append)
        responder._watch_capture(process)
        self.assertIn("ERROR SGW network capture stopped unexpectedly with code 7", reports)
        responder.stop_event = stopped
        stopped.set()
        reports.clear()
        responder._watch_capture(process)
        self.assertFalse(reports)

    def test_tbm_responder_runs_probes_only_when_requested(self):
        responder = sgw_responder.SgwResponder(
            Mock(), dns_ip="127.0.0.1", endpoint_ip="127.0.0.1", dns_port=0, tcp_port=0, probe=True,
        )
        with patch.object(responder, "_probe_port") as probe:
            responder.start()
            try:
                responder.probe_worker.join(timeout=3)
                self.assertEqual([call.args[0] for call in probe.call_args_list], [13400, 2100, 443])
            finally:
                responder.stop()

    def test_tbm_probe_binds_configured_source_address(self):
        reports = []
        responder = sgw_responder.SgwResponder(reports.append, dns_ip="192.168.4.35")
        with patch.object(sgw_responder.socket, "create_connection") as connection:
            responder._probe_port(13400)
        connection.assert_called_once_with(("192.168.4.112", 13400), timeout=3,
                                           source_address=("192.168.4.35", 0))
        self.assertIn("connected (protocol not tested)", reports[0])

    def test_tbm_responder_stop_closes_active_connection(self):
        connected = threading.Event()

        def report(message):
            if "TCP 3-way handshake complete" in message:
                connected.set()

        responder = sgw_responder.SgwResponder(
            report, dns_ip="127.0.0.1", endpoint_ip="127.0.0.1",
            sgw_ip="127.0.0.1", dns_port=0, tcp_port=0,
        )
        responder.start()
        try:
            with socket.create_connection(responder.listener.getsockname(), timeout=3) as client:
                client.settimeout(3)
                self.assertTrue(connected.wait(3))
                responder.stop()
                self.assertEqual(client.recv(1), b"")
        finally:
            responder.stop()

    def test_tbm_mapping_listener_observes_data(self):
        reports = []
        responder = sgw_responder.SgwResponder(
            reports.append, dns_ip="127.0.0.1", endpoint_ip="127.0.0.1", sgw_ip="127.0.0.1",
            dns_port=0, tcp_port=0, listen_mapping=True, mapping_port=0,
        )
        responder.start()
        try:
            with socket.create_connection(responder.mapping_listener.getsockname(), timeout=3) as client:
                client.settimeout(3)
                client.sendall(b"hello")
                self.assertEqual(client.recv(1), b"")
            self.assertTrue(any("Mapping peer sent 5 bytes" in entry for entry in reports))
        finally:
            responder.stop()

    @unittest.skipUnless(shutil.which("openssl"), "openssl is required for loopback TLS")
    def test_tbm_responder_accepts_tls_and_observes_http(self):
        with tempfile.TemporaryDirectory() as directory:
            subprocess.run(
                ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                 "-subj", "/CN=localhost", "-keyout", "key.pem", "-out", "cert.pem"],
                cwd=directory, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            )
            reports = []
            responder = sgw_responder.SgwResponder(
                reports.append, dns_ip="127.0.0.1", endpoint_ip="127.0.0.1", sgw_ip="127.0.0.1",
                dns_port=0, tcp_port=0, cert=str(Path(directory) / "cert.pem"),
                key=str(Path(directory) / "key.pem"),
            )
            responder.start()
            try:
                context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
                context.check_hostname = False
                context.verify_mode = ssl.CERT_NONE
                with socket.create_connection(responder.listener.getsockname(), timeout=3) as raw:
                    with context.wrap_socket(raw, server_hostname="localhost") as client:
                        client.sendall(b"GET /status?secret=value HTTP/1.1\r\nHost: localhost\r\n\r\n")
                        self.assertIn(b"501 Not Implemented", client.recv(4096))
                messages = "\n".join(reports)
                self.assertIn("TLS established", messages)
                self.assertIn("TLS server name (SNI): localhost", messages)
                self.assertIn("method=GET path=/status", messages)
                self.assertNotIn("secret=value", messages)
            finally:
                responder.stop()

    @unittest.skipUnless(shutil.which("openssl"), "openssl is required for loopback TLS")
    def test_tbm_responder_requires_client_certificate_when_configured(self):
        with tempfile.TemporaryDirectory() as directory:
            subprocess.run(
                ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                 "-subj", "/CN=localhost", "-keyout", "key.pem", "-out", "cert.pem"],
                cwd=directory, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            )
            cert = str(Path(directory) / "cert.pem")
            key = str(Path(directory) / "key.pem")
            responder = sgw_responder.SgwResponder(
                Mock(), dns_ip="127.0.0.1", endpoint_ip="127.0.0.1", sgw_ip="127.0.0.1",
                dns_port=0, tcp_port=0, cert=cert, key=key, client_ca=cert,
            )
            responder.start()
            try:
                self.assertEqual(responder.tls_context.verify_mode, ssl.CERT_REQUIRED)
                context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
                context.check_hostname = False
                context.verify_mode = ssl.CERT_NONE
                context.load_cert_chain(cert, key)
                with socket.create_connection(responder.listener.getsockname(), timeout=3) as raw:
                    with context.wrap_socket(raw, server_hostname="localhost") as client:
                        client.sendall(b"GET /status HTTP/1.1\r\nHost: localhost\r\n\r\n")
                        self.assertIn(b"501 Not Implemented", client.recv(4096))
                no_certificate = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
                no_certificate.check_hostname = False
                no_certificate.verify_mode = ssl.CERT_NONE
                with self.assertRaises((ssl.SSLError, OSError)):
                    with socket.create_connection(responder.listener.getsockname(), timeout=3) as raw:
                        with no_certificate.wrap_socket(raw, server_hostname="localhost") as client:
                            client.sendall(b"GET /status HTTP/1.1\r\nHost: localhost\r\n\r\n")
                            client.recv(4096)
            finally:
                responder.stop()

    def test_tbm_launcher_exposes_standalone_network_options(self):
        result = subprocess.run([sys.executable, "-B", str(Path(launcher.__file__)), "--help"],
                                text=True, capture_output=True, check=True)
        standalone_options = [option for action in diagnostic.parser()._actions
                              for option in action.option_strings if option.startswith("--")]
        for option in standalone_options:
            with self.subTest(option=option):
                self.assertIn(option, result.stdout)

    def test_sgw_diagnostic_runs_without_tbm_package(self):
        source = Path(diagnostic.__file__)
        with tempfile.TemporaryDirectory() as directory:
            script = Path(directory) / source.name
            shutil.copyfile(source, script)
            result = subprocess.run([sys.executable, "-I", str(script), "--help"],
                                    cwd=directory, text=True, capture_output=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("--hostname", result.stdout)

    def test_dns_name_validation(self):
        self.assertEqual(diagnostic.dns_name("Cert.Example.COM."), "cert.example.com")
        for name in ("", "bad/name", "-bad.example", "bad..example", "bad*.example"):
            with self.subTest(name=name), self.assertRaises(Exception):
                diagnostic.dns_name(name)

    def test_probe_connects_to_requested_port(self):
        listener = diagnostic.create_listener("127.0.0.1", 0)
        try:
            with patch.object(diagnostic, "log") as report:
                diagnostic.probe("127.0.0.1", "127.0.0.1", listener.getsockname()[1])
            report.assert_called_once()
            self.assertIn("connected (protocol not tested)", report.call_args.args[0])
        finally:
            listener.close()

    def test_tcp_only_detects_fragmented_client_hello(self):
        listener = diagnostic.create_listener("127.0.0.1", 0)
        stop = threading.Event()
        worker = threading.Thread(target=diagnostic.serve, args=(
            listener, lambda connection, peer: diagnostic.handle_tcp_observation(
                connection, peer, "127.0.0.1"), stop))
        worker.start()
        try:
            with patch.object(diagnostic, "log") as report:
                with socket.create_connection(listener.getsockname(), timeout=5) as client:
                    client.sendall(b"\x16\x03")
                    client.sendall(b"\x03\x00\x01\x01")
                    client.settimeout(5)
                    self.assertEqual(client.recv(1), b"")
                messages = "\n".join(call.args[0] for call in report.call_args_list)
                self.assertIn("TCP 3-way handshake complete", messages)
                self.assertIn("consistent with a TLS ClientHello", messages)
                self.assertIn("no TLS response was sent", messages)
        finally:
            stop.set()
            listener.close()
            worker.join(timeout=2)

    def test_tcp_only_detects_real_tls_client_hello(self):
        listener = diagnostic.create_listener("127.0.0.1", 0)
        stop = threading.Event()
        observed = threading.Event()
        worker = threading.Thread(target=diagnostic.serve, args=(
            listener, lambda connection, peer: diagnostic.handle_tcp_observation(
                connection, peer, "127.0.0.1"), stop))
        worker.start()
        try:
            incoming = ssl.MemoryBIO()
            outgoing = ssl.MemoryBIO()
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            tls_client = context.wrap_bio(incoming, outgoing, server_hostname="cert.example.com")
            with self.assertRaises(ssl.SSLWantReadError):
                tls_client.do_handshake()

            def record(message):
                if "consistent with a TLS ClientHello" in message:
                    observed.set()

            with patch.object(diagnostic, "log", side_effect=record):
                with socket.create_connection(listener.getsockname(), timeout=5) as client:
                    client.sendall(outgoing.read())
                    self.assertTrue(observed.wait(3))
        finally:
            stop.set()
            listener.close()
            worker.join(timeout=2)

    def test_tcp_only_rejects_tls_certificate_options(self):
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            diagnostic.main(["--hostname", "cert.example.com", "--tcp-only",
                             "--cert", "server.crt", "--key", "server.key"])

    def test_tcp_only_starts_with_integrated_dns_service(self):
        listener = diagnostic.create_listener("127.0.0.1", 0)
        listen_port = listener.getsockname()[1]
        stop = threading.Event()
        ready = threading.Event()
        observed = threading.Event()
        result = []

        def record(message):
            if "TCP-only listener ready" in message:
                ready.set()
            if "consistent with a TLS ClientHello" in message:
                observed.set()

        with tempfile.TemporaryDirectory() as directory:
            capture = Path(directory) / "capture.pcap"
            with patch.object(diagnostic.os, "name", "posix"), \
                    patch.object(diagnostic.os, "geteuid", return_value=0, create=True), \
                    patch.object(diagnostic.shutil, "which", return_value="available"), \
                    patch.object(diagnostic.subprocess, "Popen") as launch, \
                    patch("dnslib.server.DNSServer"), \
                    patch.object(diagnostic, "create_listener", return_value=listener) as create, \
                    patch.object(diagnostic, "log", side_effect=record):
                launch.return_value.poll.return_value = None
                arguments = ["--hostname", "cert.example.com", "--sample-dns-flags",
                             "--tcp-only", "--endpoint-ip", "127.0.0.1", "--sgw-ip", "127.0.0.1",
                             "--tls-port", str(listen_port), "--capture", str(capture)]
                worker = threading.Thread(target=lambda: result.append(diagnostic.main(arguments, stop)))
                worker.start()
                try:
                    self.assertTrue(ready.wait(3))
                    with socket.create_connection(("127.0.0.1", listen_port), timeout=3) as client:
                        client.sendall(b"\x16\x03\x03\x00\x01\x01")
                        self.assertTrue(observed.wait(3))
                finally:
                    stop.set()
                    worker.join(timeout=5)
                    listener.close()
                self.assertFalse(worker.is_alive())
                self.assertEqual(result, [0])
                create.assert_called_once_with("127.0.0.1", listen_port)

    def test_doip_check_against_loopback_gateway(self):
        listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        listener.settimeout(3)
        port = listener.getsockname()[1]
        udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        udp.bind(("127.0.0.1", port))
        udp.settimeout(3)
        received = []

        def gateway():
            with listener.accept()[0]:
                request, peer = udp.recvfrom(1024)
                received.append(Parser().read_message(request))
                identity = VehicleIdentificationResponse("TESTVIN1234567890", 0x1234,
                                                         b"\x01" * 6, b"\x02" * 6, 0)
                udp.sendto(DoIPClient._pack_doip(2, 0x0004, identity.pack()), peer)

        worker = threading.Thread(target=gateway, daemon=True)
        worker.start()
        try:
            with patch.object(sgw_com, "DOIP_PORT", port):
                self.assertTrue(sgw_com.check_doip_connection("127.0.0.1"))
            worker.join(timeout=3)
            self.assertFalse(worker.is_alive())
            self.assertIsInstance(received[0], VehicleIdentificationRequest)
        finally:
            listener.close()
            udp.close()
            worker.join(timeout=3)

    def test_doip_check_rejects_unexpected_response_source(self):
        response = SimpleNamespace(logical_address=0x1234, vin="TESTVIN1234567890")
        with patch.object(sgw_com.socket, "create_connection") as connection, \
            patch.object(sgw_com.socket, "socket"), \
            patch.object(DoIPClient, "await_vehicle_announcement",
                     return_value=(("192.168.4.99", 13400), response)):
            self.assertFalse(sgw_com.check_doip_connection("192.168.4.112"))
        connection.assert_called_once_with(("192.168.4.112", 13400), timeout=3)

    def test_doip_check_fails_if_tcp_times_out(self):
        response = SimpleNamespace(logical_address=0x1234, vin="TESTVIN1234567890")
        with patch.object(sgw_com.socket, "create_connection", side_effect=TimeoutError("timed out")), \
                patch.object(sgw_com.socket, "socket"), \
                patch.object(DoIPClient, "await_vehicle_announcement",
                             return_value=(("192.168.4.112", 13400), response)):
            self.assertFalse(sgw_com.check_doip_connection("192.168.4.112"))

    def test_doip_check_fails_if_identification_times_out(self):
        with patch.object(sgw_com.socket, "create_connection"), \
                patch.object(sgw_com.socket, "socket") as udp, \
                patch.object(DoIPClient, "await_vehicle_announcement", side_effect=TimeoutError("timed out")):
            self.assertFalse(sgw_com.check_doip_connection("192.168.4.112"))
        udp.return_value.__exit__.assert_called_once()

    def test_master_runs_doip_check_without_starting_tbm(self):
        with patch.object(sgw_com, "check_doip_connection", return_value=True) as check, \
                patch.object(tbm_monitor, "TbmMonitor") as monitor:
            self.assertEqual(launcher.main(["--mode", "doip-check", "--doip-ip", "192.168.4.112"]), 0)
        check.assert_called_once_with("192.168.4.112")
        monitor.assert_not_called()

    def test_existing_capture_is_not_overwritten(self):
        with tempfile.TemporaryDirectory() as directory:
            capture = Path(directory) / "capture.pcap"
            capture.write_bytes(b"existing")
            with patch.object(diagnostic.os, "name", "posix"), \
                    patch.object(diagnostic.os, "geteuid", return_value=0, create=True), \
                    patch.object(diagnostic.shutil, "which", return_value="available"), \
                    patch.object(diagnostic.subprocess, "Popen") as launch, \
                    contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
                diagnostic.main(["--hostname", "cert.example.com", "--capture", str(capture)])
            launch.assert_not_called()
            self.assertEqual(capture.read_bytes(), b"existing")

    def test_dns_uses_exact_host_record(self):
        with tempfile.TemporaryDirectory() as directory:
            capture = Path(directory) / "capture.pcap"
            with patch.object(diagnostic.os, "name", "posix"), \
                    patch.object(diagnostic.os, "geteuid", return_value=0, create=True), \
                    patch.object(diagnostic.shutil, "which", return_value="available"), \
                    patch.object(diagnostic.subprocess, "Popen") as launch, \
                    patch.object(diagnostic.threading, "Event") as event, \
                    patch.object(diagnostic, "log"):
                launch.return_value.poll.return_value = None
                event.return_value.wait.side_effect = [False, True]
                result = diagnostic.main(["--hostname", "cert.example.com", "--capture", str(capture)])
            self.assertEqual(result, 0)
            dns_command = launch.call_args_list[1].args[0]
            self.assertIn("--host-record=cert.example.com,192.168.4.35", dns_command)

    def test_dns_answer_ip_is_configurable(self):
        args = diagnostic.parser().parse_args([
            "--hostname", "testota.globalfota.fcagsdp.com", "--answer-ip", "10.189.126.7"
        ])
        self.assertEqual(args.answer_ip, "10.189.126.7")
        self.assertEqual(args.local_ip, "192.168.4.35")

    def test_sample_dns_response_over_udp(self):
        resolver = diagnostic.SampleDNSResolver({"testota.globalfota.fcagsdp.com": "10.189.126.7"}, 60)
        server = DNSServer(resolver, address="127.0.0.1", port=0,
                           logger=DNSLogger("error", prefix=False))
        server.start_thread()
        try:
            query = DNSRecord.question("testota.globalfota.fcagsdp.com", "A")
            query.header.id = 0x9f2b
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
                client.bind(("127.0.0.1", 0))
                client.settimeout(3)
                client.sendto(query.pack(), server.server.server_address)
                packet, source = client.recvfrom(4096)
            response = DNSRecord.parse(packet)
            self.assertEqual(source, server.server.server_address)
            self.assertEqual(response.header.id, 0x9f2b)
            self.assertEqual(response.header.bitmap, 0x8180)
            self.assertEqual(response.header.rcode, RCODE.NOERROR)
            self.assertEqual(str(response.rr[0].rdata), "10.189.126.7")
            self.assertEqual(response.rr[0].ttl, 60)
        finally:
            server.stop()
            server.server.server_close()

    def test_sample_dns_refuses_other_hostnames(self):
        resolver = diagnostic.SampleDNSResolver({"testota.globalfota.fcagsdp.com": "10.189.126.7"}, 0)
        response = resolver.resolve(DNSRecord.question("other.example", "A"), None)
        self.assertEqual(response.header.rcode, RCODE.REFUSED)
        self.assertEqual(response.rr, [])

    def test_sample_dns_distinct_answers(self):
        resolver = diagnostic.SampleDNSResolver({
            "certmanager.stage.nafta.fcagsdp.com": "192.168.4.35",
            "testota.globalfota.fcagsdp.com": "10.189.126.7",
        }, 0)
        for hostname, address in resolver.records.items():
            response = resolver.resolve(DNSRecord.question(hostname, "A"), None)
            self.assertEqual(str(response.rr[0].rdata), address)

    def test_certmanager_reply_matches_reference_fields(self):
        hostname = "certmanager.stage.nafta.fcagsdp.com"
        resolver = diagnostic.SampleDNSResolver({hostname: "10.187.104.92"}, 300)
        query = DNSRecord.question(hostname, "A")
        query.header.id = 0x9359
        response = DNSRecord.parse(resolver.resolve(query, None).pack())
        self.assertEqual(response.header.id, 0x9359)
        self.assertEqual(response.header.bitmap, 0x8180)
        self.assertEqual(str(response.rr[0].rdata), "10.187.104.92")
        self.assertEqual(response.rr[0].ttl, 300)

    def test_network_failure_does_not_stop_tbm(self):
        stop = threading.Event()
        with tempfile.TemporaryDirectory() as directory:
            capture = Path(directory) / "capture.pcap"
            with patch.object(diagnostic.os, "name", "posix"), \
                    patch.object(diagnostic.os, "geteuid", return_value=0, create=True), \
                    patch.object(diagnostic.shutil, "which", return_value="available"), \
                    patch.object(diagnostic.subprocess, "Popen") as launch, \
                    patch("dnslib.server.DNSServer", side_effect=OSError("port unavailable")), \
                    patch.object(diagnostic, "log"):
                launch.return_value.poll.return_value = None
                result = diagnostic.main(["--hostname", "cert.example.com", "--sample-dns-flags",
                                          "--capture", str(capture)], stop_event=stop)
            self.assertEqual(result, 1)
            self.assertFalse(stop.is_set())
            launch.return_value.terminate.assert_called_once()

    def test_monitor_stops_connection_and_capture(self):
        stop = threading.Event()
        websocket = Mock()
        stop_responder = Mock()
        monitor = SimpleNamespace(stop_event=stop, ws=websocket,
                                  log=Mock(), stop_capture=Mock(), shutdown_callbacks=[stop_responder])
        tbm_monitor.TbmMonitor._shutdown_connection(monitor)
        self.assertTrue(stop.is_set())
        stop_responder.assert_called_once()
        websocket.close.assert_called_once()
        monitor.stop_capture.assert_called_once()

    def test_monitor_window_filters_recent_activity_and_updates_status(self):
        try:
            import tkinter as tk
        except ImportError as error:
            self.skipTest(f"Tk unavailable: {error}")
        try:
            root = tk.Tk()
        except tk.TclError as error:
            self.skipTest(f"Tk display unavailable: {error}")
        root.withdraw()
        monitor = SimpleNamespace(
            name="TBM", vin="TESTVIN", stop_event=threading.Event(),
            view_queue=queue.Queue(), capture_processes=[], server_connected=False,
            approved=False, sgw_packets=0, started_at=tbm_monitor.datetime.datetime.now(),
        )
        monitor.view_queue.put(("TBM", "first\ncontinued"))
        monitor.view_queue.put(("SGW", "hello gateway"))
        monitor.view_queue.put(("TBM", "third event"))
        failures = []
        mainloop = root.mainloop

        def find(name, parent=root):
            for child in parent.winfo_children():
                if child.winfo_name() == name:
                    return child
                found = find(name, child)
                if found is not None:
                    return found
            return None

        def schedule(delay, action):
            def guarded():
                try:
                    action()
                except Exception as error:
                    failures.append(error)
                    root.quit()
            root.after(delay, guarded)

        def check_initial():
            self.assertIn("first\ncontinued", find("log_view").get("1.0", "end"))
            self.assertIn("hello gateway", find("log_view").get("1.0", "end"))
            metric_0 = find("metric_0")
            self.assertIsNotNone(metric_0, "metric_0 (server state) not found")
            self.assertIn("Disconnected", metric_0.cget("text"))
            monitor.approved = True
            monitor.server_connected = True
            monitor.sgw_packets = 42
            monitor.capture_processes = [Mock(poll=Mock(return_value=None))]

        def check_updated():
            self.assertIn("Approved", find("metric_0").cget("text"))
            self.assertIn("Running", find("metric_1").cget("text"))
            self.assertIn("42", find("metric_2").cget("text"))
            find("search").insert(0, "gateway")

        def check_search_filtered():
            displayed = find("log_view").get("1.0", "end")
            self.assertIn("hello gateway", displayed)
            self.assertNotIn("first", displayed)
            self.assertNotIn("third", displayed)
            find("search").delete(0, "end")

        def check_search_cleared():
            displayed = find("log_view").get("1.0", "end")
            self.assertIn("hello gateway", displayed)
            self.assertIn("third event", displayed)
            root.quit()

        def run_steps():
            schedule(100, check_initial)
            schedule(350, check_updated)
            schedule(600, check_search_filtered)
            schedule(850, check_search_cleared)
            schedule(3000, lambda: (failures.append(AssertionError("monitor test timed out")), root.quit()))
            mainloop()

        try:
            with patch.object(tk, "Tk", return_value=root), \
                    patch.object(root, "mainloop", side_effect=run_steps), \
                    patch.object(tbm_monitor, "WINDOW_MAX_LINES", 10):
                tbm_monitor.TbmMonitor._run_window(monitor, threading.Event())
        finally:
            root.destroy()
        if failures:
            raise failures[0]

    def test_default_output_directories_are_siblings_of_tbm(self):
        self.assertEqual(output_paths.LOG_DIR, output_paths.TBM_DIR.parent / "Logs")
        self.assertEqual(output_paths.MANIFEST_DIR, output_paths.TBM_DIR.parent / "Manifest")
        self.assertEqual(launcher.LOG_DIR, output_paths.LOG_DIR)
        self.assertEqual(launcher.MANIFEST_DIR, output_paths.MANIFEST_DIR)
        self.assertEqual(tbm_monitor.LOG_DIR, output_paths.LOG_DIR)

    def test_monitor_saves_log_and_capture_in_log_directory(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / "capture.pcap"
            source.write_bytes(b"capture data")
            monitor = object.__new__(tbm_monitor.TbmMonitor)
            monitor.name = "TBM"
            monitor.vin = "VIN"
            monitor.started_at = tbm_monitor.datetime.datetime.now()
            monitor.capture_file = str(source)
            monitor.server_http_url = None
            monitor.lock = threading.Lock()
            monitor.lines = ["example log"]
            monitor.log = Mock()
            with patch.object(tbm_monitor, "LOG_DIR", root / "Logs"), \
                    patch.object(tbm_monitor, "IS_WINDOWS", False), \
                    patch.object(tbm_monitor.shutil, "which", return_value=None):
                saved = monitor.save_default()
            paths = [Path(path) for path in saved]
            self.assertEqual({path.suffix for path in paths}, {".pcap", ".log"})
            self.assertTrue(all(path.parent == root / "Logs" for path in paths))
            self.assertEqual(next(path for path in paths if path.suffix == ".pcap").read_bytes(), b"capture data")
            self.assertEqual(next(path for path in paths if path.suffix == ".log").read_text(), "example log\n")

    def test_monitor_saves_log_without_capture(self):
        with tempfile.TemporaryDirectory() as directory:
            monitor = object.__new__(tbm_monitor.TbmMonitor)
            monitor.name = "TBM"
            monitor.vin = ""
            monitor.started_at = tbm_monitor.datetime.datetime.now()
            monitor.capture_file = None
            monitor.lock = threading.Lock()
            monitor.lines = ["startup failed"]
            with patch.object(tbm_monitor, "LOG_DIR", Path(directory) / "Logs"):
                saved = monitor.save_default()
            self.assertEqual(len(saved), 1)
            self.assertEqual(Path(saved[0]).read_text(), "startup failed\n")

    def test_terminal_saves_automatically_on_stop(self):
        stop = threading.Event()
        stop.set()
        monitor = SimpleNamespace(log=Mock(), _shutdown_connection=Mock(), save_default=Mock(return_value=["saved.log"]))
        with patch.object(tbm_monitor.os, "_exit", side_effect=SystemExit) as exit_process, \
                patch("builtins.print"):
            with self.assertRaises(SystemExit):
                tbm_monitor.TbmMonitor._run_terminal(monitor, stop)
        monitor._shutdown_connection.assert_called_once()
        monitor.save_default.assert_called_once()
        exit_process.assert_called_once_with(0)

    def test_terminal_reports_save_error(self):
        stop = threading.Event()
        stop.set()
        monitor = SimpleNamespace(log=Mock(), _shutdown_connection=Mock(), capture_file="temporary.pcap",
                                  save_default=Mock(side_effect=OSError("disk full")))
        with patch.object(tbm_monitor.os, "_exit", side_effect=SystemExit) as exit_process:
            with self.assertRaises(SystemExit):
                tbm_monitor.TbmMonitor._run_terminal(monitor, stop)
        self.assertIn("disk full", monitor.log.call_args.args[1])
        exit_process.assert_called_once_with(1)

    def test_output_ownership_applies_only_to_new_files_and_directories(self):
        with tempfile.TemporaryDirectory() as directory:
            folder = Path(directory) / "Manifest"
            with patch.object(output_paths, "sudo_owner", return_value=(123, 456)), \
                    patch.object(output_paths.os, "chown", create=True) as chown, \
                    patch.object(output_paths.os, "fchown", create=True) as fchown:
                output_paths.ensure_output_dir(folder)
                output_paths.ensure_output_dir(folder)
                with tempfile.TemporaryFile() as output:
                    output_paths.set_file_owner(output)
                    fchown.assert_called_once_with(output.fileno(), 123, 456)
                chown.assert_called_once_with(folder, 123, 456)

    def test_master_starts_tbm_without_sgw_diagnostic(self):
        monitor = Mock()
        with patch.object(tbm_monitor, "TbmMonitor", return_value=monitor), \
                patch.object(server_com, "initialize") as initialize, \
                patch.dict(sys.modules, {"sgw_network_test": None}):
            launcher.main(["--mode", "ethernet"])
        initialize.assert_called_once_with(monitor, simulate_transfer=False)
        monitor.run.assert_called_once_with(server_com.connection_loop)

    def test_master_rejects_responder_options_without_enabling_it(self):
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as error:
            launcher.main(["--endpoint-ip", "10.187.104.92"])
        self.assertEqual(error.exception.code, 2)

    def test_master_starts_independent_tbm_responder(self):
        monitor = Mock()
        monitor.shutdown_callbacks = []
        responder = Mock()
        with patch.object(tbm_monitor, "TbmMonitor", return_value=monitor), \
                patch.object(server_com, "initialize"), \
                patch.object(launcher, "ensure_output_dir"), \
                patch.object(sgw_responder, "SgwResponder", return_value=responder) as create, \
                patch.dict(sys.modules, {"sgw_network_test": None}):
            result = launcher.main(["--sgw-network", "--tcp-only", "--endpoint-ip", "10.187.104.92"])
        self.assertEqual(result, 0)
        self.assertEqual(create.call_args.kwargs["endpoint_ip"], "10.187.104.92")
        self.assertEqual(create.call_args.kwargs["answer_ip"], "10.187.104.92")
        self.assertEqual(create.call_args.kwargs["tcp_port"], 5000)
        self.assertEqual(create.call_args.kwargs["receive_dir"], launcher.MANIFEST_DIR)
        self.assertEqual(create.call_args.kwargs["capture"].parent, launcher.LOG_DIR)
        responder.start.assert_called_once()
        self.assertEqual(monitor.shutdown_callbacks, [responder.stop])
        responder.stop.assert_called_once()
        monitor.run.assert_called_once_with(server_com.connection_loop)

    def test_master_passes_full_sgw_network_options(self):
        monitor = Mock()
        monitor.shutdown_callbacks = []
        responder = Mock()
        with patch.object(tbm_monitor, "TbmMonitor", return_value=monitor), \
                patch.object(server_com, "initialize"), \
                patch.object(sgw_responder, "SgwResponder", return_value=responder) as create, \
                patch.dict(sys.modules, {"sgw_network_test": None}):
            result = launcher.main([
                "--sgw-network", "--hostname", "cert.example.com", "--record", "ota.example.com=10.1.2.3",
                "--dns-ttl", "0", "--cert", "server.crt", "--key", "server.key", "--client-ca", "ca.crt",
                "--tls-port", "8443", "--listen-mapping", "--probe", "--interface", "eth1", "--capture", "lab.pcap",
            ])
        self.assertEqual(result, 0)
        options = create.call_args.kwargs
        self.assertEqual(options["hostname"], "cert.example.com")
        self.assertEqual(options["records"], {"ota.example.com": "10.1.2.3"})
        self.assertEqual(options["ttl"], 0)
        self.assertEqual((options["cert"], options["key"], options["client_ca"]),
                         ("server.crt", "server.key", "ca.crt"))
        self.assertEqual(options["tcp_port"], 8443)
        self.assertTrue(options["listen_mapping"])
        self.assertTrue(options["probe"])
        self.assertEqual((options["interface"], options["capture"]), ("eth1", "lab.pcap"))

    def test_master_runs_real_dns_and_tcp_responder_independently(self):
        monitor = Mock()
        monitor.shutdown_callbacks = []
        done = threading.Event()
        process = Mock()
        process.poll.side_effect = lambda: 0 if done.is_set() else None
        process.terminate.side_effect = done.set

        def wait(timeout=None):
            if not done.wait(timeout):
                raise subprocess.TimeoutExpired("tcpdump", timeout)
            return 0

        process.wait.side_effect = wait
        responder_type = sgw_responder.SgwResponder
        responders = []

        def create_responder(report, **options):
            options["tcp_port"] = 0
            responder = responder_type(report, dns_port=0, **options)
            responders.append(responder)
            return responder

        def exercise(connection_loop):
            responder = responders[0]
            query = DNSRecord.question(sgw_responder.HOSTNAME, "A")
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
                client.settimeout(3)
                client.sendto(query.pack(), responder.dns_servers[0].server.server_address)
                response = DNSRecord.parse(client.recvfrom(4096)[0])
            self.assertEqual(str(response.rr[0].rdata), "127.0.0.1")
            with socket.create_connection(responder.listener.getsockname(), timeout=3) as client:
                client.settimeout(3)
                client.sendall(b"\x16\x03\x03\x00\x01\x01")
                client.shutdown(socket.SHUT_WR)
                self.assertEqual(client.recv(1), b"")

        monitor.run.side_effect = exercise
        with tempfile.TemporaryDirectory() as directory:
            capture = str(Path(directory) / "capture.pcap")
            with patch.object(tbm_monitor, "TbmMonitor", return_value=monitor), \
                    patch.object(server_com, "initialize"), \
                    patch.object(launcher, "MANIFEST_DIR", Path(directory)), \
                    patch.object(sgw_responder, "SgwResponder", side_effect=create_responder), \
                    patch.object(sgw_responder.shutil, "which", return_value="tcpdump"), \
                    patch.object(sgw_responder.subprocess, "Popen", return_value=process), \
                    patch.dict(sys.modules, {"sgw_network_test": None}):
                result = launcher.main(["--sgw-network", "--local-ip", "127.0.0.1", "--answer-ip", "127.0.0.1",
                                        "--sgw-ip", "127.0.0.1", "--capture", capture])
        self.assertEqual(result, 0)
        self.assertEqual(responders[0].listener.fileno(), -1)
        process.terminate.assert_called_once()

    def test_master_rejects_conflicting_tls_and_tcp_only_options(self):
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as error:
            launcher.main(["--sgw-network", "--tcp-only", "--cert", "server.crt", "--key", "server.key"])
        self.assertEqual(error.exception.code, 2)

    def test_master_does_not_run_tbm_if_responder_fails(self):
        monitor = Mock()
        monitor.save_default.return_value = []
        responder = Mock()
        responder.start.side_effect = OSError("address unavailable")
        with patch.object(tbm_monitor, "TbmMonitor", return_value=monitor), \
                patch.object(server_com, "initialize"), \
                patch.object(launcher, "ensure_output_dir"), \
                patch.object(sgw_responder, "SgwResponder", return_value=responder):
            result = launcher.main(["--sgw-responder"])
        self.assertEqual(result, 1)
        monitor.run.assert_not_called()
        self.assertIn("address unavailable", monitor.log.call_args.args[1])

    def test_master_linux_mode_simulates_transfer(self):
        monitor = Mock()
        with patch.object(tbm_monitor, "TbmMonitor", return_value=monitor), \
                patch.object(server_com, "initialize") as initialize:
            launcher.main(["--mode", "linux"])
        initialize.assert_called_once_with(monitor, simulate_transfer=True)

    def test_device_identity_preserves_linux_vin(self):
        monitor = SimpleNamespace(vin="")
        with patch.object(server_com.os, "name", "posix"), \
                patch.object(server_com.os, "makedirs"), \
                patch.object(server_com.socket, "gethostname", return_value="FOTA-POC"), \
                patch.object(server_com, "get_device_id", return_value="0c9b5199d0294ce6ba2bc131bf6eeaf3"), \
                patch.object(server_com.urllib3, "disable_warnings"):
            server_com.initialize(monitor)
        self.assertEqual(monitor.vin, "VH_FOTAPOC_BF6EEAF3")

    def test_device_identity_preserves_windows_vin(self):
        monitor = SimpleNamespace(vin="")
        with patch.object(server_com.os, "name", "nt"), \
                patch.object(server_com.os, "makedirs"), \
                patch.object(server_com.socket, "gethostname", return_value="veh-pc"), \
                patch.object(server_com.subprocess, "check_output",
                             return_value="12345678-1234-1234-1234-12345678abcd\n"), \
                patch.object(server_com.urllib3, "disable_warnings"):
            server_com.initialize(monitor, simulate_transfer=True)
        self.assertEqual(monitor.vin, "VH_VEHPC_ABCD")

    def test_server_authentication_challenge_response(self):
        ws = Mock()
        with patch.object(server_com, "VIN", "VH_TEST"):
            server_com.on_message(ws, json.dumps({"type": "challenge", "challenge": "test"}))
        response = json.loads(ws.send.call_args.args[0])
        self.assertEqual(response["type"], "auth_response")
        self.assertEqual(response["vin"], "VH_TEST")
        self.assertEqual(response["response"], hashlib.sha256(
            ("test" + server_com.AUTH_SECRET).encode()).hexdigest())

    def test_sgw_transfer_posts_file_and_checks_confirmation(self):
        with tempfile.TemporaryDirectory() as directory:
            firmware = Path(directory) / "sgw.bin"
            firmware.write_bytes(b"firmware")
            response = Mock()
            response.json.return_value = {"status": "received", "filename": "sgw.bin"}

            def receive(url, files, timeout):
                self.assertEqual(url, sgw_com.SGW_UPLOAD_URL)
                self.assertEqual(files["file"][1].read(), b"firmware")
                self.assertEqual(timeout, sgw_com.FILE_TRANSFER_TIMEOUT)
                return response

            with patch.object(sgw_com, "check_sgw_connection", return_value=True), \
                    patch.object(sgw_com.requests, "post", side_effect=receive):
                result = sgw_com.transfer_firmware_to_sgw(firmware)
            self.assertEqual(result["status"], "received")
            response.raise_for_status.assert_called_once()

    def test_campaign_verifies_and_transfers_firmware(self):
        content = b"verified firmware"
        campaign = {
            "type": "campaign", "campaign_id": "campaign-1", "campaign_name": "Test",
            "target_ecu": "SGW", "sgw_firmware": "sgw.bin", "sgw_download_url": "https://example.test/sgw",
            "sgw_checksum": hashlib.sha256(content).hexdigest(), "sgw_target_version": "2.0",
        }
        ws = Mock()
        with tempfile.TemporaryDirectory() as directory:
            def download(worker_ws, url, path):
                Path(path).write_bytes(content)

            with patch.object(server_com, "DOWNLOAD_DIR", directory), \
                    patch.object(server_com, "VIN", "VH_TEST"), \
                    patch.object(server_com, "transfer_enabled", True), \
                    patch.object(server_com.campaign_control, "download", side_effect=download), \
                    patch.object(server_com, "transfer_firmware_to_sgw") as transfer, \
                    patch.object(server_com.time, "sleep"):
                server_com.on_message(ws, json.dumps(campaign), campaign_worker=True)
            transfer.assert_called_once_with(str(Path(directory) / "sgw.bin"), ws)
        messages = [json.loads(call.args[0]) for call in ws.send.call_args_list]
        self.assertEqual(messages[0]["type"], "campaign_ack")
        self.assertEqual(messages[-1]["type"], "completed")
        self.assertEqual(messages[-1]["sgw_version"], "2.0")

    def test_campaign_checksum_failure_does_not_transfer(self):
        campaign = {
            "type": "campaign", "campaign_id": "campaign-1", "campaign_name": "Test",
            "target_ecu": "SGW", "sgw_firmware": "sgw.bin", "sgw_download_url": "https://example.test/sgw",
            "sgw_checksum": "incorrect", "sgw_target_version": "2.0",
        }
        ws = Mock()
        with tempfile.TemporaryDirectory() as directory:
            def download(worker_ws, url, path):
                Path(path).write_bytes(b"firmware")

            with patch.object(server_com, "DOWNLOAD_DIR", directory), \
                    patch.object(server_com, "VIN", "VH_TEST"), \
                    patch.object(server_com.campaign_control, "download", side_effect=download), \
                    patch.object(server_com, "transfer_firmware_to_sgw") as transfer:
                server_com.on_message(ws, json.dumps(campaign), campaign_worker=True)
            transfer.assert_not_called()
        messages = [json.loads(call.args[0]) for call in ws.send.call_args_list]
        self.assertEqual(messages[-1]["type"], "checksum_failed")

    def test_campaign_transfer_failure_does_not_complete(self):
        content = b"verified firmware"
        campaign = {
            "type": "campaign", "campaign_id": "campaign-1", "campaign_name": "Test",
            "target_ecu": "SGW", "sgw_firmware": "sgw.bin", "sgw_download_url": "https://example.test/sgw",
            "sgw_checksum": hashlib.sha256(content).hexdigest(), "sgw_target_version": "2.0",
        }
        ws = Mock()
        with tempfile.TemporaryDirectory() as directory:
            def download(worker_ws, url, path):
                Path(path).write_bytes(content)

            with patch.object(server_com, "DOWNLOAD_DIR", directory), \
                    patch.object(server_com, "VIN", "VH_TEST"), \
                    patch.object(server_com, "transfer_enabled", True), \
                    patch.object(server_com.campaign_control, "download", side_effect=download), \
                    patch.object(server_com, "transfer_firmware_to_sgw", side_effect=ConnectionError("offline")):
                server_com.on_message(ws, json.dumps(campaign), campaign_worker=True)
        messages = [json.loads(call.args[0]) for call in ws.send.call_args_list]
        self.assertEqual(messages[-1]["type"], "transfer_failed")
        self.assertFalse(any(message["type"] == "completed" for message in messages))

    def test_campaign_simulation_skips_transfer(self):
        content = b"verified firmware"
        campaign = {
            "type": "campaign", "campaign_id": "campaign-1", "campaign_name": "Test",
            "target_ecu": "SGW", "sgw_firmware": "sgw.bin", "sgw_download_url": "https://example.test/sgw",
            "sgw_checksum": hashlib.sha256(content).hexdigest(), "sgw_target_version": "2.0",
        }
        ws = Mock()
        with tempfile.TemporaryDirectory() as directory:
            def download(worker_ws, url, path):
                Path(path).write_bytes(content)

            with patch.object(server_com, "DOWNLOAD_DIR", directory), \
                    patch.object(server_com, "VIN", "VH_TEST"), \
                    patch.object(server_com, "transfer_enabled", False), \
                    patch.object(server_com.campaign_control, "download", side_effect=download), \
                    patch.object(server_com, "transfer_firmware_to_sgw") as transfer, \
                    patch.object(server_com.time, "sleep"):
                server_com.on_message(ws, json.dumps(campaign), campaign_worker=True)
            transfer.assert_not_called()
        messages = [json.loads(call.args[0]) for call in ws.send.call_args_list]
        self.assertEqual(messages[-1]["type"], "completed")

    @unittest.skipUnless(shutil.which("openssl"), "openssl is required for loopback TLS")
    def test_tls_receives_fragmented_http_request(self):
        with tempfile.TemporaryDirectory() as directory:
            subprocess.run(
                ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                 "-subj", "/CN=localhost", "-keyout", "key.pem", "-out", "cert.pem"],
                cwd=directory, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            )
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.load_cert_chain(str(Path(directory) / "cert.pem"), str(Path(directory) / "key.pem"))
            listener = diagnostic.create_listener("127.0.0.1", 0)
            stop = threading.Event()
            worker = threading.Thread(target=diagnostic.serve, args=(
                listener, lambda connection, peer: diagnostic.handle_tls(
                    connection, context, peer, "127.0.0.1"), stop))
            worker.start()
            try:
                client_context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
                client_context.check_hostname = False
                client_context.verify_mode = ssl.CERT_NONE
                with patch.object(diagnostic, "log") as report:
                    with socket.create_connection(listener.getsockname(), timeout=5) as raw:
                        with client_context.wrap_socket(raw, server_hostname="localhost") as client:
                            client.sendall(b"GET /status?secret=value HTTP/1.1\r\n")
                            client.sendall(b"Host: localhost\r\n\r\n")
                            self.assertIn(b"501 Not Implemented", client.recv(4096))
                    messages = "\n".join(call.args[0] for call in report.call_args_list)
                    self.assertIn("TLS established", messages)
                    self.assertIn("method=GET path=/status", messages)
                    self.assertNotIn("secret=value", messages)
            finally:
                stop.set()
                listener.close()
                worker.join(timeout=2)


if __name__ == "__main__":
    unittest.main()