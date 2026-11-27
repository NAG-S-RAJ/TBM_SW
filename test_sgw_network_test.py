import contextlib
import hashlib
import io
import json
import shutil
import socket
import ssl
import subprocess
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
import sgw_integration
import run as launcher
import tbm_monitor
import server_com
import sgw_com


class DiagnosticTests(unittest.TestCase):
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
                self.assertIn("TCP connection established", messages)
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

    def test_integration_uses_sample_defaults_and_allows_overrides(self):
        args = diagnostic.parser().parse_args(sgw_integration.network_arguments([
            "--answer-ip", "192.168.4.35", "--dns-ttl", "60"
        ]))
        self.assertEqual(args.hostname, "certmanager.stage.nafta.fcagsdp.com")
        self.assertEqual(args.answer_ip, "192.168.4.35")
        self.assertEqual(args.dns_ttl, 60)
        self.assertTrue(args.sample_dns_flags)

    def test_integration_runs_with_monitor_stop_event(self):
        stop = threading.Event()
        monitor = SimpleNamespace(stop_event=stop, shutdown_threads=[], log=Mock())
        with patch.object(sgw_integration.sgw_network_test, "main", return_value=0) as network:
            worker = sgw_integration.start_network_service(monitor, [])
            worker.join(timeout=2)
        self.assertFalse(worker.is_alive())
        self.assertIs(network.call_args.kwargs["stop_event"], stop)
        self.assertEqual(monitor.shutdown_threads, [worker])
        self.assertFalse(stop.is_set())

    def test_integration_logs_reason_for_missing_root(self):
        monitor = SimpleNamespace(stop_event=threading.Event(), shutdown_threads=[], log=Mock())
        with patch.object(diagnostic.os, "name", "posix"), \
                patch.object(diagnostic.os, "geteuid", return_value=1000, create=True):
            worker = sgw_integration.start_network_service(monitor, [])
            worker.join(timeout=2)
        self.assertFalse(worker.is_alive())
        monitor.log.assert_called_once()
        self.assertIn("run as root (sudo)", monitor.log.call_args.args[1])
        self.assertFalse(monitor.stop_event.is_set())

    def test_monitor_stops_and_joins_background_service(self):
        stop = threading.Event()
        exited = threading.Event()
        worker = threading.Thread(target=lambda: (stop.wait(2), exited.set()))
        worker.start()
        monitor = SimpleNamespace(stop_event=stop, shutdown_threads=[worker], ws=None,
                                  log=Mock(), stop_capture=Mock())
        tbm_monitor.TbmMonitor._shutdown_connection(monitor)
        self.assertTrue(exited.is_set())
        monitor.stop_capture.assert_called_once()

    def test_master_forwards_ethernet_arguments(self):
        monitor = Mock()
        with patch.object(tbm_monitor, "TbmMonitor", return_value=monitor), \
                patch.object(server_com, "initialize") as initialize, \
                patch.object(sgw_integration, "start_network_service") as start:
            launcher.main(["--mode", "ethernet", "--sgw-network", "--dns-ttl", "300"])
        initialize.assert_called_once_with(monitor, simulate_transfer=False)
        start.assert_called_once_with(monitor, ["--dns-ttl", "300"])
        monitor.run.assert_called_once_with(server_com.connection_loop)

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