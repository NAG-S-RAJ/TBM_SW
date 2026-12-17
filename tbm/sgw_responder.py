"""TBM-owned SGW DNS and TCP test responder for an isolated lab."""

import os
import shutil
import socket
import ssl
import subprocess
import tempfile
import threading
from pathlib import Path

from dnslib import A, QTYPE, RCODE, RR
from dnslib.server import DNSLogger, DNSServer

from .output_paths import MANIFEST_DIR, ensure_output_dir, set_file_owner


HOSTNAME = "certmanager.stage.nafta.fcagsdp.com"
DNS_IP = "192.168.4.35"
ANSWER_IP = "10.187.104.92"
SGW_IP = "192.168.4.112"
DNS_TTL = 300
TCP_PORT = 5000


class SgwDNSResolver:
    """Answer the SGW's configured hostname with the captured DNS response fields."""

    def __init__(self, answer_ip, report, hostname=HOSTNAME, records=None, ttl=DNS_TTL):
        self.records = {hostname.lower().rstrip("."): answer_ip}
        self.records.update(records or {})
        self.ttl = ttl
        self.report = report

    def resolve(self, request, handler):
        response = request.reply(ra=1, aa=0)
        question = request.q
        name = str(question.qname).rstrip(".").lower()
        if name not in self.records or question.qclass != 1:
            response.header.rcode = RCODE.REFUSED
            self.report(f"DNS refused query for {name}")
        elif question.qtype == QTYPE.A:
            answer_ip = self.records[name]
            response.add_answer(RR(question.qname, QTYPE.A, rclass=1,
                                   ttl=self.ttl, rdata=A(answer_ip)))
            self.report(f"DNS reply: {name} -> {answer_ip} (TTL {self.ttl})")
        else:
            self.report(f"DNS query for {name}: type {question.qtype}, no answer")
        return response


class SgwResponder:
    """Own the TBM DNS, TCP/TLS, and optional ECU-mapping listeners."""

    def __init__(self, report, dns_ip=DNS_IP, answer_ip=ANSWER_IP, endpoint_ip=ANSWER_IP,
                 sgw_ip=SGW_IP, dns_port=53, tcp_port=TCP_PORT, hostname=HOSTNAME,
                 records=None, ttl=DNS_TTL, cert=None, key=None, client_ca=None,
                 listen_mapping=False, mapping_port=2100, interface="eth0", capture=None, probe=False,
                 receive_dir=None):
        self.report = report
        self.dns_ip = dns_ip
        self.answer_ip = answer_ip
        self.endpoint_ip = endpoint_ip
        self.sgw_ip = sgw_ip
        self.dns_port = dns_port
        self.tcp_port = tcp_port
        self.hostname = hostname
        self.records = records or {}
        self.ttl = ttl
        self.cert = cert
        self.key = key
        self.client_ca = client_ca
        self.listen_mapping = listen_mapping
        self.mapping_port = mapping_port
        self.interface = interface
        self.capture = Path(capture) if capture is not None else None
        self.probe = probe
        self.receive_dir = Path(receive_dir) if receive_dir is not None else MANIFEST_DIR
        self.files_received = 0  # Track received files for hw-manifest vs sw-manifest
        self.capture_process = None
        self.capture_worker = None
        self.probe_worker = None
        self.tls_context = None
        self.stop_event = threading.Event()
        self.dns_servers = []
        self.listener = None
        self.worker = None
        self.mapping_listener = None
        self.mapping_worker = None
        self.connections = set()
        self.handlers = set()
        self.lock = threading.Lock()

    def start(self):
        """Bind all listeners before reporting success; clean up on partial failure."""
        try:
            if bool(self.cert) != bool(self.key):
                raise ValueError("certificate and key must be provided together")
            if self.client_ca and not self.cert:
                raise ValueError("client CA requires a certificate and key")
            if self.cert:
                self.tls_context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
                self.tls_context.load_cert_chain(self.cert, self.key)
                if self.client_ca:
                    self.tls_context.load_verify_locations(cafile=self.client_ca)
                    self.tls_context.verify_mode = ssl.CERT_REQUIRED
                self.tls_context.set_alpn_protocols(["http/1.1"])

                def report_server_name(connection, name, context):
                    self.report(f"TLS server name (SNI): {name or 'none'}")

                self.tls_context.set_servername_callback(report_server_name)
            self.listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            self.listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            self.listener.bind((self.endpoint_ip, self.tcp_port))
            self.listener.listen(10)
            self.listener.settimeout(0.5)
            if self.listen_mapping:
                self.mapping_listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                self.mapping_listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                self.mapping_listener.bind((self.dns_ip, self.mapping_port))
                self.mapping_listener.listen(10)
                self.mapping_listener.settimeout(0.5)
            if self.capture is not None:
                if not shutil.which("tcpdump"):
                    raise OSError("tcpdump not found; install it before starting the SGW responder")
                capture_filter = f"arp or (host {self.sgw_ip} and (udp port 53 or udp port 13400 or tcp))"
                with self.capture.open("xb") as capture_file:
                    set_file_owner(capture_file)
                    self.capture_process = subprocess.Popen(
                        ["tcpdump", "-i", self.interface, "-nn", "-s", "0", "-U", "-w", "-", capture_filter],
                        stdout=capture_file,
                    )
                try:
                    result = self.capture_process.wait(timeout=0.2)
                except subprocess.TimeoutExpired:
                    pass
                else:
                    raise OSError(f"tcpdump exited during startup with code {result}")
            resolver = SgwDNSResolver(self.answer_ip, self.report, self.hostname, self.records, self.ttl)
            for use_tcp in (False, True):
                server = DNSServer(resolver, address=self.dns_ip, port=self.dns_port,
                                   tcp=use_tcp, logger=DNSLogger("error", prefix=False))
                try:
                    server.start_thread()
                except Exception:
                    server.server.server_close()
                    raise
                self.dns_servers.append(server)
            self.worker = threading.Thread(target=self._serve, args=(self.listener, self._observe),
                                           name="tbm-sgw-tcp", daemon=True)
            self.worker.start()
            if self.mapping_listener:
                self.mapping_worker = threading.Thread(target=self._serve,
                    args=(self.mapping_listener, self._observe_mapping), name="tbm-sgw-mapping", daemon=True)
                self.mapping_worker.start()
        except Exception:
            self.stop()
            raise
        self.report(f"DNS responder ready on {self.dns_ip}:{self.dns_port}: {self.hostname} -> {self.answer_ip}")
        if self.tls_context:
            self.report(f"TLS listener ready on {self.endpoint_ip}:{self.tcp_port}")
        else:
            self.report(f"TCP file receiver ready on {self.endpoint_ip}:{self.tcp_port}; "
                        f"saving to {self.receive_dir}")
        if self.mapping_listener:
            self.report(f"Mapping observation listener ready on {self.dns_ip}:{self.mapping_port}")
        if self.capture is not None:
            self.report(f"SGW network capture: {self.capture}")
            process = self.capture_process
            self.capture_worker = threading.Thread(target=self._watch_capture, args=(process,),
                                                   name="tbm-sgw-capture", daemon=True)
            self.capture_worker.start()
        if self.probe:
            self.probe_worker = threading.Thread(target=self._probe_ports, name="tbm-sgw-probe", daemon=True)
            self.probe_worker.start()

    def _watch_capture(self, process):
        result = process.wait()
        if not self.stop_event.is_set():
            self.report(f"ERROR SGW network capture stopped unexpectedly with code {result}")

    def _probe_ports(self):
        for target_port in (13400, 2100, 443):
            if self.stop_event.is_set():
                break
            self._probe_port(target_port)

    def _probe_port(self, target_port):
        try:
            with socket.create_connection((self.sgw_ip, target_port), timeout=3,
                                          source_address=(self.dns_ip, 0)):
                self.report(f"TCP probe {self.sgw_ip}:{target_port}: connected (protocol not tested)")
        except OSError as exc:
            self.report(f"TCP probe {self.sgw_ip}:{target_port}: failed: {exc}")

    def _serve(self, listener, handler):
        while not self.stop_event.is_set():
            try:
                connection, peer = listener.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            with self.lock:
                if self.stop_event.is_set():
                    connection.close()
                    break
                self.connections.add(connection)
                worker = threading.Thread(target=self._handle_connection,
                                          args=(handler, connection, peer), daemon=True)
                self.handlers.add(worker)
                worker.start()

    def _handle_connection(self, handler, connection, peer):
        try:
            handler(connection, peer)
        finally:
            with self.lock:
                self.handlers.discard(threading.current_thread())

    def _observe(self, connection, peer):
        active = connection
        try:
            with connection:
                if peer[0] != self.sgw_ip:
                    self.report(f"TCP observation rejected unexpected peer {peer[0]}")
                    return
                connection.settimeout(10)
                if self.tls_context:
                    active = self.tls_context.wrap_socket(connection, server_side=True,
                                                          do_handshake_on_connect=False)
                    with self.lock:
                        self.connections.discard(connection)
                        if self.stop_event.is_set():
                            active.close()
                            return
                        self.connections.add(active)
                    with active:
                        active.do_handshake()
                        self.report(f"TLS established from {peer[0]}:{peer[1]}: {active.version()}, "
                                    f"cipher={active.cipher()[0]}, ALPN={active.selected_alpn_protocol()}")
                        self._observe_http(active)
                    return
                self.report(f"TCP 3-way handshake complete with {peer[0]}:{peer[1]}; waiting for file")
                self._receive_file(connection)
        except (OSError, ValueError) as exc:
            if not self.stop_event.is_set():
                label = "TLS handshake or read failed" if self.tls_context else "ERROR TCP file reception failed"
                self.report(f"{label}: {exc}")
        finally:
            with self.lock:
                self.connections.discard(connection)
                self.connections.discard(active)

    def _receive_file(self, connection):
        connection.settimeout(1)
        temporary_path = None
        try:
            while not self.stop_event.is_set():
                try:
                    chunk = connection.recv(65536)
                except socket.timeout:
                    continue
                if not chunk:
                    if not self.stop_event.is_set():
                        self.report("TCP peer closed without sending file data")
                    return
                # Determine file name based on file count
                self.files_received += 1
                if self.files_received == 1:
                    file_name = "hw-manifest"
                else:
                    file_name = "sw-manifest"
                
                ensure_output_dir(self.receive_dir)
                with tempfile.NamedTemporaryFile(
                    mode="wb", prefix=f"{file_name}-", suffix=".part", dir=self.receive_dir, delete=False
                ) as output:
                    temporary_path = Path(output.name)
                    set_file_owner(output)
                    size = 0
                    while not self.stop_event.is_set():
                        output.write(chunk)
                        size += len(chunk)
                        while not self.stop_event.is_set():
                            try:
                                chunk = connection.recv(65536)
                                break
                            except socket.timeout:
                                continue
                        if not chunk:
                            break
                    if self.stop_event.is_set():
                        return
                final_path = temporary_path.with_stem(file_name).with_suffix(".bin")
                os.link(temporary_path, final_path)
                self.report(f"TCP file received [{file_name}]: {final_path} ({size} bytes); no acknowledgement sent")
                return
        finally:
            if temporary_path is not None:
                try:
                    temporary_path.unlink(missing_ok=True)
                except OSError as exc:
                    self.report(f"ERROR removing temporary TCP file {temporary_path}: {exc}")

    def _observe_http(self, connection):
        request = b""
        while b"\r\n\r\n" not in request and len(request) < 16384:
            chunk = connection.recv(min(4096, 16384 - len(request)))
            if not chunk:
                break
            request += chunk
        parts = request.split(b"\n", 1)[0].strip().split()
        if len(parts) == 3 and parts[2].startswith(b"HTTP/"):
            method = parts[0].decode("ascii", "replace")[:32]
            path = parts[1].split(b"?", 1)[0].decode("ascii", "replace")[:512]
            self.report(f"HTTP request received: method={method} path={path}; query and headers omitted")
            connection.sendall(b"HTTP/1.1 501 Not Implemented\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
        elif request:
            self.report(f"TLS application data received ({len(request)} bytes); not an HTTP/1 request line")
        else:
            self.report("TLS peer closed without sending application data")

    def _observe_mapping(self, connection, peer):
        try:
            with connection:
                if peer[0] != self.sgw_ip:
                    self.report(f"Mapping listener rejected unexpected peer {peer[0]}")
                    return
                self.report(f"Mapping TCP connection accepted from {peer[0]}:{peer[1]}")
                connection.settimeout(10)
                data = connection.recv(4096)
                self.report(f"Mapping peer sent {len(data)} bytes; no protocol response was sent")
        except OSError as exc:
            if not self.stop_event.is_set():
                self.report(f"Mapping read ended: {exc}")
        finally:
            with self.lock:
                self.connections.discard(connection)

    def stop(self):
        """Close active connections and stop DNS and TCP workers."""
        self.stop_event.set()
        if self.listener is not None:
            self.listener.close()
        if self.mapping_listener is not None:
            self.mapping_listener.close()
        with self.lock:
            connections = tuple(self.connections)
        for connection in connections:
            try:
                connection.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            connection.close()
        for server in reversed(self.dns_servers):
            server.stop()
            server.server.server_close()
        self.dns_servers.clear()
        if self.capture_process is not None:
            if self.capture_process.poll() is None:
                self.capture_process.terminate()
            try:
                self.capture_process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.capture_process.kill()
                self.capture_process.wait()
            self.capture_process = None
        if self.capture_worker is not None:
            self.capture_worker.join(timeout=2)
            self.capture_worker = None
        if self.probe_worker is not None:
            self.probe_worker.join(timeout=4)
            self.probe_worker = None
        if self.worker is not None:
            self.worker.join(timeout=2)
            self.worker = None
        if self.mapping_worker is not None:
            self.mapping_worker.join(timeout=2)
            self.mapping_worker = None
        with self.lock:
            handlers = tuple(self.handlers)
        for handler in handlers:
            handler.join(timeout=2)
            if handler.is_alive():
                self.report("ERROR SGW connection handler did not stop")
        
        # Auto-recover network services that were killed during setup
        self._restore_network_services()
    
    def _restore_network_services(self):
        """Restart network services that were stopped during network setup."""
        services_to_restore = ["systemd-resolved", "dnsmasq"]
        for service_name in services_to_restore:
            try:
                subprocess.run(["systemctl", "start", service_name], 
                             capture_output=True, text=True, timeout=5, check=False)
                self.report(f"Restored network service: {service_name}")
            except Exception as exc:
                self.report(f"WARNING: Could not restore {service_name}: {exc}")