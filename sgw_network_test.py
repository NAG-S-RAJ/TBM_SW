"""Isolated-lab DNS, TCP and TLS observation tool for an SGW."""

import argparse
import ipaddress
import os
import shutil
import socket
import ssl
import subprocess
import threading
import time
from pathlib import Path


def log(message):
    print(f"[{time.strftime('%H:%M:%S')}] {message}", flush=True)


def ipv4(value):
    try:
        return str(ipaddress.IPv4Address(value))
    except ipaddress.AddressValueError as exc:
        raise argparse.ArgumentTypeError(str(exc)) from exc


def port(value):
    try:
        number = int(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("port must be an integer") from exc
    if not 1 <= number <= 65535:
        raise argparse.ArgumentTypeError("port must be between 1 and 65535")
    return number


def dns_name(value):
    name = value.rstrip(".").lower()
    labels = name.split(".")
    if len(name) > 253 or any(
        not label or len(label) > 63 or label[0] == "-" or label[-1] == "-"
        or any(not (character.isascii() and (character.isalnum() or character == "-"))
               for character in label)
        for label in labels
    ):
        raise argparse.ArgumentTypeError("hostname must be a valid ASCII DNS name")
    return name


def dns_ttl(value):
    try:
        number = int(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("DNS TTL must be an integer") from exc
    if not 0 <= number <= 4294967295:
        raise argparse.ArgumentTypeError("DNS TTL must be between 0 and 4294967295")
    return number


def dns_record(value):
    hostname, separator, address = value.partition("=")
    if not separator:
        raise argparse.ArgumentTypeError("DNS record must be HOSTNAME=IP")
    return dns_name(hostname), ipv4(address)


class SampleDNSResolver:
    """Answer configured A records with the non-authoritative flags used by the sample capture."""

    def __init__(self, records, ttl):
        self.records = records
        self.ttl = ttl

    def resolve(self, request, handler):
        from dnslib import A, QTYPE, RCODE, RR

        response = request.reply(ra=1, aa=0)  # Match the sample's recursion-available, non-authoritative flags.
        question = request.q
        name = str(question.qname).rstrip(".").lower()
        if name not in self.records or question.qclass != 1:
            response.header.rcode = RCODE.REFUSED
            log(f"DNS refused query for {name}")
        elif question.qtype == QTYPE.A:
            answer_ip = self.records[name]
            response.add_answer(RR(question.qname, QTYPE.A, rclass=1,
                                   ttl=self.ttl, rdata=A(answer_ip)))
            log(f"DNS reply: {name} -> {answer_ip} (TTL {self.ttl})")
        else:
            log(f"DNS query for {name}: type {question.qtype}, no answer")
        return response


def create_listener(address, listen_port):
    """Bind a reusable IPv4 TCP listener; the OS network stack owns TCP handshakes."""
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        listener.bind((address, listen_port))
        listener.listen(10)
        listener.settimeout(0.5)
        return listener
    except Exception:
        listener.close()
        raise


def handle_tcp_observation(connection, peer, expected_ip):
    with connection:
        if peer[0] != expected_ip:
            log(f"TCP observation rejected unexpected peer {peer[0]}")
            return
        # accept() returns only after the OS completes the TCP handshake and sends SYN-ACK.
        log(f"TCP 3-way handshake complete with {peer[0]}:{peer[1]}; "
            "kernel sent SYN-ACK; TLS is not enabled")
        connection.settimeout(10)
        try:
            data = b""
            while len(data) < 6:
                chunk = connection.recv(6 - len(data))
                if not chunk:
                    break
                data += chunk
            if len(data) >= 6 and data[0] == 0x16 and data[5] == 0x01:
                log("Received data consistent with a TLS ClientHello; no TLS response was sent")
            elif data:
                log(f"TCP application data received ({len(data)} bytes inspected); no response was sent")
            else:
                log("TCP peer closed without sending application data")
        except OSError as exc:
            log(f"TCP observation ended: {exc}")


def handle_tls(connection, context, peer, expected_ip):
    if peer[0] != expected_ip:
        log(f"TLS rejected unexpected peer {peer[0]}")
        connection.close()
        return
    try:
        connection.settimeout(10)
        with context.wrap_socket(connection, server_side=True) as secure:
            log(f"TLS established from {peer[0]}:{peer[1]}: {secure.version()}, "
                f"cipher={secure.cipher()[0]}, ALPN={secure.selected_alpn_protocol()}")
            request = b""
            while b"\r\n\r\n" not in request and len(request) < 16384:
                chunk = secure.recv(min(4096, 16384 - len(request)))
                if not chunk:
                    break
                request += chunk
            line = request.split(b"\n", 1)[0].strip()
            parts = line.split()
            if len(parts) == 3 and parts[2].startswith(b"HTTP/"):
                method = parts[0].decode("ascii", "replace")[:32]
                path = parts[1].split(b"?", 1)[0].decode("ascii", "replace")[:512]
                log(f"HTTP request received: method={method} path={path}; query and headers omitted")
                secure.sendall(b"HTTP/1.1 501 Not Implemented\r\nContent-Length: 0\r\n"
                               b"Connection: close\r\n\r\n")
            elif request:
                log(f"TLS application data received ({len(request)} bytes); not an HTTP/1 request line")
            else:
                log("TLS peer closed without sending application data")
    except (OSError, ssl.SSLError) as exc:
        log(f"TLS handshake or read failed from {peer[0]}:{peer[1]}: {exc}")
    finally:
        connection.close()


def handle_mapping(connection, peer, expected_ip):
    with connection:
        if peer[0] != expected_ip:
            log(f"Mapping listener rejected unexpected peer {peer[0]}")
            return
        log(f"Mapping TCP connection accepted from {peer[0]}:{peer[1]}")
        connection.settimeout(10)
        try:
            data = connection.recv(4096)
            log(f"Mapping peer sent {len(data)} bytes; no protocol response was sent")
        except OSError as exc:
            log(f"Mapping read ended: {exc}")


def serve(listener, handler, stop):
    while not stop.is_set():
        try:
            connection, peer = listener.accept()
        except socket.timeout:
            continue
        except OSError:
            break
        threading.Thread(target=handler, args=(connection, peer), daemon=True).start()


def probe(address, source, target_port):
    try:
        with socket.create_connection((address, target_port), timeout=3,
                                      source_address=(source, 0)):
            log(f"TCP probe {address}:{target_port}: connected (protocol not tested)")
    except OSError as exc:
        log(f"TCP probe {address}:{target_port}: failed: {exc}")


class NetworkArgumentParser(argparse.ArgumentParser):
    def __init__(self, *args, raise_errors=False, **kwargs):
        super().__init__(*args, **kwargs)
        self.raise_errors = raise_errors

    def error(self, message):
        if self.raise_errors:
            raise RuntimeError(message)
        super().error(message)


def parser(raise_errors=False):
    command = NetworkArgumentParser(
        description="Observe SGW DNS, TCP and TLS on an isolated test network.",
        epilog="DoIP routing activation, ECU mapping and the FMA API are not implemented.",
        raise_errors=raise_errors,
    )
    command.add_argument("--hostname", required=True, type=dns_name,
                         help="exact SGW DNS hostname to answer")
    command.add_argument("--interface", default="eth0")
    command.add_argument("--local-ip", type=ipv4, default="192.168.4.35")
    command.add_argument("--answer-ip", type=ipv4,
                         help="IPv4 address returned in DNS answers (default: local IP)")
    command.add_argument("--record", type=dns_record, action="append", default=[],
                         help="additional DNS record as HOSTNAME=IP; can be repeated")
    command.add_argument("--sample-dns-flags", action="store_true",
                         help="use a non-authoritative DNS reply like the supplied sample")
    command.add_argument("--dns-ttl", type=dns_ttl, default=0,
                         help="DNS answer TTL in seconds for --sample-dns-flags (default: 0)")
    command.add_argument("--sgw-ip", type=ipv4, default="192.168.4.112")
    command.add_argument("--capture", default="sgw-network-test.pcap")
    command.add_argument("--cert", help="PEM server certificate including any required chain")
    command.add_argument("--key", help="PEM server private key")
    command.add_argument("--client-ca", help="PEM CA bundle; require and verify a client certificate")
    command.add_argument("--tls-port", type=port, default=443)
    command.add_argument("--endpoint-ip", type=ipv4,
                         help="local address for TCP or TLS listener (default: local IP)")
    command.add_argument("--tcp-only", action="store_true",
                         help="observe TCP and TLS ClientHello without completing TLS")
    command.add_argument("--listen-mapping", action="store_true",
                         help="accept incoming TCP on port 2100 without implementing the protocol")
    command.add_argument("--probe", action="store_true",
                         help="actively connect to SGW TCP ports 13400, 2100 and 443")
    return command


def main(argv=None, stop_event=None):
    """Run DNS, optional listeners, and packet capture until interrupted or stopped."""
    command = parser(raise_errors=stop_event is not None)
    args = command.parse_args(argv)
    answer_ip = args.answer_ip or args.local_ip
    records = {args.hostname: answer_ip}
    for hostname, address in args.record:
        if hostname in records:
            command.error(f"duplicate DNS hostname: {hostname}")
        records[hostname] = address
    if bool(args.cert) != bool(args.key):
        command.error("--cert and --key must be provided together")
    if args.client_ca and not args.cert:
        command.error("--client-ca requires --cert and --key")
    if args.tcp_only and args.cert:
        command.error("--tcp-only cannot be combined with --cert or --key")
    if os.name != "posix" or not hasattr(os, "geteuid"):
        command.error("this tool requires Linux with dnsmasq and tcpdump")
    if os.geteuid() != 0:
        command.error("run as root (sudo) to bind ports 53/443 and capture traffic")
    programs = ("tcpdump",) if args.sample_dns_flags else ("dnsmasq", "tcpdump")
    for program in programs:
        if not shutil.which(program):
            command.error(f"{program} not found; install it before running this tool")
    capture = Path(args.capture)
    if capture.exists():
        command.error(f"capture already exists: {capture}; choose a new --capture path")

    processes = []
    listeners = []
    dns_servers = []
    stop = stop_event if stop_event is not None else threading.Event()
    endpoint_ip = args.endpoint_ip or args.local_ip  # Bind the TCP listener to the address returned to the SGW.
    try:
        if args.tcp_only:
            # The endpoint IP must be assigned/routed to this host for the kernel listener to answer.
            listener = create_listener(endpoint_ip, args.tls_port)  # OS TCP stack sends SYN-ACK for this listening socket.
            listeners.append(listener)
            threading.Thread(target=serve, args=(listener, lambda connection, peer:
                             handle_tcp_observation(connection, peer, args.sgw_ip), stop),
                             daemon=True).start()
            log(f"TCP-only listener ready on {endpoint_ip}:{args.tls_port}; TLS will not complete")
        elif args.cert:
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.load_cert_chain(args.cert, args.key)
            if args.client_ca:
                context.load_verify_locations(cafile=args.client_ca)
                context.verify_mode = ssl.CERT_REQUIRED
            context.set_alpn_protocols(["http/1.1"])
            context.set_servername_callback(lambda connection, name, ssl_context:
                                            log(f"TLS server name (SNI): {name or 'none'}"))
            listener = create_listener(endpoint_ip, args.tls_port)
            listeners.append(listener)
            threading.Thread(target=serve, args=(listener, lambda connection, peer:
                             handle_tls(connection, context, peer, args.sgw_ip), stop),
                             daemon=True).start()
            log(f"TLS listener ready on {endpoint_ip}:{args.tls_port}")
        else:
            log("No TLS listener: provide --cert and --key to accept TLS")

        if args.listen_mapping:
            listener = create_listener(args.local_ip, 2100)
            listeners.append(listener)
            threading.Thread(target=serve, args=(listener, lambda connection, peer:
                             handle_mapping(connection, peer, args.sgw_ip), stop),
                             daemon=True).start()
            log(f"Mapping observation listener ready on {args.local_ip}:2100")

        capture_command = ["tcpdump", "-i", args.interface, "-nn", "-s", "0", "-U", "-w",
                           "-", "arp or (host " + args.sgw_ip +
                           " and (udp port 53 or udp port 13400 or tcp))"]
        with capture.open("xb") as capture_file:
            processes.append(("tcpdump", subprocess.Popen(capture_command, stdout=capture_file)))
        if args.sample_dns_flags:
            try:
                from dnslib.server import DNSLogger, DNSServer
            except ImportError as exc:
                raise RuntimeError("--sample-dns-flags requires dnslib; install the dnslib package") from exc
            resolver = SampleDNSResolver(records, args.dns_ttl)
            for use_tcp in (False, True):
                server = DNSServer(resolver, address=args.local_ip, port=53, tcp=use_tcp,
                                   logger=DNSLogger("error", prefix=False))
                server.start_thread()
                dns_servers.append(server)
        else:
            dns_command = ["dnsmasq", "--no-daemon", "--conf-file=/dev/null", "--no-resolv",
                           "--no-hosts", "--no-poll", "--log-queries", "--bind-interfaces",
                           "--listen-address=" + args.local_ip]
            dns_command.extend("--host-record=" + hostname + "," + address
                               for hostname, address in records.items())
            processes.append(("dnsmasq", subprocess.Popen(dns_command)))
        for hostname, address in records.items():
            log(f"DNS: {hostname} -> {address}")
        log(f"Capture: {capture}")
        log("Capture and DNS must start successfully; watch for their error messages.")
        stop.wait(1)
        for name, process in processes:
            if process.poll() is not None:
                raise RuntimeError(f"{name} exited with code {process.returncode}")
        if args.probe:
            for target_port in (13400, 2100, 443):
                probe(args.sgw_ip, args.local_ip, target_port)
        log("Waiting for SGW traffic; press Ctrl+C to stop.")
        while not stop.wait(0.5):
            for name, process in processes:
                if process.poll() is not None:
                    raise RuntimeError(f"{name} exited with code {process.returncode}")
    except KeyboardInterrupt:
        log("Stopping")
    except (OSError, RuntimeError) as exc:
        log(f"ERROR: {exc}")
        return 1
    finally:
        if stop_event is None:
            stop.set()
        for listener in listeners:
            listener.close()
        for server in dns_servers:
            server.stop()
            server.server.server_close()
        for _, process in reversed(processes):
            if process.poll() is None:
                process.terminate()
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()
        log(f"Capture location: {capture}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())