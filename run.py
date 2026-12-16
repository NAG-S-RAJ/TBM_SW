"""Single TBM launcher for Ethernet, simulation, and DoIP checks."""

import argparse
import ipaddress
import os
import time

from tbm.output_paths import LOG_DIR, MANIFEST_DIR, ensure_output_dir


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


def dns_record(value):
    hostname, separator, address = value.partition("=")
    if not separator:
        raise argparse.ArgumentTypeError("DNS record must be HOSTNAME=IP")
    try:
        return dns_name(hostname), str(ipaddress.IPv4Address(address))
    except ipaddress.AddressValueError as exc:
        raise argparse.ArgumentTypeError(str(exc)) from exc


def dns_ttl(value):
    try:
        number = int(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("DNS TTL must be an integer") from exc
    if not 0 <= number <= 4294967295:
        raise argparse.ArgumentTypeError("DNS TTL must be between 0 and 4294967295")
    return number


def port(value):
    try:
        number = int(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("port must be an integer") from exc
    if not 1 <= number <= 65535:
        raise argparse.ArgumentTypeError("port must be between 1 and 65535")
    return number


def prepare_network(args):
    if args.skip_network_setup:
        return
    from tbm import network_setup

    if not network_setup.is_raspberry_pi():
        return
    if args.local_ip and str(args.local_ip) != network_setup.TBM_ADDRESS.split("/")[0]:
        raise ValueError("custom --local-ip conflicts with automatic network setup; use --skip-network-setup")
    if args.sgw_ip and str(args.sgw_ip) != network_setup.SGW_ADDRESS:
        raise ValueError("custom --sgw-ip conflicts with automatic network setup; use --skip-network-setup")
    network_setup.configure_network(lambda message: print(f"[NETWORK] {message}", flush=True))


def main(argv=None):
    parser = argparse.ArgumentParser(description="Launch TBM software")
    parser.add_argument("--mode", choices=("ethernet", "linux", "windows", "doip-check"),
                        default="ethernet", help="TBM operation mode")
    parser.add_argument("--doip-ip", type=ipaddress.IPv4Address,
                        help="target IPv4 address for --mode doip-check")
    parser.add_argument("--simulate-transfer", action="store_true",
                        help="skip actual SGW firmware transfer")
    parser.add_argument("--skip-network-setup", action="store_true",
                        help="skip automatic Raspberry Pi SGW network configuration")
    parser.add_argument("--sgw-responder", "--sgw-network", dest="sgw_responder", action="store_true",
                        help="start TBM DNS and TCP file receiver on an isolated lab network")
    parser.add_argument("--local-ip", type=ipaddress.IPv4Address,
                        help="TBM DNS listener address (default: 192.168.4.35)")
    parser.add_argument("--answer-ip", type=ipaddress.IPv4Address,
                        help="IPv4 address in the DNS answer (default: 10.187.104.92)")
    parser.add_argument("--endpoint-ip", type=ipaddress.IPv4Address,
                        help="TBM TCP listener address (default: 10.187.104.92)")
    parser.add_argument("--sgw-ip", type=ipaddress.IPv4Address,
                        help="expected SGW TCP peer (default: 192.168.4.112)")
    parser.add_argument("--tcp-only", action="store_true",
                        help="receive raw files over TCP without TLS (the responder default)")
    parser.add_argument("--hostname", type=dns_name, help="hostname to answer in SGW DNS queries")
    parser.add_argument("--record", type=dns_record, action="append", default=[],
                        help="additional DNS record as HOSTNAME=IP; can be repeated")
    parser.add_argument("--dns-ttl", type=dns_ttl, help="DNS answer TTL in seconds (default: 300)")
    parser.add_argument("--sample-dns-flags", action="store_true", help="use sample-compatible DNS flags")
    parser.add_argument("--interface", help="interface for SGW diagnostic capture (default: eth0)")
    parser.add_argument("--capture", help="new SGW network capture path")
    parser.add_argument("--cert", help="PEM server certificate including any required chain")
    parser.add_argument("--key", help="PEM server private key")
    parser.add_argument("--client-ca", help="PEM CA bundle; require and verify a client certificate")
    parser.add_argument("--tls-port", type=port, help="TCP/TLS listener port (default: 5000)")
    parser.add_argument("--listen-mapping", action="store_true", help="observe incoming TCP on port 2100")
    parser.add_argument("--probe", action="store_true", help="actively probe SGW TCP ports 13400, 2100 and 443")
    args = parser.parse_args(argv)
    network_options = (args.local_ip, args.answer_ip, args.endpoint_ip, args.sgw_ip, args.tcp_only,
                       args.hostname, args.record, args.dns_ttl is not None, args.sample_dns_flags,
                       args.interface, args.capture, args.cert, args.key, args.client_ca,
                       args.tls_port, args.listen_mapping, args.probe)
    if args.mode == "doip-check":
        if args.simulate_transfer or args.sgw_responder or any(network_options):
            parser.error("--mode doip-check only accepts --doip-ip and --skip-network-setup")
        try:
            prepare_network(args)
        except (OSError, RuntimeError, ValueError) as exc:
            print(f"ERROR SGW network setup failed: {exc}")
            return 1
        from tbm.sgw_com import SGW_IP, check_doip_connection

        try:
            return 0 if check_doip_connection(str(args.doip_ip or SGW_IP)) else 1
        except RuntimeError as exc:
            print(f"ERROR: {exc}")
            return 1
    if args.doip_ip:
        parser.error("--doip-ip requires --mode doip-check")
    if args.sgw_responder and args.mode != "ethernet":
        parser.error("--sgw-responder requires ethernet mode")
    if not args.sgw_responder and any(network_options):
        parser.error("SGW responder options require --sgw-responder")
    if bool(args.cert) != bool(args.key):
        parser.error("--cert and --key must be provided together")
    if args.client_ca and not args.cert:
        parser.error("--client-ca requires --cert and --key")
    if args.tcp_only and args.cert:
        parser.error("--tcp-only cannot be combined with --cert or --key")
    hostname = args.hostname or "certmanager.stage.nafta.fcagsdp.com"
    records = {}
    for name, address in args.record:
        if name == hostname or name in records:
            parser.error(f"duplicate DNS hostname: {name}")
        records[name] = address
    try:
        prepare_network(args)
    except (OSError, RuntimeError, ValueError) as exc:
        print(f"ERROR SGW network setup failed: {exc}")
        return 1
    from tbm import server_com
    from tbm.tbm_monitor import TbmMonitor

    monitor = TbmMonitor("TBM")
    server_com.initialize(monitor, simulate_transfer=args.simulate_transfer or args.mode != "ethernet")
    responder = None
    if args.sgw_responder:
        try:
            from tbm.sgw_responder import ANSWER_IP, DNS_IP, DNS_TTL, SGW_IP, TCP_PORT, SgwResponder

            if args.capture:
                capture = args.capture
            else:
                ensure_output_dir(LOG_DIR)
                capture = LOG_DIR / f"sgw-network-{time.strftime('%Y%m%d-%H%M%S')}-{os.getpid()}.pcap"
            responder = SgwResponder(
                lambda message: monitor.log("SGW", message),
                dns_ip=str(args.local_ip or DNS_IP),
                answer_ip=str(args.answer_ip or ANSWER_IP),
                endpoint_ip=str(args.endpoint_ip or args.answer_ip or ANSWER_IP),
                sgw_ip=str(args.sgw_ip or SGW_IP),
                tcp_port=args.tls_port if args.tls_port is not None else TCP_PORT,
                hostname=hostname, records=records, ttl=args.dns_ttl if args.dns_ttl is not None else DNS_TTL,
                cert=args.cert, key=args.key, client_ca=args.client_ca,
                listen_mapping=args.listen_mapping, interface=args.interface or "eth0",
                capture=capture, probe=args.probe, receive_dir=MANIFEST_DIR,
            )
            responder.start()
            monitor.shutdown_callbacks.append(responder.stop)
        except (ImportError, OSError, ValueError) as exc:
            monitor.log("TBM", f"ERROR SGW responder failed to start: {exc}")
            try:
                for path in monitor.save_default():
                    print("Saved:", path)
            except (OSError, ValueError) as save_error:
                monitor.log("TBM", f"ERROR saving startup log: {save_error}")
            return 1
    try:
        monitor.run(server_com.connection_loop)
    finally:
        if responder is not None:
            responder.stop()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())