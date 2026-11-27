"""Master entry point for the TBM and SGW network diagnostic."""

import argparse
import ipaddress


def main(argv=None):
    parser = argparse.ArgumentParser(description="Launch TBM software")
    parser.add_argument("--mode", choices=("ethernet", "linux", "windows", "network", "doip-check"),
                        default="ethernet", help="TBM operation mode")
    parser.add_argument("--doip-ip", type=ipaddress.IPv4Address,
                        help="target IPv4 address for --mode doip-check")
    parser.add_argument("--sgw-network", action="store_true",
                        help="start the isolated-lab SGW DNS and capture service")
    parser.add_argument("--simulate-transfer", action="store_true",
                        help="skip actual SGW firmware transfer")
    args, remaining = parser.parse_known_args(argv)
    if args.mode == "doip-check":
        if args.sgw_network or args.simulate_transfer or remaining:
            parser.error("--mode doip-check only accepts --doip-ip")
        from sgw_com import SGW_IP, check_doip_connection

        try:
            return 0 if check_doip_connection(str(args.doip_ip or SGW_IP)) else 1
        except RuntimeError as exc:
            print(f"ERROR: {exc}")
            return 1
    if args.doip_ip:
        parser.error("--doip-ip requires --mode doip-check")
    if args.mode == "network":
        if args.sgw_network or args.simulate_transfer:
            parser.error("--sgw-network and --simulate-transfer require a TBM mode")
        from sgw_network_test import main as network_main

        return network_main(remaining)
    if args.mode != "ethernet" and args.sgw_network:
        parser.error("--sgw-network requires ethernet mode")
    if remaining and not args.sgw_network:
        parser.error("SGW network options require --sgw-network")

    import server_com
    from tbm_monitor import TbmMonitor

    monitor = TbmMonitor("TBM")
    server_com.initialize(monitor, simulate_transfer=args.simulate_transfer or args.mode != "ethernet")
    if args.sgw_network:
        from sgw_integration import start_network_service

        start_network_service(monitor, remaining)
    monitor.run(server_com.connection_loop)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())