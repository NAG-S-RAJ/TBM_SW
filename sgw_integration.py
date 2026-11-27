"""Run the SGW lab service alongside the Ethernet TBM."""

import os
import threading
import time

import sgw_network_test


def network_arguments(overrides):
    capture = f"sgw-network-{time.strftime('%Y%m%d-%H%M%S')}-{os.getpid()}.pcap"
    arguments = ["--hostname", "certmanager.stage.nafta.fcagsdp.com",
                 "--answer-ip", "10.187.104.92", "--sample-dns-flags",
                 "--dns-ttl", "300", "--capture", capture, *overrides]
    sgw_network_test.parser().parse_args(arguments)
    return arguments


def start_network_service(monitor, overrides):
    arguments = network_arguments(overrides)

    def run_service():
        try:
            result = sgw_network_test.main(arguments, stop_event=monitor.stop_event)
            if result:
                monitor.log("TBM", f"ERROR SGW network service exited with code {result}")
        except SystemExit as exc:
            monitor.log("TBM", f"ERROR SGW network service could not start: {exc}")
        except Exception as exc:
            monitor.log("TBM", f"ERROR SGW network service failed: {exc}")

    worker = threading.Thread(target=run_service, name="sgw-network", daemon=True)
    monitor.shutdown_threads.append(worker)
    worker.start()
    return worker