"""Prepare the authorized Raspberry Pi SGW network before starting the TBM."""

import json
import os
import signal
import subprocess
import sys
import time
from pathlib import Path


INTERFACE = "eth0"
PROFILE = "Wired connection 1"
TBM_ADDRESS = "192.168.4.35/24"
TBM_MAC = "ec:fa:03:00:c6:11"
SGW_ADDRESS = "192.168.4.112"
SGW_MAC = "ec:fa:03:00:cb:11"

# Processes to kill before network setup to prevent conflicts
CONFLICTING_PROCESSES = [
    "dnsmq",           # DNS masquerader
    "dnsmasq",         # DHCP/DNS server
    "named",           # BIND DNS
    "systemd-resolved", # systemd resolver
    "dhcpcd",          # DHCP client
    "wpa_supplicant",  # WiFi connection
]


def is_raspberry_pi():
    if not sys.platform.startswith("linux"):
        return False
    try:
        model = Path("/proc/device-tree/model").read_bytes()
    except FileNotFoundError:
        return False
    return b"Raspberry Pi" in model


def _run(*command):
    try:
        result = subprocess.run(command, check=True, capture_output=True, text=True, timeout=30)
    except subprocess.CalledProcessError as exc:
        detail = (exc.stderr or exc.stdout or str(exc)).strip()
        raise RuntimeError(f"{command[0]} failed: {detail}") from exc
    except subprocess.TimeoutExpired as exc:
        raise RuntimeError(f"{command[0]} timed out") from exc
    return result.stdout.strip()


def _kill_conflicting_processes(report):
    """Kill processes that would interfere with network setup."""
    # First, try to stop systemd services (they auto-restart after SIGTERM)
    systemd_services = ["systemd-resolved", "dnsmasq"]
    for service_name in systemd_services:
        try:
            subprocess.run(["systemctl", "stop", service_name], 
                          capture_output=True, text=True, timeout=5)
            report(f"Stopped systemd service: {service_name}")
        except Exception as exc:
            report(f"WARNING: Could not stop {service_name}: {exc}")
    
    # Kill remaining processes
    for process_name in CONFLICTING_PROCESSES:
        try:
            result = subprocess.run(["pgrep", "-f", process_name], capture_output=True, text=True, timeout=5)
            if result.returncode == 0:
                pids = result.stdout.strip().split("\n")
                for pid in pids:
                    if pid and pid.isdigit():
                        try:
                            os.kill(int(pid), signal.SIGTERM)
                            report(f"Terminated {process_name} (PID {pid})")
                            time.sleep(0.5)
                        except ProcessLookupError:
                            pass
                        except OSError as exc:
                            report(f"WARNING: Failed to kill {process_name} (PID {pid}): {exc}")
        except subprocess.TimeoutExpired:
            report(f"WARNING: pgrep {process_name} timed out")
        except Exception as exc:
            report(f"WARNING: Could not check for {process_name}: {exc}")


def _profile_value(field):
    return _run("nmcli", "--escape", "no", "-g", field, "connection", "show", "id", PROFILE)


def _ip_data(*args):
    try:
        result = json.loads(_run("ip", "-j", *args))
    except json.JSONDecodeError as exc:
        raise RuntimeError("ip returned invalid JSON") from exc
    if not isinstance(result, list) or not result or not isinstance(result[0], dict):
        raise RuntimeError("ip returned no interface or route details")
    return result[0]


def _live_configuration_matches(tbm_address=None):
    if tbm_address is None:
        tbm_address = TBM_ADDRESS
    link = _ip_data("link", "show", "dev", INTERFACE)
    addresses = _ip_data("-4", "addr", "show", "dev", INTERFACE)
    mac = link.get("address")
    entries = addresses.get("addr_info")
    if not isinstance(mac, str) or not isinstance(entries, list) or not all(isinstance(item, dict) for item in entries):
        raise RuntimeError(f"ip returned incomplete details for {INTERFACE}")
    expected_ip, prefix = tbm_address.split("/")
    return (mac.lower() == TBM_MAC and
            any(entry.get("local") == expected_ip and entry.get("prefixlen") == int(prefix)
                for entry in entries))


def configure_network(report, local_ip=None, sgw_ip=None):
    if os.geteuid() != 0:
        raise RuntimeError("automatic SGW network setup requires sudo; use --skip-network-setup to skip it")

    # Use custom IPs if provided, otherwise use defaults
    tbm_address = local_ip if local_ip else TBM_ADDRESS
    sgw_address = sgw_ip if sgw_ip else SGW_ADDRESS
    
    # Validate interface exists before proceeding
    try:
        _run("ip", "link", "show", "dev", INTERFACE)
    except RuntimeError:
        raise RuntimeError(f"Interface {INTERFACE} not found; available interfaces: "
                          "run 'ip link show' or use --interface to specify a different interface")
    
    report("Killing conflicting network processes...")
    _kill_conflicting_processes(report)
    report("Waiting for processes to terminate and release network resources...")
    time.sleep(5)  # Increased from 1 second to allow proper cleanup

    active = _run("nmcli", "--escape", "no", "-g", "GENERAL.CONNECTION", "device", "show", INTERFACE)
    if active not in ("", "--", PROFILE):
        raise RuntimeError(f"{INTERFACE} is using {active!r}, not {PROFILE!r}; refusing to replace it")

    method = _profile_value("ipv4.method")
    addresses = _profile_value("ipv4.addresses")
    mac = _profile_value("802-3-ethernet.cloned-mac-address")
    changed = (method != "manual" or addresses != tbm_address or mac.lower() != TBM_MAC)
    if changed:
        report(f"Updating NetworkManager profile {PROFILE!r}; existing IPv4 addresses will be replaced")
        _run("nmcli", "connection", "modify", "id", PROFILE,
             "ipv4.method", "manual", "ipv4.addresses", tbm_address,
             "802-3-ethernet.cloned-mac-address", TBM_MAC)

    if changed or active != PROFILE or not _live_configuration_matches(tbm_address):
        report(f"Reactivating {PROFILE!r} on {INTERFACE}; the connection may briefly drop")
        _run("nmcli", "connection", "up", "id", PROFILE, "ifname", INTERFACE)
        if not _live_configuration_matches(tbm_address):
            raise RuntimeError(f"{INTERFACE} does not have {tbm_address} and MAC {TBM_MAC} after activation")

    route = _ip_data("route", "get", sgw_address)
    if route.get("dev") != INTERFACE or route.get("gateway"):
        raise RuntimeError(f"SGW {sgw_address} is not directly routed through {INTERFACE}")
    _run("ip", "neigh", "replace", sgw_address, "lladdr", SGW_MAC, "nud", "permanent", "dev", INTERFACE)
    report(f"SGW network ready: {INTERFACE} {tbm_address} ({TBM_MAC}); "
           f"neighbor {sgw_address} ({SGW_MAC})")
    
    # Verify SGW is reachable
    try:
        result = subprocess.run(["ping", "-c", "1", "-W", "2", sgw_address], 
                               capture_output=True, text=True, timeout=5)
        if result.returncode == 0:
            report(f"SGW {sgw_address} is reachable ✓")
        else:
            report(f"WARNING: SGW {sgw_address} did not respond to ping; "
                  f"verify network cable and SGW firmware is running")
    except Exception as exc:
        report(f"WARNING: Could not ping SGW: {exc}")
