"""SGW DoIP reachability checks and the separate HTTP firmware-upload path."""

import os
import socket
import struct
import time

import requests

from .tbm_monitor import SGW_MAC


SGW_IP = "192.168.4.112"
SGW_UPLOAD_PORT = 8001
SGW_UPLOAD_URL = f"http://{SGW_IP}:{SGW_UPLOAD_PORT}/upload"
DOIP_PORT = 13400
ETHERNET_CONNECT_TIMEOUT = 3
ETHERNET_RETRY_INTERVAL = 5
ETHERNET_RETRY_TIMEOUT = 10 * 60
FILE_TRANSFER_TIMEOUT = 180


def check_doip_connection(ip_address=SGW_IP):
    """Check TCP/13400 and request DoIP vehicle identification; do not program the ECU."""
    try:
        from doipclient import DoIPClient
        from doipclient.messages import VehicleIdentificationRequest
    except ImportError as exc:
        raise RuntimeError("DoIP check requires the doipclient package") from exc

    try:
        # TCP connect verifies the port; the kernel performs the SYN/SYN-ACK/ACK exchange.
        with socket.create_connection((ip_address, DOIP_PORT), timeout=ETHERNET_CONNECT_TIMEOUT):  # TCP reachability only; no programming request.
            print(f"DoIP TCP connection established: {ip_address}:{DOIP_PORT}")
        tcp_connected = True
    except OSError as exc:
        print(f"DoIP TCP connection failed: {exc}")
        tcp_connected = False

    try:
        payload = VehicleIdentificationRequest().pack()
        # Identification is a UDP DoIP control request, independent of the TCP connect above.
        request = struct.pack("!BBHI", 0x02, 0xFD, 0x0001, len(payload)) + payload  # DoIP v2 header + vehicle-identification request.
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp_socket:
            udp_socket.settimeout(ETHERNET_CONNECT_TIMEOUT)
            udp_socket.sendto(request, (ip_address, DOIP_PORT))
            address, identity = DoIPClient.await_vehicle_announcement(
                timeout=ETHERNET_CONNECT_TIMEOUT, sock=udp_socket,
            )
        if address[0] != ip_address:
            raise ValueError(f"DoIP response came from unexpected IP {address[0]}")
        print(f"DoIP identification: IP {address[0]}, logical address 0x{identity.logical_address:04X}, "
              f"VIN {identity.vin}")
        identified = True
    except (OSError, ValueError) as exc:
        print(f"DoIP identification failed: {exc}")
        identified = False
    return tcp_connected and identified


def get_neighbor_mac(ip_address):
    try:
        with open("/proc/net/arp", "r", encoding="ascii") as arp_table:
            next(arp_table, None)
            for entry in arp_table:
                fields = entry.split()
                if len(fields) >= 4 and fields[0] == ip_address and fields[2] != "0x0":
                    return fields[3].lower()
    except OSError:
        pass
    return None


def check_sgw_connection(ws=None):
    """Wait for the HTTP upload port and verify its neighbor MAC matches the configured SGW."""
    expected_mac = SGW_MAC.lower()
    print(f"\nChecking Ethernet connection to SGW {SGW_IP}:{SGW_UPLOAD_PORT} ({expected_mac})...")
    deadline = time.monotonic() + ETHERNET_RETRY_TIMEOUT
    while True:
        if ws is not None:
            ws.check_active()
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            print(f"SGW connection unavailable after {ETHERNET_RETRY_TIMEOUT // 60} minutes.")
            return False
        try:
            with socket.create_connection(
                (SGW_IP, SGW_UPLOAD_PORT),
                timeout=min(ETHERNET_CONNECT_TIMEOUT, remaining),  # Bound each attempt by the overall retry deadline.
            ):
                actual_mac = get_neighbor_mac(SGW_IP)
                if actual_mac != expected_mac:
                    raise OSError(f"SGW IP resolved to MAC {actual_mac or 'unknown'}, expected {expected_mac}")
                print(f"SGW Ethernet connection: OK ({SGW_IP} / {actual_mac})")
                return True
        except OSError as exc:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                print(f"SGW connection unavailable after {ETHERNET_RETRY_TIMEOUT // 60} minutes: {exc}")
                return False
            wait_time = min(ETHERNET_RETRY_INTERVAL, remaining)
            print(f"SGW Ethernet connection failed: {exc}; retrying in {wait_time:.0f}s.")
            stop_event = getattr(ws, "stop_event", None)
            if stop_event is not None:
                if stop_event.wait(wait_time):
                    ws.check_active()
            else:
                time.sleep(wait_time)


def transfer_firmware_to_sgw(filepath, ws=None):
    """POST a verified image to the SGW's HTTP receiver; this is not DoIP flashing."""
    filepath = os.path.abspath(filepath)
    if not os.path.isfile(filepath):
        raise FileNotFoundError(f"Firmware file not found: {filepath}")

    if not check_sgw_connection(ws):
        raise ConnectionError(f"SGW receiver at {SGW_IP} is not reachable after 10 minutes")

    filename = os.path.basename(filepath)
    print(f"Transferring {filename} to SGW {SGW_IP}...")

    with open(filepath, "rb") as firmware_file:
        response = requests.post(
            SGW_UPLOAD_URL,
            files={"file": (filename, firmware_file, "application/octet-stream")},
            timeout=FILE_TRANSFER_TIMEOUT,
        )

    response.raise_for_status()
    result = response.json()
    if result.get("status") != "received":
        raise RuntimeError(f"SGW did not confirm file receipt: {result}")

    print(f"Transfer confirmed by SGW: {result.get('filename', filename)}")
    return result