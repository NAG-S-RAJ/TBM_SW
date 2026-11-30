"""WebSocket registration, authentication, campaign handling, and progress reporting."""

import json
import threading
from .campaign_control import CampaignControl, CampaignStopped

campaign_control = CampaignControl()
import time
import urllib3
import hashlib
import os
import socket
import re
import subprocess
from .sgw_com import transfer_firmware_to_sgw

# ============================================================
# RASPBERRY PI DEVICE ID / VIN GENERATION
# ============================================================

def get_device_id():
    """
    Get a unique device identifier for Raspberry Pi.
    Prefer Raspberry Pi product UUID if available.
    Otherwise use /etc/machine-id.
    """

    if os.name == "nt":
        try:
            return subprocess.check_output(
                ["powershell", "-Command", "(Get-CimInstance Win32_ComputerSystemProduct).UUID"],
                text=True,
            ).strip() or socket.gethostname()
        except (OSError, subprocess.SubprocessError):
            return socket.gethostname()

    # Try product UUID
    uuid_path = "/sys/class/dmi/id/product_uuid"

    try:
        if os.path.exists(uuid_path):
            with open(uuid_path, "r") as f:
                device_id = f.read().strip()

            if device_id:
                return device_id

    except Exception:
        pass

    # Fallback to machine-id
    machine_id_path = "/etc/machine-id"

    try:
        with open(machine_id_path, "r") as f:
            device_id = f.read().strip()

        if device_id:
            return device_id

    except Exception:
        pass

    # Final fallback
    return socket.gethostname()


# ============================================================
# CONFIGURATION
# ============================================================

AUTH_SECRET = "FOTA_DEMO_SECRET"

SERVER_WS = "wss://fota-server-v2-0.onrender.com/ws"

DOWNLOAD_DIR = r"C:\FirmwareFiles" if os.name == "nt" else "/home/admin/Downloads"
monitor = None
VIN = ""
transfer_enabled = True

approved = False
rejected = False

def initialize(client_monitor, simulate_transfer=False):
    """Bind the monitor and construct a stable platform-specific VIN before connecting."""
    global monitor, VIN, transfer_enabled

    monitor = client_monitor
    # Simulation preserves cloud campaign flow but deliberately skips physical SGW transfer.
    transfer_enabled = not simulate_transfer
    hostname = re.sub(r"[^A-Z0-9]", "", socket.gethostname().upper())
    device_id = get_device_id()
    device_id_clean = re.sub(r"[^A-Z0-9]", "", device_id.upper())
    suffix_length = 4 if os.name == "nt" else 8  # Keep the VIN suffix convention for each device platform.
    VIN = f"VH_{hostname}_{device_id_clean[-suffix_length:]}"
    monitor.vin = VIN
    os.makedirs(DOWNLOAD_DIR, exist_ok=True)
    urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
    print("Device ID :", device_id)
    print("VIN :", VIN)
    print("SERVER_WS =", SERVER_WS)
    print("DOWNLOAD_DIR =", DOWNLOAD_DIR)


# ============================================================
# HEARTBEAT
# ============================================================

def heartbeat(ws):

    while True:

        try:

            if approved:

                ws.send(
                    json.dumps({
                        "type": "heartbeat",
                        "vin": VIN
                    })
                )

        except Exception:

            break

        time.sleep(20)  # Server heartbeat cadence.


# ============================================================
# SHA256
# ============================================================

def calculate_sha256(filepath):

    sha256 = hashlib.sha256()

    with open(filepath, "rb") as f:

        for chunk in iter(
            lambda: f.read(4096),
            b""
        ):

            sha256.update(chunk)

    return sha256.hexdigest()


# ============================================================
# ETHERNET CHECK + FIRMWARE TRANSFER TO LAPTOP
# ============================================================

# ============================================================
# CONNECTION OPEN
# ============================================================

def on_open(ws):

    print("\nVehicle Bootup")

    ws.send(
        json.dumps({
            "type": "register_request",
            "vin": VIN
        })
    )

    print("\nConnection request sent")

    threading.Thread(
        target=heartbeat,
        args=(ws,),
        daemon=True
    ).start()


# ============================================================
# RECEIVE MESSAGE
# ============================================================

def on_message(ws, message, campaign_worker=False):
    """Handle cloud auth and campaign messages; campaign workers re-enter this handler separately."""

    global approved
    global rejected

    if not campaign_worker:
        print(
            f"[{time.strftime('%Y-%m-%d %H:%M:%S')}] SERVER RX: {message}",
            flush=True,
        )

    try:

        data = json.loads(message)
        if data.get("type") == "stop_campaign":
            campaign_control.stop(data["campaign_id"])
            return
        if data.get("type") == "campaign" and not campaign_worker:
            # Keep campaign downloads off the WebSocket receive loop so stop and heartbeat messages remain responsive.
            campaign_control.start(ws, data, lambda worker_ws: on_message(worker_ws, message, True))  # Mark worker messages to avoid spawning another worker.
            return

    except json.JSONDecodeError:

        print("Invalid JSON received:")
        print(message)

        return

    msg_type = data.get("type")

    # --------------------------------------------------------
    # AUTHENTICATION CHALLENGE
    # --------------------------------------------------------

    if msg_type == "challenge":

        print(
            "\nAuthentication Challenge Received"
        )

        challenge = data["challenge"]

        # The server verifies this same digest using its configured shared secret; the challenge is not encrypted.
        response = hashlib.sha256(
            (
                challenge +
                AUTH_SECRET
            ).encode()
        ).hexdigest()

        ws.send(
            json.dumps({
                "type": "auth_response",
                "vin": VIN,
                "response": response
            })
        )

    # --------------------------------------------------------
    # AUTHENTICATION PASSED
    # --------------------------------------------------------

    elif msg_type == "auth_passed":

        print(
            "\nAUTHENTICATION PASSED"
        )

        print(
            "Waiting for approval..."
        )

    # --------------------------------------------------------
    # APPROVED
    # --------------------------------------------------------

    elif msg_type == "approved":

        # Heartbeats are withheld until operator approval so the server cannot treat a pending VIN as online.
        approved = True

        print(
            "\nVEHICLE CONNECTION APPROVED"
        )

        print(
            "Waiting for campaigns...\n"
        )

    # --------------------------------------------------------
    # REJECTED
    # --------------------------------------------------------

    elif msg_type == "rejected":

        rejected = True
        approved = False

        print(
            "\nConnection rejected"
        )

        ws.close()

    # --------------------------------------------------------
    # ALREADY CONNECTED
    # --------------------------------------------------------

    elif msg_type == "already_connected":

        print(
            "\nERROR: Another Vehicle with VIN",
            VIN,
            "is already connected."
        )

        ws.close()

    # --------------------------------------------------------
    # CAMPAIGN
    # --------------------------------------------------------

    elif msg_type == "campaign":

        print("\nCampaign received")

        campaign_id = data["campaign_id"]
        campaign_name = data["campaign_name"]
        target_ecu = data["target_ecu"]

        print(
            "Campaign :",
            campaign_name
        )

        print(
            "Target ECU :",
            target_ecu
        )

        # ----------------------------------------------------
        # CAMPAIGN ACK
        # ----------------------------------------------------

        ws.send(
            json.dumps({
                "type": "campaign_ack",
                "vin": VIN,
                "campaign_id": campaign_id
            })
        )

        # Acknowledge receipt before downloading so the server can distinguish delivery from deployment progress.

        try:

            # =================================================
            # SGW
            # =================================================

            if target_ecu in ["SGW", "BOTH"]:

                print(
                    "\nDownloading SGW Firmware..."
                )

                sgw_path = os.path.join(
                    DOWNLOAD_DIR,
                    data["sgw_firmware"]
                )

                campaign_control.download(ws, data["sgw_download_url"], sgw_path)

                print(
                    "SGW Firmware Saved :",
                    sgw_path
                )

                # SHA256 verification
                calculated_hash = calculate_sha256(
                    sgw_path
                )

                print(
                    "SGW SHA256 :",
                    calculated_hash
                )

                if calculated_hash != data["sgw_checksum"]:

                    print(
                        "\nSGW Checksum Failed"
                    )

                    ws.send(
                        json.dumps({
                            "type": "checksum_failed",
                            "vin": VIN,
                            "campaign_id": campaign_id
                        })
                    )

                    # Do not transfer a file whose bytes differ from the server-provided digest.
                    return

                print(
                    "SGW Checksum Passed"
                )

            # =================================================
            # SPAAK
            # =================================================

            if target_ecu in ["SPAAK", "BOTH"]:

                print(
                    "\nDownloading SPAAK Firmware..."
                )

                spaak_path = os.path.join(
                    DOWNLOAD_DIR,
                    data["spaak_firmware"]
                )

                campaign_control.download(ws, data["spaak_download_url"], spaak_path)

                print(
                    "SPAAK Firmware Saved :",
                    spaak_path
                )

                # SHA256 verification
                calculated_hash = calculate_sha256(
                    spaak_path
                )

                print(
                    "SPAAK SHA256 :",
                    calculated_hash
                )

                if calculated_hash != data["spaak_checksum"]:

                    print(
                        "\nSPAAK Checksum Failed"
                    )

                    ws.send(
                        json.dumps({
                            "type": "checksum_failed",
                            "vin": VIN,
                            "campaign_id": campaign_id
                        })
                    )

                    # Stop the campaign before either ECU transfer if this image failed verification.
                    return

                print(
                    "SPAAK Checksum Passed"
                )

            # =================================================
            # DOWNLOAD COMPLETE
            # =================================================

            print(
                "\nFirmware Download Complete"
            )

            # =================================================
            # VERIFY ETHERNET AND TRANSFER CHECKSUM-VERIFIED BIN FILES
            # =================================================
            firmware_to_transfer = []
            if target_ecu in ["SGW", "BOTH"]:
                firmware_to_transfer.append(sgw_path)
            if target_ecu in ["SPAAK", "BOTH"]:
                firmware_to_transfer.append(spaak_path)

            if transfer_enabled:
                # Only checksum-verified files reach the SGW transfer module.
                try:
                    for firmware_path in firmware_to_transfer:
                        ws.check_active()
                        transfer_firmware_to_sgw(firmware_path, ws)
                        ws.check_active()
                except CampaignStopped:
                    raise
                except Exception as transfer_error:
                    print("\nFirmware transfer failed:", transfer_error)
                    ws.send(json.dumps({
                        "type": "transfer_failed",
                        "vin": VIN,
                        "campaign_id": campaign_id,
                        "reason": str(transfer_error),
                    }))
                    return

                print("All required firmware files transferred to laptop successfully.")
            else:
                # Simulation exercises server messaging only; it does not install firmware or update an ECU.
                print("Firmware transfer skipped in simulation mode.")

            # =================================================
            # DEMO PROGRESS: this loop is illustrative and is not reported by the SGW/ECU.
            # =================================================

            for progress in range(
                0,
                101,
                20
            ):

                time.sleep(1)

                ws.send(
                    json.dumps({
                        "type": "progress",
                        "vin": VIN,
                        "campaign_id": campaign_id,
                        "progress": progress
                    })
                )

                print(
                    "Update Progress :",
                    progress,
                    "%"
                )

            # =================================================
            # CAMPAIGN COMPLETE
            # =================================================

            completed = {

                "type": "completed",

                "vin": VIN,

                "campaign_id": campaign_id,

                "target_ecu": target_ecu
            }

            if target_ecu == "SGW":

                completed[
                    "sgw_version"
                ] = data[
                    "sgw_target_version"
                ]

            elif target_ecu == "SPAAK":

                completed[
                    "spaak_version"
                ] = data[
                    "spaak_target_version"
                ]

            else:

                completed[
                    "sgw_version"
                ] = data[
                    "sgw_target_version"
                ]

                completed[
                    "spaak_version"
                ] = data[
                    "spaak_target_version"
                ]

            ws.send(
                json.dumps(completed)
            )

            print(
                "\nCampaign completed"
            )

        except CampaignStopped:
            print("Campaign stopped:", campaign_id)

        except Exception as e:

            print(
                "\nDownload failed :",
                e
            )
            ws.send(json.dumps({"type": "campaign_failed", "campaign_id": campaign_id,
                                "reason": f"Download failed: {e}"}))

    # --------------------------------------------------------
    # OTHER SERVER MESSAGE
    # --------------------------------------------------------

    else:

        print(
            "RX:",
            data
        )


# ============================================================
# ERROR
# ============================================================

def on_error(ws, error):

    print(
        "\nERROR:",
        error
    )


# ============================================================
# CLOSE
# ============================================================

def on_close(
    ws,
    code,
    msg
):

    global approved

    approved = False
    campaign_control.stop()

    print(
        "\nDisconnected from server"
    )

    print(
        "Close code :",
        code
    )

    print(
        "Close message :",
        msg
    )


# ============================================================
# MAIN CONNECTION LOOP
# ============================================================

def connection_loop():
    """Reconnect the cloud WebSocket until the monitor requests shutdown."""

    global approved, rejected

    while not monitor.stop_event.is_set():

        try:

            approved = False
            rejected = False

            print(
                "\nConnecting to FOTA Server..."
            )

            ws = monitor.create_websocket(
                SERVER_WS,
                on_open=on_open,
                on_message=on_message,
                on_error=on_error,
                on_close=on_close
            )

            ws.run_forever(
                ping_interval=20,
                ping_timeout=10
            )

        except Exception as e:

            print(
                "\nConnection Error:",
                e
            )

        if monitor.stop_event.is_set():
            break

        if rejected:

            print(
                "\nRequest rejected.\n"
                "Retrying registration in 10 seconds..."
            )

            monitor.stop_event.wait(10)

        else:

            print(
                "\nConnection lost.\n"
                "Retrying in 5 seconds..."
            )

            monitor.stop_event.wait(5)


