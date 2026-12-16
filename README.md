# TBM Software

`run.py` is the single TBM entry point. The `tbm/` folder contains the runtime
modules, organized by responsibility:

| File | Responsibility |
| --- | --- |
| `tbm/server_com.py` | Server registration, campaigns, downloads and progress |
| `tbm/sgw_com.py` | SGW connectivity checks and HTTP firmware transfer |
| `tbm/sgw_responder.py` | TBM-owned SGW DNS, TCP file reception, optional TLS observation and capture |
| `tbm/campaign_control.py` | Campaign workers, cancellation and downloads |
| `tbm/tbm_monitor.py` | TBM logging, WebSocket monitoring and packet capture |
| `tbm/output_paths.py` | Output folders and sudo-user ownership |
| `tbm/sgw_decoder.py` | Captured Ethernet and diagnostic protocol decoding |
| `tbm/proxy_auth.py` | Windows proxy authentication |
| `sgw_network_test.py` | Standalone SGW DNS, TCP and TLS diagnostic |

Server code remains in `FOTA_Server/FOTA_Server_v2.0`.

## Raspberry Pi Setup

Run the following commands from the `TBM_SW` directory on the Pi. Create an
environment and install the TBM dependencies:

```sh
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
```

Install `tcpdump` for Ethernet capture. `python3-tk` is needed for the monitor
window when using a desktop; without a display or Tkinter the monitor uses the
terminal. The Pi also needs network access to the configured FOTA server and a
wired connection to the SGW.

## Run The TBM

Start the Ethernet TBM without the optional DNS/TCP responder:

```sh
sudo .venv/bin/python run.py
```

On Raspberry Pi, startup configures the SGW network as described below; use
`--skip-network-setup` to leave it unchanged. The monitor starts packet capture
and connects to the server. An unregistered
device must be approved from the dashboard before it appears as connected and
can receive campaigns. Stop using the monitor's Stop action or `Ctrl+C` in
terminal mode. The monitor automatically saves its log and capture in
`../Logs` beside `TBM_SW`; if capture is unavailable, it still saves the log. When the TBM
is started with `sudo`, newly created output files and folders are assigned to
the invoking user using `SUDO_UID` and `SUDO_GID`. Existing folders and files
are not re-owned. When launched as root without sudo, outputs remain root-owned.
Packet capture may require elevated privileges.

The desktop monitor shows live server and capture status, SGW packet count and
uptime. The full-width search bar filters the most recent 5,000 log entries in
real-time; search does not remove entries from the saved log or stop forwarding them.

`--mode linux` and `--mode windows` use the same TBM in simulation mode and
skip firmware transfer. `--simulate-transfer` also skips transfer in Ethernet
mode; progress and completion in simulation do not confirm an ECU update.

On Windows, create/install the environment with `py -m venv .venv` and
`.venv\Scripts\python.exe -m pip install -r requirements.txt`, then run:

```powershell
.\.venv\Scripts\python.exe run.py --mode windows
```

Windows packet capture requires Wireshark/Npcap with `dumpcap` and `tshark`.
`WIRESHARK_DIR` can point to the Wireshark installation directory. The monitor
uses `CAPTURE_INTERFACE` and `SGW_MAC` environment variables when they are set;
their defaults are `eth0` on Linux or `Ethernet` on Windows, and
`ec:fa:03:00:cb:11` respectively.

## TBM DNS And TCP Responder

Use an isolated, authorized test network. The examples below assume the Pi's
SGW-facing interface is `eth0`, the SGW is `192.168.4.112` with MAC
`ec:fa:03:00:cb:11`, and the Pi's DNS address is `192.168.4.35` on a `/24`
network. Confirm these values and the network prefix for your lab before making
changes; the commands do not configure the SGW itself.

On Raspberry Pi, every `run.py` startup automatically configures the
NetworkManager profile `Wired connection 1` for `eth0`: manual IPv4
`192.168.4.35/24` and cloned MAC `ec:fa:03:00:c6:11`. **This replaces the
profile's existing IPv4 addresses and can interrupt connectivity.** The profile
is reactivated only if its settings or the active interface differ. An active
different profile on `eth0` is not replaced. After checking that the SGW route
is directly on `eth0`, the TBM replaces the neighbor entry for
`192.168.4.112` with `ec:fa:03:00:cb:11`. NetworkManager settings persist
across reboots; the neighbor entry is reapplied on each TBM startup. If setup
fails after changing the profile, the change is not automatically rolled back.
This setup requires `sudo`, `nmcli`, and `ip`.

Use `--skip-network-setup` to leave the network unchanged, including on a
different lab setup. On non-Raspberry Pi systems the automatic setup is
skipped. A custom `--local-ip` or `--sgw-ip` requires `--skip-network-setup`
on the Pi. `--interface` selects the capture interface and does not change the
automatic setup's `eth0` target.

For the configuration above, start the responder with the Pi address as both
DNS answer and endpoint:

```sh
sudo .venv/bin/python run.py --sgw-responder \
  --local-ip 192.168.4.35 --answer-ip 192.168.4.35 --endpoint-ip 192.168.4.35
```

The responder otherwise defaults to `10.187.104.92` for the answer and TCP
endpoint. Automatic network setup does not assign that address. To use it,
configure it separately and ensure the SGW has a route to it.

For manual setup, use `--skip-network-setup` and follow these steps:

1. Check the Pi's addresses, SGW route, and existing neighbor entry:

	```sh
	ip -br addr show dev eth0
	ip route get 192.168.4.112
	ip neigh show 192.168.4.112 dev eth0
	```

2. Confirm both Pi addresses are unused by other devices. If they are not
	already assigned to the Pi, add them temporarily. Use the correct prefix for
	your lab in place of `/24` if needed:

	```sh
	sudo ip addr add 192.168.4.35/24 dev eth0
	sudo ip addr add 10.187.104.92/32 dev eth0
	```

	Run only the commands for addresses that are missing. The SGW must use
	`192.168.4.35` as its DNS server and have a route to `10.187.104.92` via
	the Pi; DNS answers alone do not set up routing.

3. If a static ARP entry is needed and no entry already exists, first confirm
	the SGW is directly reachable on `eth0` and its MAC is correct, then add it:

	```sh
	sudo ip neigh add 192.168.4.112 lladdr ec:fa:03:00:cb:11 nud permanent dev eth0
	ip neigh show 192.168.4.112 dev eth0
	```

	This only maps the SGW IP to its MAC on the Pi; it does not assign an IP
	to the SGW or change DNS ports. If an entry already exists, inspect it rather
	than overwriting it. The Pi addresses and neighbor entry are temporary and
	may need to be restored after reboot or network reconfiguration.

4. Stop any previous responder using the same addresses and ports, then start
	the integrated responder:

	```sh
	sudo .venv/bin/python run.py --skip-network-setup --sgw-responder
	```

	Check for `DNS responder ready` and `TCP file receiver ready`. If a port is
	already in use, inspect its owner with `sudo ss -ltnup` before stopping it.

The default addresses and ports are:

| Traffic | Direction | Source | Destination |
| --- | --- | --- | --- |
| DNS query | SGW to Pi | `192.168.4.112`, SGW-selected UDP/TCP port | `192.168.4.35:53` UDP/TCP |
| DNS reply | Pi to SGW | `192.168.4.35:53` UDP/TCP | SGW query source IP and port |
| TCP/TLS | SGW to Pi | `192.168.4.112`, SGW-selected TCP port | `10.187.104.92:5000` TCP |
| Mapping observation, optional | SGW to Pi | SGW-selected TCP port | `192.168.4.35:2100` TCP |
| DoIP check, optional | Pi to SGW | Pi-selected TCP/UDP port | `192.168.4.112:13400` TCP/UDP |
| Firmware upload | Pi to SGW | Pi-selected TCP port | `192.168.4.112:8001` TCP |

In the observed capture the SGW used UDP source port `127` for DNS, so the
reply went from port `53` to port `127`; the responder replies to the actual
query source port rather than forcing `127`. Optional probes target SGW TCP
ports `13400`, `2100`, and `443`.

The TBM responds to `certmanager.stage.nafta.fcagsdp.com` with `10.187.104.92`,
TTL 300, and the sample DNS flags. It listens on `10.187.104.92:5000`; Linux
performs the TCP handshake. The SGW must connect to port 5000; DNS does not
change the destination port. Use `--tls-port 443` if the SGW expects port 443.
Without a certificate, the responder waits for a raw file from the configured
SGW IP. Send one file per TCP connection and close the sending side after the
last byte; the TBM saves it in `../Manifest` beside `TBM_SW` with a generated `sgw-*.bin`
name. Server firmware downloads remain in `DOWNLOAD_DIR` (normally
`/home/admin/Downloads`). Empty connections
do not create a file. An interrupted receive is discarded when the TBM stops or
the socket reports an error. A clean TCP close marks the end of the file, but
cannot prove that all intended bytes were sent: there is no length, checksum, or
application-level acknowledgement in this protocol. The sender must not wait
for an acknowledgement before closing its sending side.

The responder also starts a separate `tcpdump` capture in `../Logs` with
a timestamped filename; `--capture` overrides that path. The TBM monitor
keeps its own capture and log in the same folder.
Stopping the TBM stops the responder and both captures.
The previous spelling `--sgw-network` is also accepted, as are `--local-ip`,
`--answer-ip`, `--endpoint-ip`, and `--sgw-ip` for lab overrides. A listener
address must be assigned to the Pi before starting; a missing address, port
conflict, or insufficient permission causes startup to fail.

Optional responder settings include `--hostname`, `--record HOSTNAME=IP`,
`--dns-ttl`, `--interface`, `--capture`, `--tls-port`, `--listen-mapping`, and
`--probe`. Port probes actively connect to SGW ports 13400, 2100 and 443 and
are disabled unless requested. The mapping listener observes incoming data on
port 2100 but does not implement or reply using the ECU-mapping protocol.
`--interface` selects the dedicated SGW capture interface; set the existing
`CAPTURE_INTERFACE` environment variable separately for the TBM monitor capture.

To accept TLS, provide `--cert` and `--key` for a server certificate trusted by
the SGW. `--client-ca` additionally requires and verifies a client certificate.
The TLS observer records the HTTP method and path and responds with HTTP 501;
it is not an FMA API. Do not combine certificate options with `--tcp-only`.
The responder only answers the configured hostnames; although its sample DNS
flags advertise recursion, it does not resolve other names recursively. DNS
answers do not configure a route to the returned address.

After a manual setup, stop the TBM and remove only the temporary entries you
added for this test. These commands do not undo persistent NetworkManager
settings:

```sh
sudo ip neigh del 192.168.4.112 dev eth0
sudo ip addr del 10.187.104.92/32 dev eth0
sudo ip addr del 192.168.4.35/24 dev eth0
```

## Standalone SGW Diagnostic

The SGW diagnostic is independent of the TBM and uses a separate dependency
file. Install its Python dependency when using `--sample-dns-flags`:

```sh
.venv/bin/python -m pip install -r sgw_requirements.txt
```

Run the diagnostic separately on an isolated, authorized test network:

```sh
sudo .venv/bin/python sgw_network_test.py \
	--hostname certmanager.stage.nafta.fcagsdp.com \
	--answer-ip 10.187.104.92 --sample-dns-flags --dns-ttl 300 \
	--capture sgw-network-test.pcap
```

The diagnostic requires `tcpdump`, an available port 53, and the configured Pi
Ethernet address. It saves its own packet capture. The TBM monitor separately
captures and logs traffic; stopping either process does not stop the other. Do
not start both responders on the same addresses and ports at the same time.

Use `--cert` and `--key` with a server certificate trusted by the SGW to enable
the optional port 443 TLS listener. The returned DNS address must lead to the
listener for the SGW to reach it. DNS answers do not provide routing. The SGW
network service is a test responder, not a recursive DNS server or an FMA API.
DoIP routing activation and ECU mapping are not implemented. The Ethernet TBM's
existing firmware upload still requires a compatible receiver at port 8001.

To observe the TCP handshake while retaining the sample DNS answer, first ensure
`10.187.104.92` is not used by another device and that the network is isolated.
Temporarily assign it to the Pi, then start the TCP-only listener:

```sh
sudo ip addr add 10.187.104.92/32 dev eth0
sudo .venv/bin/python sgw_network_test.py \
	--hostname certmanager.stage.nafta.fcagsdp.com \
	--answer-ip 10.187.104.92 --sample-dns-flags --dns-ttl 300 \
	--tcp-only --endpoint-ip 10.187.104.92 --capture sgw-tcp-test.pcap
```

The SGW SYN should now receive a kernel-generated SYN-ACK from the Pi; after
the SGW's final ACK, the listener logs that the TCP 3-way handshake completed.
It may report a TLS ClientHello, but then closes without completing TLS or
responding to HTTP. After the test, remove the address only if it was added for
this test:

```sh
sudo ip addr del 10.187.104.92/32 dev eth0
```

To check the SGW's DoIP TCP port and request its vehicle identification on an
authorized test network, run:

```sh
sudo .venv/bin/python run.py --mode doip-check --doip-ip 192.168.4.112
```

This only checks TCP connectivity and performs a UDP identification request;
it does not activate routing, send UDS commands, or transfer firmware. A lack of
identification response does not by itself prove the TCP DoIP service is absent.

## Tests

Install both dependency files to run the combined tests, then run
`.venv/bin/python -m unittest test_sgw_network_test -v`.