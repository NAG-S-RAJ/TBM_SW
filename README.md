# TBM Software

`run.py` is the single TBM entry point. `server_com.py` handles server
registration, campaigns, downloads and progress; `sgw_com.py` handles SGW
Ethernet connectivity and firmware transfer. `campaign_control.py`,
`tbm_monitor.py`, `sgw_decoder.py` and the SGW network diagnostic provide
shared support. Server code remains in `FOTA_Server/FOTA_Server_v2.0`.

Create an environment and install the TBM dependencies:

```sh
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
```

From this directory, run the Ethernet TBM:

```sh
python3 run.py
```

`--mode linux` and `--mode windows` use the same TBM in simulation mode and
skip firmware transfer. `--simulate-transfer` also skips transfer in Ethernet
mode; progress and completion in simulation do not confirm an ECU update.

For the Raspberry Pi Ethernet TBM and SGW DNS diagnostic together, run only on
an isolated, authorized test network:

```sh
sudo .venv/bin/python run.py --mode ethernet --sgw-network
```

The network service requires `tcpdump`, `dnslib`, an available port 53 and the
configured Pi Ethernet address. It answers `certmanager.stage.nafta.fcagsdp.com`
with `10.187.104.92`, using a TTL of 300 and the sample DNS response flags.
It records a separate timestamped SGW network capture in the working directory.
The TBM monitor also records its own capture and logs. Stopping the TBM stops
the network service. The network service logs startup errors in the TBM monitor;
the TBM itself continues running if the service fails.

Network options can follow `--sgw-network`, for example:

```sh
sudo .venv/bin/python run.py --mode ethernet --sgw-network --answer-ip 192.168.4.35
```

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
sudo .venv/bin/python run.py --sgw-network --tcp-only --endpoint-ip 10.187.104.92
```

This accepts TCP on port 443 and reports data consistent with a TLS ClientHello,
then closes the connection without completing TLS or responding to HTTP. After
the test, remove the address only if it was added for this test:

```sh
sudo ip addr del 10.187.104.92/32 dev eth0
```

The standalone SGW diagnostic remains available through the master launcher:

```sh
sudo .venv/bin/python run.py --mode network --hostname certmanager.stage.nafta.fcagsdp.com
```

To check the SGW's DoIP TCP port and request its vehicle identification on an
authorized test network, run:

```sh
.venv/bin/python run.py --mode doip-check --doip-ip 192.168.4.112
```

This only checks TCP connectivity and performs a UDP identification request;
it does not activate routing, send UDS commands, or transfer firmware. A lack of
identification response does not by itself prove the TCP DoIP service is absent.

Run the diagnostic tests with `python3 -m unittest test_sgw_network_test -v`.