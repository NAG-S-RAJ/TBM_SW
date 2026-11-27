"""Run cancellable campaign workers and download firmware atomically."""

import json
import os
import threading

import requests


class CampaignStopped(Exception):
    """Raised inside a worker when its campaign cancellation event is set."""

    pass


class CampaignSocket:
    """Guard worker sends and checks with the campaign's stop event."""

    def __init__(self, websocket, stop_event):
        self.websocket = websocket
        self.stop_event = stop_event

    def check_active(self):
        if self.stop_event.is_set():
            raise CampaignStopped("Campaign stopped")

    def send(self, message):
        self.check_active()
        return self.websocket.send(message)


class CampaignControl:
    """Allow one campaign worker at a time and cancel it without blocking RX."""

    def __init__(self):
        self.lock = threading.Lock()
        self.active = None  # (campaign_id, stop_event) for the single running worker.

    def start(self, websocket, data, handler):
        campaign_id = data["campaign_id"]
        with self.lock:
            # Claim the single worker slot before starting a thread to avoid overlapping campaigns.
            if self.active is not None:
                websocket.send(json.dumps({
                    "type": "campaign_failed",
                    "campaign_id": campaign_id,
                    "reason": "Another campaign is still active on this vehicle"
                }))
                return
            stop_event = threading.Event()
            self.active = (campaign_id, stop_event)  # Reserve the slot before releasing the lock.

        def run():
            try:
                handler(CampaignSocket(websocket, stop_event))
            except CampaignStopped:
                print("Campaign stopped:", campaign_id)
            except Exception as error:
                print("Campaign failed:", campaign_id, error)
                if not stop_event.is_set():
                    try:
                        websocket.send(json.dumps({
                            "type": "campaign_failed",
                            "campaign_id": campaign_id,
                            "reason": str(error)
                        }))
                    except Exception:
                        pass
            finally:
                with self.lock:
                    if self.active == (campaign_id, stop_event):
                        self.active = None

        threading.Thread(target=run, daemon=True).start()  # Keep the WebSocket receive loop available for stop/ping messages.

    def stop(self, campaign_id=None):
        with self.lock:
            if self.active and (campaign_id is None or self.active[0] == campaign_id):
                self.active[1].set()

    def download(self, websocket, url, filepath):
        websocket.check_active()
        partial_path = filepath + ".part"  # Never expose an incomplete download as the final firmware image.
        try:
            with requests.get(url, stream=True, verify=False, timeout=(10, 10)) as response:  # Demo TLS verification is disabled here.
                response.raise_for_status()
                with open(partial_path, "wb") as firmware_file:
                    for chunk in response.iter_content(chunk_size=65536):
                        websocket.check_active()
                        if chunk:
                            firmware_file.write(chunk)
            websocket.check_active()
            # Replace the destination only after a complete download; cancellation preserves old files.
            os.replace(partial_path, filepath)
        finally:
            if os.path.exists(partial_path):
                os.remove(partial_path)