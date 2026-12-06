"""Start FileShield locally and open it in the default browser."""
from __future__ import annotations

import os
import socket
import threading
import time
import webbrowser

HOST = "127.0.0.1"
PORT = int(os.environ.get("PORT", "5000"))
URL = f"http://{HOST}:{PORT}/"


def open_browser_when_ready() -> None:
    for _ in range(60):
        try:
            with socket.create_connection((HOST, PORT), timeout=0.5):
                webbrowser.open(URL, new=2)
                return
        except OSError:
            time.sleep(0.25)
    print(f"FileShield is starting. Open {URL} in your browser.")


if __name__ == "__main__":
    from app import app

    threading.Thread(target=open_browser_when_ready, daemon=True).start()
    app.run(host=HOST, port=PORT, debug=False, use_reloader=False)
