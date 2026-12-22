from authenticationlogmonitor.AuthenticationLogMonitor import AuthenticationLogMonitor
from tempfile import TemporaryDirectory
from pathlib import Path
from threading import Thread, Event
import time

def main():
    with TemporaryDirectory() as directory:
        log_path = Path(directory) / "auth_test.log"
        log_path.write_text("Old log entry\n")
        received_events = []
        event_received = Event()
        def handle_login(event):
            received_events.append(event)
            print(event.to_dictionary())
            event_received.set()
        monitor = AuthenticationLogMonitor (log_source= str(log_path), event_callback=handle_login)
        monitor_thread = Thread(target=monitor.start, daemon=True)
        monitor_thread.start()
        try:
            deadline = time.monotonic() + 3
            while monitor.current_position != log_path.stat().st_size:
                if time.monotonic() >= deadline:
                    raise RuntimeError("Monitor startup timeout")
                time.sleep(0.05)
            with log_path.open("a") as file:
                file.write("Dec 20 13:15:00 localhost sshd[1234]: "
                    "Failed password for invalid user testuser "
                    "from 192.0.2.10 port 54321 ssh2\n")
            if not event_received.wait(3):
                raise RuntimeError("No login event received")
        finally:
            monitor.stop()
            monitor_thread.join(timeout=3)
        print("Received events:", len(received_events))
        print("Thread stopped:", not monitor_thread.is_alive())

if __name__ == "__main__":
    main()

# We are creating a temporary  directory which will be authomatically deleted.
#Then another thread will execute monitor.