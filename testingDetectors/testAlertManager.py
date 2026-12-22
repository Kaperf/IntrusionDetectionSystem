from alerts.AlertManager import AlertManager
from models.Alert import Alert
from tempfile import TemporaryDirectory
from pathlib import Path
import json

def main():
    with TemporaryDirectory() as directory:
        output_path = Path(directory) / "alerts/jsonl"

        manager = AlertManager(output_path=str(output_path))
        
        alert = Alert(timestamp=100.0, alert_type="PORT_SCAN", severity="high", source_ip="192.0.2.10",destination_ip="192.0.2.20", description="Test alert",evidence={"unique_ports": 50}, whois_information=None)

        manager.handle_alerts([alert, alert])

        lines = output_path.read_text(encoding="utf-8").splitlines()

        assert len(lines) == 2
        saved_alert = json.loads(lines[0])

        assert saved_alert == alert.to_dictionary()

        print("AlertManager: PASSED")
    
if __name__ == "__main__":
    main()