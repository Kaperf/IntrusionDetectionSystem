from models.Alert import Alert
from pathlib import Path
import json

class AlertManager:
    #Jsonl working analogically to json but everything is saved in one line
    def __init__(self, output_path : str ="logs/alerts.jsonl", print_to_console: bool = True):
        self.output_path = Path(output_path)
        self.print_to_console = print_to_console

        self.output_path.parent.mkdir(parents=True, exist_ok=True)
    
    def handle_alert(self, alert : Alert) -> None:
        self.save_alert(alert)
        if self.print_to_console:
            print(alert.format_message())
        
    def handle_alerts(self, alerts: list[Alert]) -> None:
        for alert in alerts:
            self.handle_alert(alert)
    
    def save_alert(self,alert : Alert) -> None:
        with self.output_path.open(mode="a", encoding="utf-8") as file:
            json_line = json.dumps(alert.to_dictionary(), ensure_ascii=False)
            file.write(json_line + "\n")