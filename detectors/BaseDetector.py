from abc import ABC, abstractmethod
from models.NetworkEvent import NetworkEvent
from stats.TrafficStats import TrafficStats
from models.Alert import Alert
class BaseDetector(ABC):
    def __init__(self,
    name : str,
    cooldown : float,
    enabled: bool = True
    ):
        self.name = name
        self.enabled = enabled
        self.cooldown = cooldown
        #Dictonary ip: time
        self.last_alert_times: dict[tuple[str,str],float ] = {}    
    #Abstracy method for every inheritance to implement on its own
    @abstractmethod
    def analyze(self, event : NetworkEvent, stats : TrafficStats) -> Alert | None:
        pass
    #If current time - last time >= cooldown generate alert
    def should_generate_alert(self, source_ip : str, alert_type : str, current_time : float) -> bool:
        key = (source_ip, alert_type)

        if key not in self.last_alert_times:
            return True
        last_alert_time = self.last_alert_times[key]
        return current_time - last_alert_time >= self.cooldown
    #Marking the last time 
    def mark_alert_generated(self, source_ip : str, alert_type : str, current_time : float) -> None:
        key = (source_ip, alert_type)

        self.last_alert_times[key] = current_time
    