from detectors.BaseDetector import BaseDetector
from models.Alert import Alert
from stats.SlidingWindows import SlidingWindow
from stats.TrafficStats import TrafficStats
from models.NetworkEvent import NetworkEvent
from authenticationlogmonitor.LoginEvent import LoginEvent
from collections import deque

class BruteForceDetector(BaseDetector):
    def __init__(self,
    name : str,
    cooldown : float,
    monitored_ports : list[int],
    attempt_threshold : int,
    time_window: float,
    password_spraying_threshold : int,
    failure_high_threshold : int,
    failure_medium_threshold : int,
    enabled: bool = True):
        super().__init__(name=name,cooldown= cooldown, enabled= enabled)
        self.monitored_ports = set(monitored_ports)
        self.time_window = time_window
        self.attempt_threshold = attempt_threshold
        self.sliding_window = SlidingWindow(self.time_window)
        #To analyze loginevent
        self.failed_attempts: dict[tuple[str,str],deque[LoginEvent]] = {}
        self.password_spraying_threshold = password_spraying_threshold
        self.failure_high_threshold = failure_high_threshold
        self.failure_medium_threshold = failure_medium_threshold

    def analyze(self, event : NetworkEvent, stats : TrafficStats) -> Alert | None:
        if not self.enabled:
            return None
        if not event.is_tcp():
            return None
        if not event.is_syn_packet():
            return None
        if event.destination_port not in self.monitored_ports:
            return None

        self.sliding_window.add_event(event)
        attempt_count = 0

        for stored_event in self.sliding_window.get_events():
            if stored_event.source_ip != event.source_ip:
                continue
            if stored_event.destination_ip != event.destination_ip:
                continue
            if stored_event.destination_port != event.destination_port:
                continue
            attempt_count += 1
            
        if attempt_count < self.attempt_threshold:
            return None

        alert_type= "POSSIBLE_BRUTE_FORCE"

        if not self.should_generate_alert(source_ip=event.source_ip, alert_type= alert_type, current_time= event.timestamp):
            return None


        alert = Alert(timestamp=event.timestamp,
        alert_type= alert_type,
        severity="medium",
        source_ip=event.source_ip,
        destination_ip= event.destination_ip,
        description="Large number of connection attempts to an authentication service",
        evidence=   
            {"destination_port": event.destination_port,
            "attempt_count": attempt_count,
            "time_window": self.time_window
            },
        whois_information=None
        )
        self.mark_alert_generated(event.source_ip, alert_type=alert_type, current_time=event.timestamp)
        return alert

    def analyze_login_event(self, event : LoginEvent) -> Alert | None:
        if not self.enabled:
            return None
        if event.success == True:
            self.handle_succesful_login(event)
            return None
        key = (event.source_ip, event.service)

        #Creating a empty dequeue for not existing key
        if key not in self.failed_attempts:
            self.failed_attempts[key] = deque()
        #Creating, adding and maintaining old deque
        attempts = self.failed_attempts[key]
        attempts.append(event)
        minimum_time = event.timestamp - self.time_window
        while (attempts and attempts[0].timestamp < minimum_time):
            attempts.popleft()

        #Creating a count of failed attetmpts and unique users that has tried to do so
        failure_count = len(attempts)
        unique_users  = {attempt.username for attempt in attempts}
        length_of_unique_users = len(unique_users)

        #Placeholder to later send as an alert
        description = None
        alert_type = None
        severity = None

        if len(unique_users) >= self.password_spraying_threshold:
            alert_type = "PASSWORD_SPRAYING"
            severity = "high"         
            description = (
                "Possible password spraying attack detected"
            )            
        elif failure_count >= self.failure_high_threshold:
            alert_type = "BRUTE_FORCE"
            severity = "high"
            description = (
                "High number of failed authentication attempts detected"
            )

        elif failure_count >= self.failure_medium_threshold:
            alert_type = "BRUTE_FORCE"
            severity = "medium"
            description = (
                "Multiple failed authentication attempts detected"
            )
        else:
            return None

        if not self.should_generate_alert(source_ip= event.source_ip, alert_type= alert_type,current_time=event.timestamp):
            return None

        alert = Alert(timestamp= event.timestamp, alert_type= alert_type, severity= severity, source_ip= event.source_ip, destination_ip= event.destination_ip, description=description, evidence={
            "service": event.service,
            "failure_count": failure_count,
            "length_unique_users": length_of_unique_users,
            "unique_users": list(unique_users),
            "time_window": self.time_window,
            "authentication": event.authentication
            },
            whois_information= None)
        self.mark_alert_generated(source_ip = event.source_ip,alert_type= alert_type, current_time=event.timestamp)
        return alert

    #Managing successful logins 
    def handle_succesful_login(self, event : LoginEvent) -> None:
        key = (event.source_ip, event.service)

        if key not in self.failed_attempts:
            return None

        attempts  = self.failed_attempts[key]

        remaining_attempts = deque(failed_event for failed_event in attempts if failed_event.username != event.username)
        #Overwriting for key new deque
        self.failed_attempts[key] = remaining_attempts