import json
class Alert:
    AlarmTypes = (
        "PORT_SCAN", 
        "BRUTE_FORCE",
        "TRAFFIC_SPIKE",
        "ML_ANOMALY",
        "POSSIBLE_BRUTE_FORCE",
        "PASSWORD_SPRAYING")
    def __init__(self,
        timestamp : float,
        alert_type : str,
        severity : str,
        source_ip : str | None,
        destination_ip : str | None,
        description : dict, 
        evidence : str,
        whois_information : dict | None):
        self.timestamp = timestamp
        self.alert_type = alert_type
        self.severity = severity
        self.source_ip = source_ip
        self.destination_ip = destination_ip
        self.description = description
        self.evidence = evidence
        self.whois_information = whois_information
    def to_dictionary(self) -> dict:
        return {
            "timestamp" : self.timestamp,
            "alert_type" : self.alert_type,
            "severity" : self.severity,
            "source_ip" : self.source_ip,
            "destination_ip" : self.destination_ip,
            "description" : self.description,
            "evidence" : self.evidence,
            "whois_information" : self.whois_information
        }
    def to_json(self) -> str: 
        return json.dumps(self.to_dictionary(), indent=4, ensure_ascii=False)
    def format_message(self):
        return(
            f"[{self.severity.upper()}] {self.alert_type}\n"
            f"Source: {self.source_ip}\n"
            f"Destination: {self.destination_ip}\n"
            f"Description: {self.description}\n"
            f"Evidence: {self.evidence}"
)