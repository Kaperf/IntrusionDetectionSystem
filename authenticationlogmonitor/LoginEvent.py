class LoginEvent:
    def __init__(self,
    timestamp : float,
    source_ip : str,
    service : str,
    username : str,
    destination_ip : str | None,
    authentication : str | None,
    raw_message : str,
    success : bool):
        self.timestamp = timestamp
        self.source_ip = source_ip
        self.service = service.strip().lower()
        self.username = username
        self.success = success
        self.destination_ip = destination_ip
        self.authentication = (authentication.strip().lower() if authentication is not None else None)
        self.raw_message = raw_message
    
    def to_dictionary(self) -> dict:
        return{
            "timestamp": self.timestamp,
            "username": self.username,
            "source_ip": self.source_ip,
            "destination_ip": self.destination_ip,
            "service": self.service,
            "authentication": self.authentication,
            "raw_message": self.raw_message,
            "success": self.success
        }
        
    def is_success(self) -> bool:
        return self.success