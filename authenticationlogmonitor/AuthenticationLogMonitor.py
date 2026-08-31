from authenticationlogmonitor.LoginEvent import LoginEvent
from collections.abc import Callable
from datetime import datetime
from pathlib import Path
import time
class AuthenticationLogMonitor:

    ACCEPTED_LOGIN_STATUS = (
        "Accepted password",
        "Accepted publickey"
    )
    FAILED_LOGIN_STATUS = (
        "Failed password",
        "Failed publickey",
    )    


    def __init__(self,
    log_source : str,
    event_callback: Callable[[LoginEvent], None]
    # supported_entries : list[str]
    ):
        if not log_source or not log_source.strip():
            raise ValueError("Path cannot be empty")
        self.log_source = Path(log_source)
        self.event_callback = event_callback   

        self.current_position = 0
        self.running = False

    def start(self):
        if self.running:
            return
        #Checking if the file exists
        if not self.log_source.exists():
            raise ValueError(f"Log file does not exists: {self.log_source}")
        
        if not self.log_source.is_file():
            raise ValueError(f"Log source is not a file: {self.log_source}")
        #Making whole monitor running also making sure that it is starting from the last position: not ot analyze everything from beginning
        self.running = True
        self.move_to_end()
        while self.running:
            new_entries = self.read_new_entries()
            for raw_entry in new_entries:
                parsed_data = self.parse_new_entry(raw_entry= raw_entry)
                if parsed_data is None:
                    continue
                self.event_callback(parsed_data)
            time.sleep(0.5)
    
    def stop(self) -> None:
            self.running = False
        
    #Method getting one line and getting all of information from it
    def parse_new_entry(self, raw_entry : str) -> LoginEvent | None:
        #Check if entry contains supported authentication information
        if any(status in raw_entry for status in self.ACCEPTED_LOGIN_STATUS):
            success = True
        elif any(status in raw_entry for status in self.FAILED_LOGIN_STATUS):
            success = False
        else:
            return None
        if "sshd" in raw_entry:
            service = "ssh"
        # elif "vsftpd" in raw_entry:
        #     service = "ftp"
        else:
            return None
        
        #Splitting whole data into smaller chunks to get info
        parts = raw_entry.split()
        raw_entry_lower = raw_entry.lower()
        #Extracting data for invalid user
        try:
            if "invalid user" in raw_entry_lower:
                invalid_index = parts.index("user")
                username = parts[invalid_index + 1]
            #Extracting data for username 
            else:
                for_index = parts.index("for")
                username = parts[for_index+1]
        except(ValueError, IndexError):
            return None
        #Extracting data for source_ip
        try:
            from_index = parts.index("from")
            source_ip = parts[from_index +1]
        except(ValueError, IndexError):
            return None
        #extracting timestamp and converting it to float
        try:
            current_year = datetime.now().year
            date_sting = f"{current_year} {parts[0]} {parts[1]} {parts[2]}"
            parsed_time = datetime.strptime(date_sting, "%Y %b %d %H:%M:%S")
            timestamp = parsed_time.timestamp()
        except(ValueError,IndexError):
            return None
        #Extracting authentication method:
        if "password" in raw_entry_lower:
            authentication = "password"
        elif "publickey" in raw_entry_lower:
            authentication = "publickey"
        else:
            authentication = None
        #For now making destination_ip None in future to make
        destination_ip = None
        return LoginEvent(timestamp=timestamp, source_ip= source_ip, service= service, username= username, destination_ip= destination_ip, authentication= authentication, raw_message= raw_entry, success= success)

    #Reading new diares beginning from the last save
    def read_new_entries(self) -> list[str]:

        with self.log_source.open(mode="r",encoding="utf-8",errors="ignore") as file:
            file.seek(self.current_position)
            new_entries = file.readlines()
            self.current_position = file.tell()

        return new_entries
    #System making sure that it is only reading new events that are happening
    def move_to_end(self):
        with self.log_source.open(mode = "r", encoding= "utf-8", errors= "ignore") as file:
            file.seek(0,2)
            self.current_position = file.tell()