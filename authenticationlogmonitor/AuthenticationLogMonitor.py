from authenticationlogmonitor.LoginEvent import LoginEvent
from collections.abc import Callable
from datetime import datetime
from pathlib import Path
from threading import Event
import os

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
        self.file_identity = None

        self.running = False
        self.stop_event = Event()

    def start(self):
        if self.running:
            return
        #Checking if the file exists
        if not self.log_source.exists():
            raise ValueError(f"Log file does not exists: {self.log_source}")
        
        if not self.log_source.is_file():
            raise ValueError(f"Log source is not a file: {self.log_source}")
        #Making whole monitor running also making sure that it is starting from the last position: not ot analyze everything from beginning
        self.stop_event.clear()
        self.running = True

        try:    
            self.move_to_end()
            while not self.stop_event.is_set():
                new_entries = self.read_new_entries()
                for raw_entry in new_entries:
                    parsed_data = self.parse_new_entry(raw_entry= raw_entry)
                    if parsed_data is None:
                        continue
                    self.event_callback(parsed_data)
                self.stop_event.wait(0.5)
        finally:
            self.running = False
    
    def stop(self) -> None:
            self.stop_event.set()
        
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
        timestamp = self.parse_timestamp(parts)
        if timestamp is None:
            return None
        #Extracting authentication method:
        if "password" in raw_entry_lower:
            authentication = "password"
        elif "publickey" in raw_entry_lower:
            authentication = "publickey"
        else:
            authentication = None
        return LoginEvent(timestamp=timestamp, source_ip= source_ip, service= service, username= username, destination_ip= None, authentication= authentication, raw_message= raw_entry, success= success)

    def parse_timestamp(self, parts: list[str]) -> float | None:
        try:
            #ISO timestamp
            parsed_time = datetime.fromisoformat(parts[0])
            return parsed_time.timestamp()
        except (ValueError, IndexError):
            pass
        
        try:
            #Traditional syslog timestamp
            current_year = datetime.now().year
            date_string = (
                f"{current_year} "
                f"{parts[0]} {parts[1]} {parts[2]}"
            )
            parsed_time = datetime.strptime(date_string, "%Y %b %d %H:%M:%S")
            return parsed_time.timestamp()
        except(ValueError, IndexError):
            return None

    #Reading new diares beginning from the last save
    #Because of the log rotating we have to make a few if for checking if the file was replaced form last checking e.g the time has ended for its rotation
    #or the file was cut( in the same manner as above due to its time of rotation)
    def read_new_entries(self) -> list[str]:
        entries = []
        try:
            with self.log_source.open("rb") as file:
                file_stat = os.fstat(file.fileno())
                #st_dev - id of device, st_ino - numer of inode
                current_identity = file_stat.st_dev, file_stat.st_ino
                #Checking if the file was replaced:
                if current_identity != self.file_identity:
                    self.current_position = 0
                    self.file_identity = current_identity
                #Checking if the file was cut
                if file_stat.st_size < self.current_position:
                    self.current_position = 0
                file.seek(self.current_position)

                while True:
                    line_position = file.tell()
                    line = file.readline()

                    if not line:
                        break
                    #Wait for a complete log entry
                    if not line.endswith(b"\n"):
                        file.seek(line_position)
                        break
                    entries.append(line.decode("utf-8", errors = "replace"))
                self.current_position = file.tell()
        except FileNotFoundError:
            #File can temporarily disappear during rotation
            return []
        return entries
    #System making sure that it is only reading new events that are happening
    def move_to_end(self):
        with self.log_source.open("rb") as file:
            file_stat = os.fstat(file.fileno())
            self.file_identity = file_stat.st_dev, file_stat.st_ino
            file.seek(0,2)
            self.current_position = file.tell()