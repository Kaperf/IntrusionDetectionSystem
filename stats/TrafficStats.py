from models.NetworkEvent import NetworkEvent
#TrafficStats is meant for rather than in SlidingWindows remembering/updating events to remember statistics e.g last seen, first seen, number of times that is has appeared
class TrafficStats:
    def __init__(self, stats_timeout : float): 
        # ip address: bytes, visited ports[list], syn_count, connection_port, first_seen, last_seen
        self.statistics : dict[str, dict] = {} #
        self.stats_timeout = stats_timeout
    def update(self, event : NetworkEvent):
        ip = event.source_ip
        #First appearing ip address
        if ip not in self.statistics:
            self.statistics[ip] = {
                "packet_count": 1,
                "byte_count" : event.packet_size,
                "visited_ports": {event.destination_port},
                "syn_count": 1 if event.is_syn_packet() else 0,
                "connection_count": 1 if event.is_syn_packet() else 0,
                "ssh_connection_attempts": 1 if event.destination_port == 22 and event.is_syn_packet() else 0,
                "failed_logins": 0,
                "first_seen" : event.timestamp,
                "last_seen" : event.timestamp
            }
        #Appearing a some ammount of times
        else:
            stats = self.statistics[ip]
            stats["packet_count"] += 1
            stats["byte_count"] += event.packet_size
            stats["visited_ports"].add(event.destination_port)

            if event.is_syn_packet():
                stats["syn_count"] += 1
                stats["connection_count"] += 1
            if event.destination_port == 22 and event.is_syn_packet():
                stats["ssh_connection_attempts"] += 1
            
            stats["last_seen"] = event.timestamp

        #Method for registering failed logins
        def register_failed_logins(self, ip : str) -> None:
            if ip in self.statistics:
                self.statistics[ip]["failed_logins"] +=1
        #Returning a dict/ None to not get error
        def get_stats_for_ip(self, ip : str) -> dict | None:
            return self.statistics[ip]
        #Reseting expired statistics
        #Creating list -> Checking if the value has lost its value for time -> poping
        def reset_expired(self, current_time : float) -> None:
            expired_ips = []
            for ip in self.statistics:
                last_time = self.statistics[ip]["last_seen"]
                if current_time - last_time > stats_timeout:
                    expired_ips.append(ip)
            for ip in expired_ips:
                self.statistics.pop[ip]
        #Creating snapshots if needed in future
        #Rather than saving everyport and first_seen and last_seen we are just making unique_prots and whole activity_duration
        def create_snapshot(self) -> dict[str, dict]:
            snapshots: dict[str, dict] = {}
            for ip in self.statistics:
                current_statistic = self.statistics[ip]

                unique_ports = len(current_statistic["visited_ports"])

                activity_duration = current_statistic["last_seen"] - current_statistic["first_seen"]
                snapshots[ip] = {
                    "packet_count": current_statistic["packet_count"],
                    "byte_count": current_statistic["byte_count"],
                    "unique_ports": unique_ports,
                    "connection_count": current_statistic["connection_count"],
                    "ssh_connection_attempts": current_statistic["ssh_connection_attempts"],
                    "failed_logins" : current_statistic["failed_logins"],
                    "activity_duration": activity_duration
                }
            return snapshots