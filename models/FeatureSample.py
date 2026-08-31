from models.NetworkEvent import NetworkEvent
#Class analogically to Trafficsample however to train Isolation Forest
class FeatureSample:

    FEATURE_NAMES = ("packets_per_second",
    "bytes_per_second",
    "tcp_count",
    "udp_count",
    "syn_count",
    "unique_source_ips",
    "unique_destination_ips",
    "unique_destination_ports",
    "average_packet_size",
    "failed_logins")

    def __init__(self,
    start_timestamp : float,
    end_timestamp : float | None = None
    ):
        self.start_timestamp = start_timestamp
        self.end_timestamp = end_timestamp

        self.packet_count = 0
        self.byte_count = 0

        #In this moment connection_count = syn_count redundation of data is not needed
        # self.connection_count = 0
        self.tcp_count = 0
        self.udp_count = 0
        self.syn_count = 0
        #Everything below is different than trafficsample
        self.failed_logins = 0

        self.unique_source_ips: set[str] = set()
        self.unique_destination_ips: set[str] = set()
        self.unique_destination_ports: set[int] = set()
    

    def get_time_duration(self) -> float | None:
        if self.end_timestamp is None:
            return None 
        return self.end_timestamp - self.start_timestamp

    
    def close_timestamp(self, end_timestamp : float) -> None:
        self.end_timestamp = end_timestamp
    
    def add_failed_login(self, count : int = 1) -> None:
        self.failed_logins += count

    def add_event(self, event : NetworkEvent) -> None:
        self.packet_count += 1
        self.unique_source_ips.add(event.source_ip)
        self.unique_destination_ips.add(event.destination_ip)
        if event.destination_port is not None:
            self.unique_destination_ports.add(event.destination_port)

        self.byte_count += event.packet_size
        if event.is_tcp():
            self.tcp_count += 1
            if event.is_syn_packet():
                self.syn_count += 1
        if event.is_udp():
            self.udp_count += 1
        
    def create_feature_dictionary(self) -> dict[str,float] | None:
        duration = self.get_time_duration()
        if duration is None or duration <= 0:
            return None

        packets_per_second = self.packet_count / duration
        bytes_per_second = self.byte_count / duration
        if self.packet_count >0:
            average_packet_size = self.byte_count / self.packet_count
        else: 
            average_packet_size = 0.0

        return {
            "packets_per_second" : packets_per_second,
            "bytes_per_second" : bytes_per_second,
            "tcp_count" : self.tcp_count,
            "udp_count" : self.udp_count,
            "syn_count" : self.syn_count,
            "unique_source_ips" : len(self.unique_source_ips),
            "unique_destination_ips" : len(self.unique_destination_ips),
            "unique_destination_ports" : len(self.unique_destination_ports),
            "average_packet_size" : average_packet_size,
            "failed_logins" : self.failed_logins
        }


    def create_feature_vector(self) -> list | None:
        features = self.create_feature_dictionary()

        if features is None:
            return None
        return[ features[name] for name in self.FEATURE_NAMES]