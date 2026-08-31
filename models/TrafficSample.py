from models.NetworkEvent import NetworkEvent

#Class for mantaining and displaying dada for TrafficSpikeDetector
class TrafficSample:
    def __init__(self,
    start_timestamp : float,
    end_timestamp : float | None = None
    ):
        self.start_timestamp = start_timestamp
        self.end_timestamp = end_timestamp
        self.packet_count = 0
        self.byte_count = 0
        self.connection_count = 0
        self.tcp_count = 0
        self.udp_count = 0
        self.unique_source_ips: set[str] = set()
    
    def add_event(self, event : NetworkEvent) -> None:
        
        self.packet_count += 1
        self.byte_count += event.packet_size
        
        self.unique_source_ips.add(event.source_ip)
        if event.is_tcp():
            self.tcp_count += 1
        if event.is_udp():
            self.udp_count += 1
        if event.is_syn_packet():
            self.connection_count += 1
    
    def get_unique_ips_count(self) -> int:
        return len(self.unique_source_ips)

    def get_duration(self) -> float | None:
        if self.end_timestamp is None:
            return None
        return self.end_timestamp - self.start_timestamp
    
    def close_timestamp(self, end_timestamp : float) -> None:
        self.end_timestamp = end_timestamp
    
    def to_dictionary(self) -> dict: 
        return {
            "start_timestamp" : self.start_timestamp,
            "end_timestamp" : self.end_timestamp,
            "packet_count" : self.packet_count,
            "byte_count" : self.byte_count,
            "unique_source_ips" : list(self.unique_source_ips),
            "unique_ips_count" : self.get_unique_ips_count(),
            "tcp_count" : self.tcp_count,
            "udp_count" : self.udp_count,
            "connection_count" : self.connection_count
        }
    #property -> using this as a attribute pole meaning rather than self.method() -> self.method
    @property
    def unique_source_count(self) ->int:
        return len(self.unique_source_ips)