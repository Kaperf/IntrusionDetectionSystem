class NetworkEvent:
    def __init__(self,
        timestamp : float,
        source_ip : str,
        destination_ip : str,
        source_port : int,
        destination_port : int,
        protocol : str,
        packet_size : int,
        tcp_flags : str | None 
    ):
        self.timestamp = timestamp
        self.source_ip = source_ip
        self.destination_ip = destination_ip
        self.source_port = source_port
        self.destination_port = destination_port
        self.protocol = protocol.strip().lower()
        self.packet_size = packet_size
        self.tcp_flags = (tcp_flags.strip().lower()  if tcp_flags is not None else None) #Checking if tcp flags is not none otherwise would cause an error
    def is_tcp(self) -> bool:
        return self.protocol == "tcp"
   
    def is_udp(self) -> bool:
        return self.protocol == "udp"
    
    def is_syn_packet(self) -> bool:
        return self.is_tcp() and self.tcp_flags is not None and "syn" in self.tcp_flags

    def to_dictionary(self) -> dict:
        return {
            "timestamp": self.timestamp,
            "source_ip": self.source_ip,
            "destination_ip": self.destination_ip,
            "source_port": self.source_port,
            "destination_port": self.destination_port,
            "protocol": self.protocol,
            "packet_size": self.packet_size,
            "tcp_flags": self.tcp_flags
        } 