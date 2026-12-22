from models.NetworkEvent import NetworkEvent
from pyshark.packet.packet import Packet

class PacketParser:
    @staticmethod
    def parse(raw_packet : Packet) -> NetworkEvent | None:
        try:
            #Extracting ip addresses
            ip_addresses = PacketParser.extract_ip_address(raw_packet)
            if ip_addresses is None:
                return None
            #Extracting protocol
            protocol = PacketParser.extract_protocol(raw_packet)
            if protocol is None:
                return None
            #Extracting ports
            ports = PacketParser.extract_ports(raw_packet, protocol)
            if ports is None:
                return None
            #ASsigning values
            flags = PacketParser.extract_tcp_flags(raw_packet,protocol)            
            source_ip, destination_ip = ip_addresses
            source_port, destination_port = ports
            return NetworkEvent(timestamp=float(raw_packet.sniff_timestamp),
            source_ip=source_ip, destination_ip= destination_ip, source_port= source_port, destination_port= destination_port,
            protocol= protocol, packet_size=int(raw_packet.length),tcp_flags= flags)
        except(AttributeError,ValueError,TypeError):
            return None

    @staticmethod
    def extract_ip_address(raw_packet : Packet) -> tuple[str,str] | None:
        if "IP" in raw_packet:
            return raw_packet.ip.src, raw_packet.ip.dst
        if "IPV6" in raw_packet:
            return raw_packet.ipv6.src, raw_packet.ipv6.dst
        return None

    #Parser is automitically rejecting ICMP, ARP, protocols without UDP/TCP, Packets that isnt currently supported
    @staticmethod
    def extract_ports(raw_packet : Packet, protocol : str) -> tuple[int,int] | None:
        if protocol == "tcp":
            source_port = int(raw_packet.tcp.srcport) 
            destination_port = int(raw_packet.tcp.dstport)
            return source_port, destination_port
        if protocol == "udp":
            source_port = int(raw_packet.udp.srcport)
            destination_port = int(raw_packet.udp.dstport)
            return source_port, destination_port
        return None
        
    @staticmethod
    def extract_protocol(raw_packet : Packet) -> str | None:
        if "TCP" in raw_packet:
            return "tcp"
        if "UDP" in raw_packet:
            return "udp"
        return None

    @staticmethod 
    def extract_tcp_flags(raw_packet : Packet,protocol : str) -> str | None:
        if protocol != "tcp":
            return None
        flags = []
        flag_fields = {
            "flags_syn" : "syn",
            "flags_ack" : "ack",
            "flags_fin" : "fin",
            "flags_reset" : "rst",
            "flags_push" : "psh",
            "flags_urg" : "urg"
        } 
        #Take the pole name from pyshark -> check its value -> if 1 add it to a list
        for field_name, flag_name in flag_fields.items():
            field_value =   getattr(raw_packet.tcp, field_name, "0")
            #Tshark actually represents a syn packet as a TRUE rathter than 1
            if str(field_value).strip().lower() in ("1","true"):
                flags.append(flag_name)
        
        if not flags:
            return None
        return ",".join(flags)