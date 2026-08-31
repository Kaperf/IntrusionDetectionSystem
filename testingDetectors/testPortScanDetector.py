from models.NetworkEvent import NetworkEvent
from detectors.PortScanDetector import PortScanDetector
from stats.TrafficStats import TrafficStats

def create_event(timestamp : float, source_ip : str, destination_ip : str, destination_port : int, protocol = "tcp", tcp_flags = "syn"):
    return NetworkEvent(timestamp= timestamp, 
    source_ip= source_ip, 
    destination_ip= destination_ip,source_port= 50000+ int(timestamp),
    destination_port= destination_port,
    protocol= protocol, 
    tcp_flags= tcp_flags,
    packet_size = 60)
 
TEST_MANY_PORTS_ONE_HOST = [
    create_event(timestamp = 100,source_ip="192.168.1.50", destination_ip= "192.168.1.10", destination_port=20),
    create_event(timestamp = 102,source_ip="192.168.1.50", destination_ip= "192.168.1.10", destination_port=21),
    create_event(timestamp = 104,source_ip="192.168.1.50", destination_ip= "192.168.1.10", destination_port=22),
    create_event(timestamp = 106,source_ip="192.168.1.50", destination_ip= "192.168.1.10", destination_port=23),
    create_event(timestamp = 108,source_ip="192.168.1.50", destination_ip= "192.168.1.10", destination_port=24)
]
TEST_ONE_PORT_MANY_HOSTS = [
    create_event(timestamp = 100,source_ip="192.168.1.50", destination_ip= "192.168.1.10", destination_port=21),
    create_event(timestamp = 102,source_ip="192.168.1.50", destination_ip= "192.168.1.11", destination_port=21),
    create_event(timestamp = 104,source_ip="192.168.1.50", destination_ip= "192.168.1.12", destination_port=21),
    create_event(timestamp = 106,source_ip="192.168.1.50", destination_ip= "192.168.1.13", destination_port=21),
    create_event(timestamp = 108,source_ip="192.168.1.50", destination_ip= "192.168.1.14", destination_port=21)
]

TEST_FAST_SCAN = [
    create_event(timestamp = 300.0,source_ip="192.168.1.50", destination_ip= "192.168.1.10", destination_port=21),
    create_event(timestamp = 300.1,source_ip="192.168.1.50", destination_ip= "192.168.1.10", destination_port=22),
    create_event(timestamp = 300.2,source_ip="192.168.1.50", destination_ip= "192.168.1.10", destination_port=23),
    create_event(timestamp = 300.3,source_ip="192.168.1.50", destination_ip= "192.168.1.10", destination_port=24),
    create_event(timestamp = 300.4,source_ip="192.168.1.50", destination_ip= "192.168.1.10", destination_port=25)
]

TEST_SLOW_SCAN = [
    create_event(timestamp = 400,source_ip="192.168.1.50", destination_ip= "192.168.1.10", destination_port=21),
    create_event(timestamp = 420,source_ip="192.168.1.50", destination_ip= "192.168.1.10", destination_port=22),
    create_event(timestamp = 440,source_ip="192.168.1.50", destination_ip= "192.168.1.10", destination_port=23),
    create_event(timestamp = 460,source_ip="192.168.1.50", destination_ip= "192.168.1.10", destination_port=24),
    create_event(timestamp = 480,source_ip="192.168.1.50", destination_ip= "192.168.1.10", destination_port=25)
]

TEST_NORMAL_TRAFFIC = [
    create_event(timestamp = 500,source_ip="192.168.1.50", destination_ip= "192.168.1.10", destination_port=80),
    create_event(timestamp = 502,source_ip="192.168.1.50", destination_ip= "192.168.1.10", destination_port=443),
    create_event(timestamp = 504,source_ip="192.168.1.50", destination_ip= "192.168.1.10", destination_port=22),
]
#without response
TEST_UDP_SCAN = [
        create_event( 600, "192.168.1.100", "192.168.1.10", 53, protocol="udp", tcp_flags=None)
]
TEST_TCP_SYN = [
    create_event (700,"192.168.1.110","192.168.1.10",22,tcp_flags="ack")
]
TEST_DIFFERENT_SOURCES = [
    create_event(800, "192.168.1.1", "192.168.1.10", 20),
    create_event(802, "192.168.1.2", "192.168.1.10", 21),
    create_event(804, "192.168.1.3", "192.168.1.10", 22),
    create_event(806, "192.168.1.4", "192.168.1.10", 23),
    create_event(808, "192.168.1.5", "192.168.1.10", 25),
]
def main():
    detector = PortScanDetector(name="PortScan", 
    cooldown=0, 
    time_window=10, 
    unique_port_threshold=5, 
    syn_packet_threshold=5, destination_threshold=5,fast_scan_time_window=1, fast_scan_packet_threshold=5, slow_scan_time_window=120, slow_scan_port_threshold=5)
    stats = TrafficStats(stats_timeout=1)
    # print("=== UDP TEST ===")

    # for event in TEST_UDP_SCAN:
    #     print("is_tcp:", event.is_tcp())

    #     alert = detector.analyze(event=event, stats=stats)

    #     if alert is None:
    #         print("PASS - UDP ignored")
    #     else:
    #         print("FAIL - unexpected alert")
    #         print(alert.format_message())
    print("=== TEST_DIFFERENT_SOURCES ===")

    for event in TEST_DIFFERENT_SOURCES:
        alert = detector.analyze(event=event, stats=stats)

        if alert is not None:
            print(alert.format_message())

if __name__ == "__main__":
    main()