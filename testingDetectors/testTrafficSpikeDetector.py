from detectors.TrafficSpikeDetector import TrafficSpikeDetector
from models.TrafficSample import TrafficSample
from models.Alert import Alert
from models.NetworkEvent import NetworkEvent
from stats.TrafficStats import TrafficStats

def create_event(timestamp : float, source_ip : str, destination_ip : str = "1.1.1.1", destination_port : int = 22, protocol = "tcp", tcp_flags = "syn", packet_size : int = 60):
    return NetworkEvent(timestamp= timestamp, 
    source_ip= source_ip, 
    destination_ip= destination_ip,source_port= 50000+ int(timestamp),
    destination_port= destination_port,
    protocol= protocol, 
    tcp_flags= tcp_flags,
    packet_size = packet_size)

#Creating mupltiple packets
def create_tcp_sample(
    start_timestamp: float,
    packet_count: int,
    packet_size: int = 60,
    unique_sources: int = 2
):
    events = []
    if packet_count == 1:
        step = 0
    else:
        step = 4/ (packet_count -1 )

    for i in range(packet_count):
        events.append(create_event(timestamp= start_timestamp+i * step, source_ip=f"192.168.1.{10+(i%unique_sources)}", packet_size=packet_size))
    return events
#To make the testes faster to implement 
def run_events(detector, events):
    stats = TrafficStats(stats_timeout=5)
    alerts = []

    for event in events:
        alert= detector.analyze(event=event, stats=stats)
        if alert is not None:
            alerts.append(alert)
    return alerts


def create_detector(
    cooldown=1,
    history_duration=120
):
    return TrafficSpikeDetector(
        name="TrafficSpike",
        cooldown=cooldown,
        sample_interval=5,
        history_duration=history_duration,
        minimum_sample=5,
        multiplier_threshold=3,
        standard_deviation_factor=3
    )

def test_normal_traffic():
    detector = create_detector()
    events = []

    for start in [100,106,112,118,124,130]:
        events.extend(create_tcp_sample(start_timestamp=start, packet_count=5))
    #Finishing the sample  in 130
    events.append(create_event(136,"192.168.1.10"))

    alerts = run_events(detector=detector, events=events)
    if len(alerts) == 0:
        print("PASS - normal traffic ignored")
    else:
        print("FAIL - normal traffic generated alert")

def test_small_increase():
    detector = create_detector()
    events = []

    counts = [10,11,9,10,10,11]
    starts = [200,206,212,218,224,230]
    for start, count in zip(starts,counts):
        events.extend(create_tcp_sample(start_timestamp=start, packet_count = count))
    
    #Once again Ending the sample
    events.append(create_event(236, "192.168.1.10"))
    alerts = run_events(detector, events)

    if len(alerts) == 0:
        print("PASS - small increase ignored")
    else:
        print("FAIL - small increase generated alert")

def test_cooldown():
    detector = create_detector(cooldown=20)
    events = []

    #baseline
    counts = [4,5,5,4,5]
    starts = [300,306,312,318,324]

    for start, count in zip(starts,counts):
        events.extend(create_tcp_sample(start_timestamp=start,packet_count=count))
    #First spike
    events.extend(create_tcp_sample(start_timestamp=330,packet_count=20,unique_sources=10))
    #Second even bigger spike
    events.extend(create_tcp_sample(start_timestamp=336, packet_count=50, unique_sources=20))
    #ending the second spike
    events.append(create_event(342, "192.168.1.10"))

    alerts = run_events(detector=detector, events= events)

    print("Generated alerts: ", len(alerts))
    
    if(len(alerts)==1):
        print("PASS - cooldown blocked second alert")
    else:
        print("FAIL - expected exactly 1 alert")

def test_history_expiration():

    detector = create_detector(
        history_duration=20
    )

    samples = [
        TrafficSample(0, 5),
        TrafficSample(5, 10),
        TrafficSample(10, 15),
        TrafficSample(25, 30),
        TrafficSample(35, 40)
    ]

    for sample in samples:
        detector.add_to_history(sample)

    remaining = [
        sample.end_timestamp
        for sample in detector.history
    ]

    print("Remaining samples:", remaining)

    if remaining == [30, 40]:
        print("PASS - expired samples removed")
    else:
        print("FAIL - history expiration incorrect")

def test_mixed_tcp_udp():
    detector = create_detector()

    events = [
        # TCP SYN
        create_event(
            500,
            "192.168.1.10",
            protocol="tcp",
            tcp_flags="syn"
        ),

        # UDP
        create_event(
            501,
            "192.168.1.20",
            protocol="udp",
            tcp_flags=None
        ),

        # TCP ACK
        create_event(
            502,
            "192.168.1.30",
            protocol="tcp",
            tcp_flags="ack"
        ),

        # UDP
        create_event(
            503,
            "192.168.1.20",
            protocol="udp",
            tcp_flags=None
        ),

        # TCP SYN
        create_event(
            504,
            "192.168.1.10",
            protocol="tcp",
            tcp_flags="syn"
        ),

        # ending sample
        create_event(
            506,
            "192.168.1.40"
        )
    ]

    run_events(detector, events)
    sample = detector.history[0]
    print(sample.to_dictionary())

    correct = (
        sample.packet_count == 5
        and sample.tcp_count == 3
        and sample.udp_count == 2
        and sample.connection_count == 2
        and sample.unique_source_count == 3
    )

    if correct:
        print("PASS - TCP/UDP counters correct")
    else:
        print("FAIL - TCP/UDP counters incorrect")

def test_byte_count_only_spike():

    detector = create_detector()

    events = []

    # 5 baseline samples
    for start in [600, 606, 612, 618, 624]:
        events.extend(
            create_tcp_sample(
                start_timestamp=start,
                packet_count=5,
                packet_size=60,
                unique_sources=2
            )
        )

    # dokładnie 5 pakietów - tak samo jak baseline,
    # ale każdy jest 10x większy
    events.extend(
        create_tcp_sample(
            start_timestamp=630,
            packet_count=5,
            packet_size=600,
            unique_sources=2
        )
    )

    # zamyka spike
    events.append(
        create_event(636, "192.168.1.10")
    )

    alerts = run_events(detector, events)

    if not alerts:
        print("FAIL - byte spike was not detected")
        return

    alert = alerts[0]

    reasons = alert.evidence["reasons"]

    print("Reasons:", reasons)

    if reasons == ["byte_count"]:
        print("PASS - byte-count-only spike detected")
    else:
        print(
            "FAIL - unexpected metrics detected:",
            reasons
        )

#Before the Changes
TEST_IS_WORKING= [
    create_event(timestamp=100,source_ip="192.168.1.10",destination_ip="1.1.1.1",destination_port=22),
    create_event(timestamp=101,source_ip="192.168.1.10",destination_ip="1.1.1.1",destination_port=22),
    create_event(timestamp=102,source_ip="192.168.1.20",destination_ip="1.1.1.1",destination_port=22),
    create_event(timestamp=103,source_ip="192.168.1.30",destination_ip="1.1.1.1",destination_port=22),
    create_event(timestamp=104,source_ip="192.168.1.30",destination_ip="1.1.1.1",destination_port=22),
    create_event(timestamp=106,source_ip="192.168.1.40",destination_ip="1.1.1.1",destination_port=22)
]
TEST_STATISTICAL_SPIKE = [
        # SAMPLE 1: 100-105 -> 4 packets
    create_event(100, "192.168.1.10", "1.1.1.1", 22),
    create_event(101, "192.168.1.20", "1.1.1.1", 22),
    create_event(102, "192.168.1.10", "1.1.1.1", 22),
    create_event(103, "192.168.1.20", "1.1.1.1", 22),

    # timestamp 106 closes sample 1 and starts sample 2

    # SAMPLE 2: 106-111 -> 5 packets
    create_event(106, "192.168.1.10", "1.1.1.1", 22),
    create_event(107, "192.168.1.20", "1.1.1.1", 22),
    create_event(108, "192.168.1.10", "1.1.1.1", 22),
    create_event(109, "192.168.1.20", "1.1.1.1", 22),
    create_event(110, "192.168.1.10", "1.1.1.1", 22),

    # SAMPLE 3: 112-117 -> 4 packets
    create_event(112, "192.168.1.10", "1.1.1.1", 22),
    create_event(113, "192.168.1.20", "1.1.1.1", 22),
    create_event(114, "192.168.1.10", "1.1.1.1", 22),
    create_event(115, "192.168.1.20", "1.1.1.1", 22),

    # SAMPLE 4: 118-123 -> 5 packets
    create_event(118, "192.168.1.10", "1.1.1.1", 22),
    create_event(119, "192.168.1.20", "1.1.1.1", 22),
    create_event(120, "192.168.1.10", "1.1.1.1", 22),
    create_event(121, "192.168.1.20", "1.1.1.1", 22),
    create_event(122, "192.168.1.10", "1.1.1.1", 22),

    # SAMPLE 5: 124-129 -> 4 packets
    create_event(124, "192.168.1.10", "1.1.1.1", 22),
    create_event(125, "192.168.1.20", "1.1.1.1", 22),
    create_event(126, "192.168.1.10", "1.1.1.1", 22),
    create_event(127, "192.168.1.20", "1.1.1.1", 22),

    # SAMPLE 6: SPIKE
    # Event 130 closes sample 5 AND becomes first packet
    # of the spike sample.
    create_event(130.0, "192.168.1.1", "1.1.1.1", 22),
    create_event(130.1, "192.168.1.2", "1.1.1.1", 22),
    create_event(130.2, "192.168.1.3", "1.1.1.1", 22),
    create_event(130.3, "192.168.1.4", "1.1.1.1", 22),
    create_event(130.4, "192.168.1.5", "1.1.1.1", 22),
    create_event(130.5, "192.168.1.6", "1.1.1.1", 22),
    create_event(130.6, "192.168.1.7", "1.1.1.1", 22),
    create_event(130.7, "192.168.1.8", "1.1.1.1", 22),
    create_event(130.8, "192.168.1.9", "1.1.1.1", 22),
    create_event(130.9, "192.168.1.10", "1.1.1.1", 22),

    create_event(131.0, "192.168.1.1", "1.1.1.1", 22),
    create_event(131.1, "192.168.1.2", "1.1.1.1", 22),
    create_event(131.2, "192.168.1.3", "1.1.1.1", 22),
    create_event(131.3, "192.168.1.4", "1.1.1.1", 22),
    create_event(131.4, "192.168.1.5", "1.1.1.1", 22),
    create_event(131.5, "192.168.1.6", "1.1.1.1", 22),
    create_event(131.6, "192.168.1.7", "1.1.1.1", 22),
    create_event(131.7, "192.168.1.8", "1.1.1.1", 22),
    create_event(131.8, "192.168.1.9", "1.1.1.1", 22),
    create_event(131.9, "192.168.1.10", "1.1.1.1", 22),

    #Belonging to the next sample meaning ending the previous one
    create_event(136, "192.168.1.50", "1.1.1.1", 22),

]
# def main():
#     detector = TrafficSpikeDetector(name= "TrafficSpike", cooldown=1, sample_interval=5, history_duration=120, minimum_sample=5, multiplier_threshold=3, standard_deviation_factor=3)
#     stats = TrafficStats(stats_timeout=5)

#     #Devugging
#     print("RUNNING FILE:", __file__)
#     print("NUMBER OF EVENTS:", len(TEST_STATISTICAL_SPIKE))
#     for event in TEST_STATISTICAL_SPIKE[:6]:
#         print(event.timestamp, event.source_ip)
#     #Test
#     for event in TEST_STATISTICAL_SPIKE:
#         alert = detector.analyze(event=event,stats=stats)
#         # print("History length: ", len(detector.history))
#         if alert is not None:
#             print(alert.format_message())

#     print("\n=====HISTORY=====")
#     for sample in detector.history:
#         print(sample.to_dictionary())

def main():
    print("\n=== NORMAL TRAFFIC ===")
    test_normal_traffic()

    print("\n=== SMALL INCREASE ===")
    test_small_increase()

    print("\n=== COOLDOWN ===")
    test_cooldown()

    print("\n=== HISTORY EXPIRATION ===")
    test_history_expiration()

    print("\n=== TCP / UDP ===")
    test_mixed_tcp_udp()

    print("\n=== BYTE COUNT SPIKE ===")
    test_byte_count_only_spike()

if __name__ == "__main__":
    main()