from ml.FeatureExtractor import FeatureExtractor
from authenticationlogmonitor.LoginEvent import LoginEvent
from models.NetworkEvent import NetworkEvent
from models.TrafficSample import TrafficSample

def create_event(timestamp : float, source_ip : str, destination_ip : str, destination_port : int, protocol = "tcp", tcp_flags = "syn"):
    return NetworkEvent(timestamp= timestamp, 
    source_ip= source_ip, 
    destination_ip= destination_ip,source_port= 50000+ int(timestamp),
    destination_port= destination_port,
    protocol= protocol, 
    tcp_flags= tcp_flags,
    packet_size = 60)

def create_login(timestamp : float, source_ip : str,
    service : str,
    username : str,
    destination_ip : str ,
    authentication : str ,
    raw_message : str,
    success : bool):
    return LoginEvent(timestamp=timestamp, 
    source_ip= source_ip, 
    service= service, 
    username= username, 
    destination_ip= destination_ip, 
    authentication= authentication, 
    raw_message= raw_message, success= success )


start_events = [
    create_event(timestamp=300, source_ip="192.168.10.1", destination_ip="1.1.1.1", destination_port=3000),
    create_event(timestamp=301, source_ip="192.168.10.1", destination_ip="1.1.1.1", destination_port=3000),
    create_event(timestamp=302, source_ip="192.168.10.1", destination_ip="1.1.1.1", destination_port=3000),
    create_event(timestamp=302.5, source_ip="192.168.10.1", destination_ip="1.1.1.1", destination_port=3000, protocol="udp", tcp_flags=None),
    create_event(timestamp=302.75, source_ip="192.168.10.1", destination_ip="1.1.1.1", destination_port=3000, protocol="udp", tcp_flags=None),
]
start_logins = [
    create_login(timestamp=303, source_ip="192.168.10.1", destination_ip="1.1.1.1", service="ssh", username="root", authentication="password", raw_message=" ", success=True),
    create_login(timestamp=303.5, source_ip="192.168.10.1", destination_ip="1.1.1.1",  service="ssh", username="root", authentication="password", raw_message=" ", success=False),
]
end_events = [
    create_event(timestamp=321, source_ip="192.168.10.1", destination_ip="1.1.1.1", destination_port=3000),
    create_event(timestamp=322, source_ip="192.168.10.1", destination_ip="1.1.1.1", destination_port=3000),
    create_event(timestamp=322, source_ip="192.168.10.1", destination_ip="1.1.1.1", destination_port=3000),
    create_event(timestamp=322.5, source_ip="192.168.10.1", destination_ip="1.1.1.1", destination_port=3000, protocol="udp", tcp_flags=None),
    create_event(timestamp=322.75, source_ip="192.168.10.1", destination_ip="1.1.1.1", destination_port=3000, protocol="udp", tcp_flags=None),
]
ending_logins = [
    create_login(timestamp=323, source_ip="192.168.10.1", destination_ip="1.1.1.1", service="ssh", username="root", authentication="password", raw_message=" ", success=True),
    create_login(timestamp=323.5, source_ip="192.168.10.1", destination_ip="1.1.1.1",  service="ssh", username="root", authentication="password", raw_message=" ", success=False),
]

#TO test the changes of adding observed_at
def test():
    extractor = FeatureExtractor(sample_interval=5.0)
    extractor.tick(100.0)
    finished_samples = extractor.tick(115.0)
    print("Finished samples: ", len(finished_samples))
    for sample in finished_samples:
        print(sample.start_timestamp, sample.end_timestamp, sample.create_feature_vector())


def main():
    ending_event1 =     create_event(timestamp=306, source_ip="192.168.10.1", destination_ip="1.1.1.1", destination_port=3000)
    ending_event2 =     create_event(timestamp=326, source_ip="192.168.10.1", destination_ip="1.1.1.1", destination_port=3000)
    extractor = FeatureExtractor(sample_interval= 5)

    #First events)
    finished_samples = []
    for event in start_events:
        sample = extractor.add_network_event(event)
        finished_samples.extend(sample)
        # if sample is not None:
        #     print(sample.create_feature_vector())

    for login in start_logins:
        sample = extractor.add_login_event(login)
        finished_samples.extend(sample)
        # if sample is not None:
        #     print(sample.create_feature_vector())

    samples = extractor.add_network_event(ending_event1)
    finished_samples.extend(samples)
    # if sample is not None:
    #     print(sample.create_feature_vector())
        
    #Second events
    for event in end_events:
        sample = extractor.add_network_event(event)
        finished_samples.extend(sample)
        # if sample is not None:
        #     print(sample.create_feature_vector())
    
    for login in ending_logins:
        sample = extractor.add_login_event(login)
        finished_samples.extend(sample)
        # if sample is not None:
        #     print(sample.create_feature_vector())

    samples = extractor.add_network_event(ending_event2)
    finished_samples.extend(samples)
    # if sample is not None:
    #     print(sample.create_feature_vector())
    for sample in finished_samples:
        print(sample.create_feature_vector())
    
    
    
if __name__ == "__main__":
    # main()
    test()