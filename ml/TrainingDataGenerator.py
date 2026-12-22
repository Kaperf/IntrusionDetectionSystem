from models.FeatureSample import FeatureSample
from ml.TrainingDataWriter import TrainingDataWriter
import numpy as np

class TrainingDataGenerator:
    def __init__(self, 
                sample_interval : float = 5.0,
                random_state : int = 317):
        self.sample_interval = sample_interval
        self.rng = np.random.default_rng(random_state)

    def generate_sample(self, start_timestamp : float) -> FeatureSample:
        sample = FeatureSample(start_timestamp = start_timestamp, end_timestamp =start_timestamp + self.sample_interval)
        #Just an assumption of 50 packets per second with dev of 10
        #Picked normal's distrubution because: The values are oscilating. 
        packets_per_second = max(0, self.rng.normal(50,10))        
        #Poison's distribution is naming amount of occuring happening in a certain time frame with assumption of independence of thins happening and also stable intensivity
        #Another assumption
        sample.packet_count = int(self.rng.poisson(packets_per_second*self.sample_interval))

        #TCP AND UDP
        #Picking binomial because pof tcp/udp packet we can assume will happen with certain probability
        sample.tcp_count = int(self.rng.binomial(sample.packet_count,0.8))
        remaining_packtes = sample.packet_count - sample.tcp_count
        sample.udp_count = int(self.rng.binomial(remaining_packtes, 0.9))
        sample.syn_count = int(self.rng.binomial(sample.tcp_count, 0.05))

        #Sizes of packets
        #Making assumption that avg size will be 500 (loc), scale = std.dev
        packet_sizes = self.rng.normal(loc = 500, scale = 150, size=sample.packet_count)
        #Clipping those values that are out of certain order
        packet_sizes = np.clip(packet_sizes, 64, 1518)
        #Summing all bytes
        sample.byte_count = int(np.rint(packet_sizes).sum())

        #Counts of packets
        #Picking 3 distincts ip sources and 8  destination ips
        if sample.packet_count > 0:
            source_ip_count = int(self.rng.integers(1,min(3,sample.packet_count) + 1)) #
            destination_ip_count = int(self.rng.integers(1,min(8,sample.packet_count)+1)) # The min() is avoiding situation generating more than established value

            sample.unique_source_ips = {f"192.0.2.{i+1}" for i in range(source_ip_count)}
            sample.unique_destination_ips = {f"198.51.100.{i+1}" for i in range(destination_ip_count)}
            common_ports = [53,80,443,123,22,8080]
            transport_packets = sample.tcp_count+sample.udp_count
            if transport_packets > 0:
                port_count = int(self.rng.integers(1, min(len(common_ports), transport_packets) + 1)) #+1 number because rng doesnt take the upper value
                #The program is choosing between sets of False and True, the replace parameter means "bez zwracania"
                sample.unique_destination_ports = set(self.rng.choice(common_ports,size=port_count,replace=False).tolist())
        
        #Failed logins
        sample.failed_logins = int(self.rng.poisson(0.05))
        return sample

    def generate_training_data(self, path: str, number_of_samples : int = 300, start_timestamp: float = 0.0) -> None:
        #With 300 samples we will generater 25 minutes of Network work
        writer = TrainingDataWriter(path)
        current_timestamp = start_timestamp
        for i in range(number_of_samples):
            sample = self.generate_sample(current_timestamp)
            writer.write_sample(sample)
            current_timestamp += self.sample_interval
    
if __name__ == "__main__":
    generator = TrainingDataGenerator()
    generator.generate_training_data(path= "ml/data/synthetic_training.csv", number_of_samples= 300)