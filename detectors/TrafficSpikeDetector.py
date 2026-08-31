from detectors.BaseDetector import BaseDetector
from models.NetworkEvent import NetworkEvent
from stats.TrafficStats import TrafficStats
from models.TrafficSample import TrafficSample
from collections import deque
from models.Alert import Alert
import numpy as np

class TrafficSpikeDetector(BaseDetector):
    def __init__(
        self,
        name : str,
        cooldown : float,
        sample_interval : float,
        history_duration : float,
        minimum_sample : int,
        multiplier_threshold : float,
        standard_deviation_factor : float,
        current_sample : TrafficSample | None = None,
        current_sample_start : float | None = None,
        enabled: bool = True
    ):
        super().__init__(name=name,cooldown=cooldown, enabled=enabled)
        self.sample_interval = sample_interval
        self.history_duration = history_duration
        self.minimum_sample = minimum_sample
        #To Calculate possible attack
        self.standard_deviation_factor = standard_deviation_factor
        self.multiplier_threshold = multiplier_threshold
        self.history : deque[TrafficSample] = deque()
        self.current_sample = current_sample
        self.current_sample_start = current_sample_start

    #To secure possible Attribute error in calculating mean and average
    VALID_METRICS = (
        "packet_count",
        "byte_count",
        "connection_count",
        "tcp_count",
        "udp_count", 
        "unique_source_count" #why property was impleented in trafficsample.py
    )

    def analyze(self, event: NetworkEvent, stats : TrafficStats) -> Alert | None:
        if not self.enabled:
            return None
        #If sample is empty
        if self.current_sample is None:
            self.current_sample = TrafficSample(start_timestamp=event.timestamp)
            self.current_sample_start = event.timestamp
            self.current_sample.add_event(event=event)
            return None
        #IF event belongs to the sample
        if event.timestamp - self.current_sample_start < self.sample_interval:
            self.current_sample.add_event(event=event)
            return None
        #The sample has finished
        finished_sample = self.current_sample
        finished_sample.close_timestamp(self.current_sample_start+self.sample_interval)
        #Removing outdated baseline before analysing current
        self.remove_expired(current_timestamp=finished_sample.end_timestamp)

        alert, is_anomalous = self.analyze_finished_sample(finished_sample)
        if not is_anomalous:
            self.add_to_history(finished_sample)
        #Creating new sample
        self.current_sample = TrafficSample(start_timestamp= event.timestamp)
        self.current_sample_start = event.timestamp
        self.current_sample.add_event(event=event)
        return alert

    #Adding to history but also removing older data
    def add_to_history(self, sample : TrafficSample) -> None:
        self.history.append(sample)
        self.remove_expired(current_timestamp=sample.end_timestamp)

    #Removing expired to create space for newer ones
    def remove_expired(self, current_timestamp : float) -> None:
        if not self.history:
            return
        minimum_timestamp = current_timestamp - self.history_duration

        while(self.history and self.history[0].end_timestamp < minimum_timestamp):
            self.history.popleft()
    
    # def update_current_sample(self, event : NetworkEvent) -> TrafficSample | None:
    #     if self.current_sample is None:
    #         sample = TrafficSample(event.timestamp)
    #         sample.add_event(event=event)
    #         return sample
    #     else:
    #         self.current_sample.add_event(event=event)
    #         return None
    
    #To alter the possible distortion in mean and std -> adding a tuple with boolean to secure the possibility of making data of spikes unsafe and easily changed
    def analyze_finished_sample(self, sample : TrafficSample) -> tuple[Alert | None, bool]:
        lenghth_of_history = len(self.history)
        if lenghth_of_history < self.minimum_sample:
            return None, False
        reasons = []
        evidence = {}
        for parameter in self.VALID_METRICS:
            current_value = getattr(sample, parameter)
            std = self.std_number_of_for_parameter(parameter)
            mean = self.mean_number_of_for_parameter(parameter)
            #z = (x- mi) / sigma -> | if e.g std = 3 -> z>3 -> (x-mi ) /sigma >3 -> x- mi > 3sigma x> mi + 3sigma
            statistical_threshold = mean+ self.standard_deviation_factor* std
            multiplier_threshold = mean * self.multiplier_threshold

            evidence[parameter] = {
                "current" : current_value,
                "mean" : mean,
                "std" : std,
                "statistical_threshold" : statistical_threshold,
                "multiplier_threshold" : multiplier_threshold
            }
        
            if current_value > statistical_threshold or current_value >multiplier_threshold:
                reasons.append(parameter)
        
        if not reasons:
            return None, False
        
        if not self.should_generate_alert(source_ip="Global", alert_type="TRAFFIC_SPIKE", current_time=sample.end_timestamp):
            return None, True
        
        alert = Alert(timestamp=sample.end_timestamp, alert_type="TRAFFIC_SPIKE", severity="high", source_ip= None, destination_ip = None, 
        description= "Unusual traffic spike detected", 
        evidence = {
            "reasons" : reasons,
            "evidence" : evidence,
            "unique_source_count" : sample.unique_source_count,
            "unique_source_ips" : list(sample.unique_source_ips)
        },
        whois_information = None
        )
        self.mark_alert_generated(source_ip="Global", alert_type="TRAFFIC_SPIKE", current_time=sample.end_timestamp)
        return alert, True



    #Functions to recall in avg and mean
    #Returning all of values needed to calculate from self.history
    def get_values_for_parameter(self, parameter : str) -> list[float]:
        if parameter not in self.VALID_METRICS:
            raise ValueError(f"Unsupported traffic metric: {parameter}")
        return [getattr(sample,parameter) for sample in self.history]

    #Standard deviation
    def std_number_of_for_parameter(self, parameter : str) -> float:
        values = self.get_values_for_parameter(parameter= parameter)
        return float(np.std(values))
    
    #Mean value from all type of data
    def mean_number_of_for_parameter(self, parameter : str) -> float:
        values = self.get_values_for_parameter(parameter = parameter)
        return float(np.mean(values))

