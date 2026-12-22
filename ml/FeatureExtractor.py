from models.FeatureSample import FeatureSample
from models.NetworkEvent import NetworkEvent
from authenticationlogmonitor.LoginEvent import LoginEvent

class FeatureExtractor:
    def __init__(self, 
    sample_interval : float):
        self.sample_interval = sample_interval
        self.current_sample = None
        self.current_sample_start = None

    #implemented both a login and network event to let the machine learn
    #Their structure is mostly identical to trafficspikedetector
    #but rather than implementing deque here a file of .csv will take its place 
    #Change is that Engine will be sending data's not specifically in chronological order so we are sending observed_at to make order out of it
    def add_network_event(self, event : NetworkEvent, observed_at : float | None = None) ->  list[FeatureSample]:
        timestamp = event.timestamp if observed_at is None else observed_at
        
        finished_samples = self.tick(timestamp=timestamp)    
        self.current_sample.add_event(event=event)
        return finished_samples

    #Same as above: does sample exists? -> is sample actually finished in time? ->
    def add_login_event(self, login : LoginEvent, observed_at : float | None = None) -> list[FeatureSample]:
        timestamp = login.timestamp if observed_at is None else observed_at

        finished_samples = self.tick(timestamp=timestamp)
        if not login.is_success():
            self.current_sample.add_failed_login()

        return finished_samples


    #So rather than giving one at a time we are returning full list
    #to preserve for example situation where something is happening in 300->305  and 320->320
    #but in the middle is nothing happening
    def advance_to_timestamp(self, timestamp : float) -> list[FeatureSample]:
        finished_samples = []

        while timestamp >= self.current_sample_start + self.sample_interval:
            finished = self.finalize_sample()
            finished_samples.append(finished)
            next_start = finished.end_timestamp
            self.start_new_sample(next_start)
        return finished_samples

    #Method to simplify the code in both login and network event
    def start_new_sample(self, timestamp : float) -> None:    
        self.current_sample = FeatureSample(timestamp)
        self.current_sample_start = timestamp

    #As above method to simplify the code
    #But now
    def finalize_sample(self) -> FeatureSample | None:
        if self.current_sample is None:
            return None
        self.current_sample.close_timestamp(self.current_sample_start + self.sample_interval)
        finished_sample = self.current_sample
        self.current_sample = None
        self.current_sample_start = None
        return finished_sample
        
    def tick(self, timestamp: float) -> list[FeatureSample]:
        if self.current_sample is None:
            self.start_new_sample(timestamp)
            return []
        return self.advance_to_timestamp(timestamp)