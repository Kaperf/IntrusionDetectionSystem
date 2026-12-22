from models.NetworkEvent import NetworkEvent
from models.FeatureSample import FeatureSample
from models.Alert import Alert

from authenticationlogmonitor.LoginEvent import LoginEvent

from detectors.BaseDetector import BaseDetector
from detectors.BruteForceDetector import BruteForceDetector

from stats.TrafficStats import TrafficStats

from ml.FeatureExtractor import FeatureExtractor
from ml.AnomalyModel import AnomalyModel

class IDSEngine:
    def __init__(self,
    stats : TrafficStats,
    detectors : list[BaseDetector],
    feature_extractor : FeatureExtractor,
    brute_force_detector : BruteForceDetector,
    anomaly_model : AnomalyModel):
        self.stats = stats
        self.detectors = detectors
        self.feature_extractor = feature_extractor
        #We are implementing BruteForceDetector sepereatly because it has 2 methods of analyze: 1. for NEtwork event and 1 for Loginevent  
        self.brute_force_detector = brute_force_detector
        self.anomaly_model = anomaly_model


    def analyze_samples(self, samples : list[FeatureSample]) -> list[Alert]:
        alerts = []
        if self.anomaly_model is None:
            return alerts
        
        for sample in samples:
            is_anomaly, score = self.anomaly_model.analyze(sample=sample)
            if not is_anomaly:
                continue

            alert = Alert(
                timestamp=sample.end_timestamp,
                alert_type="ML_ANOMALY",
                severity="medium",
                source_ip=None,
                destination_ip=None,
                description="Unusual network behavior detected",
                evidence={
                    "anomaly_score": score,
                    "threshold": self.anomaly_model.threshold,
                    "features": sample.create_feature_dictionary()
                },
                whois_information=None
            )
            alerts.append(alert)

        return alerts

    #Creating a list then checking if the detector is enabled. IF alert is not None we are appending one more. Then we are giving new material to ml
    # If ml will detect something we are appending it. Finally returning the the list of alerts      
    def process_network_event(self,event: NetworkEvent, observed_at : float | None = None) -> list[Alert]:
        alerts = []

        self.stats.update(event)

        for detector in self.detectors:
            if not detector.enabled:
                continue

        alert = detector.analyze(event, self.stats)
        if alert is not None:
            alerts.append(alert)
        
        finished_samples = self.feature_extractor.add_network_event(event= event, observed_at= observed_at)

        alerts.extend(self.analyze_samples(finished_samples))
        return alerts
    
    #Analogically to the method above but only one detector is analyzing LoginEvent.
    def process_login_event(self, event: LoginEvent, observed_at: float | None = None) -> list[Alert]:
        alerts = []

        # Updating global statistics
        if not event.is_success():
            self.stats.register_failed_logins(event.source_ip)

        # Rule-based detection
        if self.brute_force_detector is not None:
            alert = self.brute_force_detector.analyze_login_event(event)

            if alert is not None:
                alerts.append(alert)
                
        # Machine learning detection
        finished_samples = self.feature_extractor.add_login_event(event, observed_at= observed_at)    
        alerts.extend(self.analyze_samples(finished_samples))

        return alerts



    def tick(self, timestamp: float) -> list[Alert]:
        self.stats.reset_expired(timestamp)
        return self.analyze_samples(self.feature_extractor.tick(timestamp=timestamp))
