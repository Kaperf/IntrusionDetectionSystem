from engine.IDSEngine import IDSEngine
from detectors.BruteForceDetector import BruteForceDetector

from models.NetworkEvent import NetworkEvent
from authenticationlogmonitor.LoginEvent import LoginEvent

from stats.TrafficStats import TrafficStats
from ml.FeatureExtractor import FeatureExtractor
from ml.AnomalyModel import AnomalyModel

stats = TrafficStats(stats_timeout=60.0)

feature_extractor = FeatureExtractor(sample_interval=5.0)

brute_force_detector = BruteForceDetector(name="BruteForceDetector", cooldown=30.0, monitored_ports=[22],attempt_threshold=3.0, time_window=10.0, password_spraying_threshold=5, failure_high_threshold=10, failure_medium_threshold=3)

anomaly_model = AnomalyModel(path="ml/artifacts/isolation_forest.joblib", threshold=1.0)

engine = IDSEngine(stats=stats, detectors=[brute_force_detector], feature_extractor=feature_extractor, brute_force_detector=brute_force_detector, anomaly_model=anomaly_model)

def test_network_events():
    alerts = []

    for i in range(3):
        event = NetworkEvent(timestamp=100.0+i,source_ip="192.0.2.10",destination_ip="192.0.2.20",source_port=50000+i,destination_port=22, protocol="tcp", packet_size=64, tcp_flags="syn")
        alerts.extend(engine.process_network_event(event=event))
    
    for alert in alerts:
        print(alert.format_message())
    
    assert any(alert.alert_type == "POSSIBLE_BRUTE_FORCE" for alert in alerts)

    print("Network events test: PASSED")

def test_login_events():
    alerts = []

    for i in range(3):
        event = LoginEvent(timestamp=103.0 + i * 0.5,
            source_ip="192.0.2.10",
            destination_ip="192.0.2.20",
            service="ssh",
            username="testuser",
            authentication="password",
            raw_message="Test failed login",
            success=False)
        
        alerts.extend(engine.process_login_event(event=event))

    for alert in alerts:
        print(alert.format_message())
    
    assert any(alert.alert_type == "BRUTE_FORCE" for alert in alerts)

    print("Login events test: PASSED")

def test_traffic_stats():
    source_stats = stats.get_stats_for_ip("192.0.2.10")
    assert source_stats is not None
    assert source_stats["packet_count"] == 3
    assert source_stats["failed_logins"] == 3
    print(source_stats)
    print("Traffic stats test: PASSED")

def test_machine_learning():
    alerts = engine.tick(105.0)

    for alert in alerts:
        print(alert.format_message())
    
    assert any(alert.alert_type == "ML_ANOMALY" for alert in alerts)

    print("Machine learning test: PASSED")

def main():
    test_network_events()
    test_login_events()
    test_traffic_stats()
    test_machine_learning()
    print("\nAll IDS integration tests: PASSED")
    
if __name__ == "__main__":
    main()

# assert -  Like its name implies, it's an assertion. A statement that something must be true.
#  If for whatever reason it turns out that this statement is actually false, then that would mean something went wrong somewhere.

