from capture.PacketCapture import PacketCapture
from capture.PacketParser import PacketParser

from authenticationlogmonitor.AuthenticationLogMonitor import AuthenticationLogMonitor
from authenticationlogmonitor.LoginEvent import LoginEvent

from detectors.BruteForceDetector import BruteForceDetector
from detectors.PortScanDetector import PortScanDetector
from detectors.TrafficSpikeDetector import TrafficSpikeDetector

from engine.IDSEngine import IDSEngine
from alerts.AlertManager import AlertManager

from models.NetworkEvent import NetworkEvent
from stats.TrafficStats import TrafficStats

from ml.FeatureExtractor import FeatureExtractor
from ml.AnomalyModel import AnomalyModel

from threading import Thread, Event
from queue import Queue, Empty
from pathlib import Path
from _thread import interrupt_main

import argparse
import time

def build_engine(model_path : str | None, threshold : float) -> IDSEngine:
    stats = TrafficStats(stats_timeout=300.0)
    feature_extractor = FeatureExtractor(sample_interval=5.0)

    port_scan_detector = PortScanDetector(name= "PortScanDetector",
                                             time_window=10.0, 
                                            cooldown=60.0, 
                                            syn_packet_threshold=20, 
                                            destination_threshold=15, 
                                            unique_port_threshold=15, 
                                            fast_scan_packet_threshold=40,
                                            fast_scan_time_window= 2.0,
                                            slow_scan_time_window=120.0,
                                            slow_scan_port_threshold=30)

    brute_force_detector = BruteForceDetector(name="BruteForceDetector", 
                                                cooldown=60.0, 
                                                monitored_ports=[22],
                                                attempt_threshold=10,
                                                time_window=60.0,
                                                password_spraying_threshold=5, 
                                                failure_high_threshold=10,
                                                failure_medium_threshold=5)
    traffic_spike_detector = TrafficSpikeDetector(name="TrafficSpikeDetector",
                                                    cooldown=30.0,
                                                    sample_interval=5.0,
                                                    history_duration=300.0,
                                                    minimum_sample=12,
                                                    multiplier_threshold=3.0,
                                                    standard_deviation_factor=3.0)
    anomaly_model = None

    return IDSEngine(stats= stats, 
                    detectors=[port_scan_detector,brute_force_detector,traffic_spike_detector], 
                    feature_extractor=feature_extractor,
                    brute_force_detector=brute_force_detector,
                    anomaly_model=anomaly_model)
    
    #Difference between time.monotic is measuring time between this and next time the function appears while time.time just gives "absolute" time
def consume_event(events : Queue, engine : IDSEngine, alert_manager = AlertManager) -> None:
    last_tick = time.monotonic()
    while True:
        try:
            event = events.get(timeout=0.25)
        except Empty:
            pass
        else:
            if event is None:
                break
            #NetworkEvent case
            if isinstance(event, NetworkEvent):
                alerts = engine.process_network_event(event, observed_at=time.time())
                alert_manager.handle_alerts(alerts = alerts)
            #loginEvent case
            if isinstance(event, LoginEvent):
                alerts = engine.process_login_event(event, observed_at=time.time())
                alert_manager.handle_alerts(alerts = alerts)

        if time.monotonic() - last_tick >= 1.0:
            alerts = engine.tick(time.time())
            alert_manager.handle_alerts(alerts=alerts)
            last_tick = time.monotonic()

def main():
    #CLI
    parser = argparse.ArgumentParser(description="Hybrid Intrustion Detection System")
    parser.add_argument("--interface", required=True)
    parser.add_argument("--model", default= None)
    parser.add_argument("--threshold",type=float, default=0.0)
    parser.add_argument("--auth_log", default=None)
    parser.add_argument("--output", default="logs/alerts.jsonl")
    args = parser.parse_args()
    #Opening log
    if args.auth_log is not None:
        with Path(args.auth_log).open("rb"):
            pass
    #Constructors
    events: Queue[NetworkEvent | LoginEvent | None] = Queue()
    
    engine= build_engine(model_path=args.model, threshold=args.threshold)
    alert_manager = AlertManager(output_path=args.output)
    packet_parser = PacketParser()

    capture = PacketCapture(interface=args.interface, packet_parser=packet_parser, event_callback=events.put)
    #Handling unexpected errors in worker threads
    workers_errors = Queue()
    stopping = Event()

    def run_worker(target, *worker_args):
        try:
            target(*worker_args)
        except Exception as error:
            worker_errors.put(error)
        if not stopping.is_set():
            interrupt_main()
    consumer_thread = Thread(target = run_worker, args = (consume_event,events,engine,alert_manager))

    authentication_monitor = None
    authentication_thread = None

    if args.auth_log is not None:
        authentication_monitor = AuthenticationLogMonitor(log_source=args.auth_log, event_callback=events.put)
        authentication_thread = Thread(target = run_worker, args = authentication_monitor.start())

    print("Intrustion Detection System started")
    print(f"Interface: {args.interface}")
    print(f"ML enabled: {args.model is not None}")
    print(f"Authentication monitoring: {args.auth_log is not None}")
    print(f"Alert output: {args.output}")

    try:
        consumer_thread.start()
        if authentication_thread is not None:
            authentication_thread.start()
        capture.start()

    except KeyboardInterrupt:
        print("\nStopping IDS")

    finally:
        stopping.set()
        if authentication_monitor is not None:
            authentication_monitor.stop()
            if authentication_thread.ident is not None:
                authentication_thread.join()
        
        events.put(None)

        if consumer_thread.ident is not None:
            consumer_thread.join()
        
        print("IDS stopped")

        if not workers_errors.empty():
            raise workers_errors.get()

if __name__ == "__main__":
    main()