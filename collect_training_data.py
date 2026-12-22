from capture.PacketCapture import PacketCapture
from capture.PacketParser import PacketParser
from models.NetworkEvent import NetworkEvent

from authenticationlogmonitor.AuthenticationLogMonitor import AuthenticationLogMonitor
from authenticationlogmonitor.LoginEvent import LoginEvent

from ml.FeatureExtractor import FeatureExtractor
from ml.TrainingDataWriter import TrainingDataWriter

from threading import Thread
from queue import Queue, Empty
from pathlib import Path

import argparse
import time

def handle_event(event : NetworkEvent) -> None:
    finished_samples = feature_extractor.add_network_event(event)
    for sample in finished_samples:
        writer.write_sample(sample)
        print(f"Sample saved\t {sample.start_timestamp}-{sample.end_timestamp}")

def consume_event(events: Queue, feature_extractor : FeatureExtractor, writer : TrainingDataWriter) -> None:
    while True:
        try:
            event = events.get(timeout=0.25)
        except Empty:
            if feature_extractor.current_sample is not None:
                finished_samples = feature_extractor.tick(time.time())
                for sample in finished_samples:
                    writer.write_sample(sample)
            continue
        if event is None:
            break
        if isinstance(event, NetworkEvent):
            finished_samples = feature_extractor.add_network_event(event, observed_at=time.time())
        elif isinstance(event, LoginEvent):
            finished_samples = feature_extractor.add_login_event(event,observed_at=time.time())
        else:
            continue

        for sample in finished_samples:
            writer.write_sample(sample)
            print(
                f"Sample saved: "
                f"{sample.start_timestamp} - "
                f"{sample.end_timestamp}"
            )

def main():
    parser = argparse.ArgumentParser()

    parser.add_argument("--interface", required = True)
    parser.add_argument("--output", default="ml/data/real_smoke_test.csv")
    parser.add_argument("--auth_log", default=None)

    args = parser.parse_args()

    if Path(args.output).exists():
        raise FileExistsError(f"Output file already exists: {args.output}")
    
    if args.auth_log is not None:
        with Path(args.auth_log).open("rb"):
            pass
    
    events: Queue[NetworkEvent | LoginEvent | None] = Queue()

    feature_extractor = FeatureExtractor(sample_interval = 5.0)
    writer = TrainingDataWriter(args.output)
    packet_parser = PacketParser()
    # def handle_event(event : NetworkEvent) -> None:
    #     finished_samples = feature_extractor.add_network_event(event)
    #     for sample in finished_samples:
    #         writer.write_sample(sample)
    #         print(f"Sample saved\t {sample.start_timestamp}-{sample.end_timestamp}")
    consumer_thread = Thread(target = consume_event, args=(events,feature_extractor,writer))
    
    authentication_monitor = None
    authentication_thread = None
    if args.auth_log is not None:
        authentication_monitor = AuthenticationLogMonitor(log_source=args.auth_log, event_callback=events.put)
        authentication_thread = Thread(target=authentication_monitor.start)

    capture = PacketCapture(interface = args.interface, packet_parser = packet_parser, event_callback = events.put)
    consumer_thread.start()
    if authentication_thread is not None:
        authentication_thread.start()

    print(f"Collecting on: {args.interface}")
    print(f"Output file: {args.output}")

    try:
        capture.start()
    except KeyboardInterrupt:
        print("\nData collection stopped")
    finally:
        if authentication_monitor is not None:
            authentication_monitor.stop()
            authentication_thread.join()
        events.put(None)
        consumer_thread.join()
        # print("Data collection stopped.")

if __name__ == "__main__":
    main()