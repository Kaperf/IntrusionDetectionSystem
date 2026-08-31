from detectors.BaseDetector import BaseDetector
from stats.SlidingWindows import SlidingWindow
from models.NetworkEvent import NetworkEvent
from models.Alert import Alert
from stats.TrafficStats import TrafficStats
class PortScanDetector(BaseDetector):
    def __init__(self,
    time_window : float,
    name : str,
    cooldown : float,
    syn_packet_threshold : int,
    destination_threshold : int,
    unique_port_threshold : int,
    fast_scan_time_window : float,
    fast_scan_packet_threshold : int,
    slow_scan_time_window : float,
    slow_scan_port_threshold : int,
    enabled : bool = True
    ):
        super().__init__(name,cooldown,enabled)

        #for Multiple ports on one host / One port on multiple hosts
        self.time_window = time_window
        self.unique_port_threshold = unique_port_threshold
        self.syn_packet_threshold = syn_packet_threshold
        self.destination_threshold = destination_threshold

        #For slow scans
        self.slow_scan_time_window = slow_scan_time_window
        self.slow_scan_port_threshold = slow_scan_port_threshold
        self.slow_window = SlidingWindow(slow_scan_time_window)
        #For fast scans
        self.fast_scan_packet_threshold = fast_scan_packet_threshold
        self.fast_scan_time_window = fast_scan_time_window
        
        #for normal time window
        self.normal_window =  SlidingWindow(time_window)

        #for faster window
        self.fast_window = SlidingWindow(fast_scan_time_window)
        # self.activity: dict[str, dict] = {}

    def analyze(self, event : NetworkEvent, stats : TrafficStats) -> Alert | None:
        #Checking if the detector is enabled and event is tcp and syn
        if not self.enabled:
            return None
        if not event.is_tcp():
            return None
        if not event.is_syn_packet():
            return None
        
        source_ip = event.source_ip        
        destination_ip = event.destination_ip
        destination_port = event.destination_port

        #Creating a dict for source_ip if it didnt already exists
        # if source_ip not in self.activity:
        #     self.activity[source_ip] = {}

        #Creating a direct dict for a destination ip if it didnt exists
        # if destination_ip not in self.activity[source_ip]:
        #     self.activity[source_ip][destination_ip] = {}

        #Event must go into both windows
        self.normal_window.add_event(event)
        self.fast_window.add_event(event)
        self.slow_window.add_event(event)
        #Creating a empty set for unique ports threshold
        #creating variables for multiple ports one hosts
        unique_ports = set()
        syn_count = 0

        #One port on many hosts
        destinations = set()

        #Fast scans
        fast_source_events = []
        
        #Slow scans
        slow_unique_ports = set()

        #Normal scan analyse
        for stored_event in self.normal_window.get_events():
            #Analyze only the same source -> destination pair
            if stored_event.source_ip != source_ip:
                continue

            #Many ports on one host
            if stored_event.destination_ip == destination_ip:
                unique_ports.add(stored_event.destination_port)
                if stored_event.is_syn_packet():
                    syn_count += 1

            #One port on many hosts
            if stored_event.destination_port == destination_port:
                destinations.add(stored_event.destination_ip)   

        #Fast scan analyse
        for stored_event in self.fast_window.get_events():
            if stored_event.source_ip != source_ip:
                continue
            fast_source_events.append(stored_event)

        #Slow Scan analyse
        for stored_event in self.slow_window.get_events():
            if stored_event.source_ip == source_ip and stored_event.destination_ip == destination_ip:
                slow_unique_ports.add(stored_event.destination_port)

        #Preparing data for fast port scan
        fast_syn_count = len(fast_source_events)

        if fast_syn_count >= 2:
            oldest_timestamp = fast_source_events[0].timestamp
            newest_timestamp = fast_source_events[-1].timestamp
            duration = newest_timestamp - oldest_timestamp
        else:
            duration = 0 
        
        #No alert selected yet
        description = None

        if fast_syn_count >= self.fast_scan_packet_threshold:
            description = "Possible fast port scan detected"

        elif len(destinations) >= self.destination_threshold:
            description = "Possible one port on many hosts scan detected"

        elif len(unique_ports) >= self.unique_port_threshold and syn_count >= self.syn_packet_threshold:
            description = "Possible many ports on one hosts scan detected"

        elif len(slow_unique_ports) >= self.slow_scan_port_threshold:
            description = "Possible slow port scan detected"
        
        if description is None:
            return None
        
        alert_type="PORT_SCAN"

        if not self.should_generate_alert(source_ip= source_ip,alert_type=alert_type , current_time= event.timestamp):
            return None

        #Generating alert
        alert =  Alert(
            timestamp = event.timestamp, 
            alert_type=alert_type, 
            source_ip = source_ip, 
            severity = "high",
            destination_ip= destination_ip, 
            description = description,
            evidence = {
                "unique_ports" : len(unique_ports),
                "syn_count" : syn_count,
                "destinations" : list(destinations),
                "fast_syn_count" : fast_syn_count,
                "fast_scan_duration" : duration,
                "time_window" : self.time_window,
                "fast_time_window" : self.fast_scan_time_window

            },
            whois_information = None)
            #a note of the generated alert
        self.mark_alert_generated(source_ip= source_ip, alert_type = alert_type,current_time=event.timestamp)
        return alert
