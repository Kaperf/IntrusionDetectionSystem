import pyshark
import asyncio
from capture.PacketParser import PacketParser
from models.NetworkEvent import NetworkEvent
from pyshark.packet.packet import Packet
from collections.abc import Callable

class PacketCapture:
    def __init__(self, 
    interface : str,
    packet_parser : PacketParser,
    event_callback : Callable[[NetworkEvent], None], # Callable - function that accepts only NetworkEvent and returns nothing e.g: def print_event(event : NetworkEvent) -> None print(event.to_dictionary)
    capture_filter : str | None = None
    ):
        self.interface = interface
        self.packet_parser = packet_parser
        self.event_callback = event_callback
        self.capture_filter = capture_filter

        self.capture: pyshark.LiveCapture | None = None
        self.is_running = False
    #Capturing live packets then procedding them to a event_callback whatever IDS engine think is suitable
    def start(self) -> None:
            if self.is_running: #To not start over and over again
                return
            loop = asyncio.new_event_loop()
            asyncio.set_event_loop(loop=loop)
            try:
                self.capture = pyshark.LiveCapture(interface = self.interface, display_filter = self.capture_filter, eventloop = loop)
                self.is_running = True

                for raw_packet in self.capture.sniff_continuously():
                    if not self.is_running:
                        break
                    self.handle_packet(raw_packet)
            finally:
                try:
                    self.stop()
                finally:
                    loop.close()
                    asyncio.set_event_loop(None)
    #Just handling every packet 
    def handle_packet(self, raw_packet : Packet) -> None:
        event = self.packet_parser.parse(raw_packet)
        if event is None:
            return
        self.event_callback(event) #To the comment above main function of this is for main Engine IDS to take care of it and assign its role
        #Stopping and if the capture is on also stopping it
    def stop(self) -> None:
        self.is_running = False
        if self.capture is not None:
            self.capture.close()
            self.capture = None