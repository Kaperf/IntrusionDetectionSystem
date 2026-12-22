from models.NetworkEvent import NetworkEvent
from collections import deque
#Sliding window to memorize events that has occured in specific time e.g 10 s

class SlidingWindow:
    def __init__(self,
    window_duration : float
    ):
        if window_duration <= 0:
            raise ValueError("Window_duration has to be greater than 0 ")
        self.window_duration = window_duration
        self.events: deque[NetworkEvent]= deque() # Creating empty double ended queue
    
    def add_event(self, event : NetworkEvent) -> None:
        self.events.append(event)
        self.remove_expired()
    def remove_expired(self) -> None:
        if not self.events: # Checking if the queue is not empty
            return
        #For clearer iteration of loop below
        newest_timestamp = self.events[-1].timestamp
        minimum_timestamp = newest_timestamp - self.window_duration
        #Emptying every event taht is older than the current one with window duration
        while( self.events and self.events[0].timestamp < minimum_timestamp):
            self.events.popleft()
    def get_events(self) -> deque[NetworkEvent]:
        return self.events
    def count_events(self) -> int:
        return len(self.events)