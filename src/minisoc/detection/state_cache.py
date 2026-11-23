from datetime import datetime, timedelta
from minisoc.models.event import EventSchema

class StateCache():
    """
        Maintans security event history
    """
    
    def __init__(self, window_seconds: int = 300):
        self.window  = window_seconds
        self.events : dict[str, list[EventSchema]] = {}
        
    
    def add_event(self, event:EventSchema) -> None:
        """Stores event under its source IP"""
        
        if event.source_ip is None:
            return 
        
        if event.source_ip not in self.events:
            self.events[event.source_ip] = []

        self.events[event.source_ip].append(event)
        
        
    def get_event(self, source_ip:str) -> list[EventSchema]:
        """Retrieves events associated with an IP"""
        if source_ip not in self.events:
            return []
        
        return self.events[source_ip]
    
    def expire_events(self, source_ip:str, current_time:datetime) -> None:
        if source_ip not in self.events:
            return
        
        cutoff = current_time - timedelta(seconds=self.window) 
        
        active_events: list[EventSchema] = []
        
        for event in self.events[source_ip]: 
            if event.timestamp >= cutoff:
                active_events.append(event)
                
        if active_events:
            self.events[source_ip] = active_events
        else:
            del self.events[source_ip]