package com.dpi;

import java.util.HashMap;
import java.util.Map;

public class ConnectionTracker {
    private final Map<FiveTuple, Flow> flows = new HashMap<>();
    
    public Flow getOrCreateFlow(FiveTuple tuple) {
        FiveTuple canonical = FiveTuple.canonicalise(tuple);
        return flows.computeIfAbsent(canonical, k -> new Flow(canonical));
    }
    
    public int size() {
        return flows.size();
    }
    
    public Iterable<Flow> getFlows() {
        return flows.values();
    }
}
