package com.dpi;

public class Flow {
    private FiveTuple tuple;
    private AppType appType = AppType.UNKNOWN;
    private String sni = "";
    private boolean blocked = false;
    private long byteCount;
    private long packetCount;
    
    private long firstSeenNs;
    private long lastSeenNs;
    private long firstSeenEpochSec;
    private long firstSeenEpochUsec;

    public Flow(FiveTuple tuple) {
        this.tuple = tuple;
    }

    public FiveTuple getTuple() { return tuple; }
    public void setTuple(FiveTuple tuple) { this.tuple = tuple; }

    public AppType getAppType() { return appType; }
    public void setAppType(AppType appType) { this.appType = appType; }

    public String getSni() { return sni; }
    public void setSni(String sni) { this.sni = sni; }

    public boolean isBlocked() { return blocked; }
    public void setBlocked(boolean blocked) { this.blocked = blocked; }

    public long getByteCount() { return byteCount; }
    public void setByteCount(long byteCount) { this.byteCount = byteCount; }

    public long getPacketCount() { return packetCount; }
    public void setPacketCount(long packetCount) { this.packetCount = packetCount; }

    public long getFirstSeenNs() { return firstSeenNs; }
    public void setFirstSeenNs(long firstSeenNs) { this.firstSeenNs = firstSeenNs; }

    public long getLastSeenNs() { return lastSeenNs; }
    public void setLastSeenNs(long lastSeenNs) { this.lastSeenNs = lastSeenNs; }

    public long getFirstSeenEpochSec() { return firstSeenEpochSec; }
    public void setFirstSeenEpochSec(long firstSeenEpochSec) { this.firstSeenEpochSec = firstSeenEpochSec; }

    public long getFirstSeenEpochUsec() { return firstSeenEpochUsec; }
    public void setFirstSeenEpochUsec(long firstSeenEpochUsec) { this.firstSeenEpochUsec = firstSeenEpochUsec; }
}
