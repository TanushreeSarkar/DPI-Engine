package com.dpi;

import java.util.Objects;

public record FiveTuple(int srcIp, int dstIp, short srcPort, short dstPort, byte protocol) {

    @Override
    public boolean equals(Object o) {
        if (this == o) return true;
        if (o == null || getClass() != o.getClass()) return false;
        FiveTuple fiveTuple = (FiveTuple) o;
        return srcIp == fiveTuple.srcIp &&
               dstIp == fiveTuple.dstIp &&
               srcPort == fiveTuple.srcPort &&
               dstPort == fiveTuple.dstPort &&
               protocol == fiveTuple.protocol;
    }

    @Override
    public int hashCode() {
        return Objects.hash(srcIp, dstIp, srcPort, dstPort, protocol);
    }

    public static FiveTuple canonicalise(FiveTuple t) {
        long srcIpUnsigned = Integer.toUnsignedLong(t.srcIp());
        long dstIpUnsigned = Integer.toUnsignedLong(t.dstIp());
        
        if (srcIpUnsigned > dstIpUnsigned) {
            return new FiveTuple(t.dstIp(), t.srcIp(), t.dstPort(), t.srcPort(), t.protocol());
        } else if (srcIpUnsigned == dstIpUnsigned) {
            int srcPortUnsigned = Short.toUnsignedInt(t.srcPort());
            int dstPortUnsigned = Short.toUnsignedInt(t.dstPort());
            if (srcPortUnsigned > dstPortUnsigned) {
                return new FiveTuple(t.dstIp(), t.srcIp(), t.dstPort(), t.srcPort(), t.protocol());
            }
        }
        return t;
    }
}
