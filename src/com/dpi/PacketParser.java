package com.dpi;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.Optional;

public class PacketParser {

    public static Optional<ParsedPacket> parse(RawPacket raw) {
        byte[] data = raw.data();
        if (data == null || data.length < 14) return Optional.empty();

        ByteBuffer bb = ByteBuffer.wrap(data).order(ByteOrder.BIG_ENDIAN);
        
        short etherType = bb.getShort(12);
        if (etherType != 0x0800) {
            return Optional.empty(); // Skip non IPv4
        }
        
        int ipv4Offset = 14;
        if (ipv4Offset >= data.length) return Optional.empty();
        
        byte vhl = bb.get(ipv4Offset);
        int ihl = (vhl & 0x0F) * 4;
        
        if (ipv4Offset + ihl > data.length) return Optional.empty();
        
        byte protocol = bb.get(ipv4Offset + 9);
        int srcIp = bb.getInt(ipv4Offset + 12);
        int dstIp = bb.getInt(ipv4Offset + 16);
        
        int transportOffset = ipv4Offset + ihl;
        short srcPort = 0;
        short dstPort = 0;
        int payloadOffset = 0;
        
        if (protocol == 6) { // TCP
            if (transportOffset + 20 > data.length) return Optional.empty();
            srcPort = bb.getShort(transportOffset);
            dstPort = bb.getShort(transportOffset + 2);
            
            byte dataOffsetAndFlags = bb.get(transportOffset + 12);
            int tcpHeaderLen = ((dataOffsetAndFlags >> 4) & 0x0F) * 4;
            payloadOffset = transportOffset + tcpHeaderLen;
        } else if (protocol == 17) { // UDP
            if (transportOffset + 8 > data.length) return Optional.empty();
            srcPort = bb.getShort(transportOffset);
            dstPort = bb.getShort(transportOffset + 2);
            payloadOffset = transportOffset + 8;
        } else {
            return Optional.empty(); // Skip non TCP/UDP
        }
        
        if (payloadOffset > data.length || payloadOffset < 0) {
            return Optional.empty(); // Malformed packet
        }
        
        int payloadLength = data.length - payloadOffset;
        FiveTuple tuple = new FiveTuple(srcIp, dstIp, srcPort, dstPort, protocol);
        
        return Optional.of(new ParsedPacket(raw, tuple, data, payloadOffset, payloadLength));
    }
}
