package com.dpi;

import java.io.*;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.*;

public class SimpleMain {
    public static void main(String[] args) throws Exception {
        if (args.length < 2) {
            System.err.println("Usage: java com.dpi.SimpleMain <input.pcap> <output.pcap> [rules.txt]");
            System.exit(1);
        }
        String input = args[0];
        String output = args[1];
        
        RuleManager rules = new RuleManager();
        if (args.length >= 3) {
            rules.loadFromFile(Paths.get(args[2]));
        }
        
        ConnectionTracker tracker = new ConnectionTracker();
        
        long totalPackets = 0;
        long totalBytes = 0;
        long tcpCount = 0;
        long udpCount = 0;
        long forwarded = 0;
        long dropped = 0;

        try (PcapReader reader = new PcapReader(input);
             DataOutputStream out = new DataOutputStream(new FileOutputStream(output))) {
             
            ByteBuffer globalHdr = ByteBuffer.allocate(24).order(ByteOrder.LITTLE_ENDIAN);
            globalHdr.putInt((int)0xa1b2c3d4).putShort((short)2).putShort((short)4)
                     .putInt(0).putInt(0).putInt(65535).putInt(1);
            out.write(globalHdr.array());
            
            Optional<RawPacket> rawOpt;
            while ((rawOpt = reader.readNextPacket()).isPresent()) {
                RawPacket raw = rawOpt.get();
                totalPackets++;
                totalBytes += raw.inclLen();
                
                Optional<ParsedPacket> parsedOpt = PacketParser.parse(raw);
                if (parsedOpt.isEmpty()) {
                    forwarded++; 
                    writePacket(out, raw);
                    continue;
                }
                
                ParsedPacket packet = parsedOpt.get();
                FiveTuple tuple = packet.tuple();
                
                if (tuple.protocol() == 6) tcpCount++;
                else if (tuple.protocol() == 17) udpCount++;
                
                Flow flow = tracker.getOrCreateFlow(tuple);
                flow.setPacketCount(flow.getPacketCount() + 1);
                flow.setByteCount(flow.getByteCount() + raw.inclLen());
                
                if (tuple.dstPort() == 443 && flow.getSni().isEmpty() && packet.payloadLength() > 0) {
                    Optional<String> sniOpt = SniExtractor.extract(packet.payload(), packet.payloadOffset(), packet.payloadLength());
                    if (sniOpt.isPresent()) {
                        String sni = sniOpt.get();
                        flow.setSni(sni);
                        flow.setAppType(AppType.sniToAppType(sni));
                    }
                }
                
                if (flow.getAppType() == AppType.UNKNOWN) {
                    if (tuple.dstPort() == 80 || tuple.srcPort() == 80) flow.setAppType(AppType.HTTP);
                    else if (tuple.dstPort() == 443 || tuple.srcPort() == 443) flow.setAppType(AppType.HTTPS);
                    else if (tuple.dstPort() == 53 || tuple.srcPort() == 53) flow.setAppType(AppType.DNS);
                }
                
                boolean blocked = flow.isBlocked();
                if (!blocked) {
                    blocked = rules.isBlocked(tuple.srcIp(), flow.getAppType(), flow.getSni());
                    if (blocked) flow.setBlocked(true);
                }
                
                if (blocked) {
                    dropped++;
                } else {
                    forwarded++;
                    writePacket(out, raw);
                }
            }
        }
        
        System.out.println("\n+-------------------------------------------------+");
        System.out.println("|           SIMPLE DPI ENGINE REPORT              |");
        System.out.println("+-------------------------------------------------+");
        System.out.printf("| Total Packets : %-31d |\n", totalPackets);
        System.out.printf("| Total Bytes   : %-31d |\n", totalBytes);
        System.out.printf("| TCP / UDP     : %d / %-25d |\n", tcpCount, udpCount);
        System.out.printf("| Forwarded     : %-31d |\n", forwarded);
        System.out.printf("| Dropped       : %-31d |\n", dropped);
        System.out.println("+-------------------------------------------------+");
    }
    
    public static void writePacket(DataOutputStream out, RawPacket raw) throws IOException {
        ByteBuffer pktHdr = ByteBuffer.allocate(16).order(ByteOrder.LITTLE_ENDIAN);
        pktHdr.putInt((int)raw.tsSec()).putInt((int)raw.tsUsec())
              .putInt(raw.inclLen()).putInt(raw.origLen());
        out.write(pktHdr.array());
        out.write(raw.data());
    }
}
