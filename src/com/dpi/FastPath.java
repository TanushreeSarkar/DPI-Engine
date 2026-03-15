package com.dpi;

import java.util.Optional;

public class FastPath implements Runnable {
    
    public record FastPathStats(int id, long processedCount, long droppedCount, long forwardedCount) {}
    
    private final int id;
    private final TSQueue<ParsedPacket> inputQueue;
    private final TSQueue<ParsedPacket> outputQueue;
    private final RuleManager rules;
    private final ConnectionTracker tracker;
    private final PacketBufferPool pool;
    
    private volatile boolean running = true;
    private long processedCount = 0;
    private long droppedCount = 0;
    private long forwardedCount = 0;

    public FastPath(int id, TSQueue<ParsedPacket> inputQueue, TSQueue<ParsedPacket> outputQueue, RuleManager rules, PacketBufferPool pool) {
        this.id = id;
        this.inputQueue = inputQueue;
        this.outputQueue = outputQueue;
        this.rules = rules;
        this.pool = pool;
        this.tracker = new ConnectionTracker();
    }

    @Override
    public void run() {
        try {
            while (running) {
                Optional<ParsedPacket> packetOpt = inputQueue.poll(100);
                if (packetOpt.isPresent()) {
                    processPacket(packetOpt.get());
                }
            }
            drain();
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
    }

    private void processPacket(ParsedPacket packet) throws InterruptedException {
        processedCount++;
        FiveTuple tuple = packet.tuple();
        Flow flow = tracker.getOrCreateFlow(tuple);
        
        flow.setPacketCount(flow.getPacketCount() + 1);
        flow.setByteCount(flow.getByteCount() + packet.raw().inclLen());
        flow.setLastSeenNs(System.nanoTime());
        if (flow.getFirstSeenNs() == 0) {
            flow.setFirstSeenNs(System.nanoTime());
            flow.setFirstSeenEpochSec(packet.raw().tsSec());
            flow.setFirstSeenEpochUsec(packet.raw().tsUsec());
        }
        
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
            droppedCount++;
            if (pool != null) pool.release(packet.raw().data());
        } else {
            forwardedCount++;
            outputQueue.push(packet);
            // Notice: For forwarded packets, defer release to writer thread to avoid data race
        }
    }

    private void drain() throws InterruptedException {
        Optional<ParsedPacket> packetOpt;
        while ((packetOpt = inputQueue.poll(0)).isPresent()) {
            processPacket(packetOpt.get());
        }
    }

    public void stop() {
        running = false;
    }

    public FastPathStats getStats() {
        return new FastPathStats(id, processedCount, droppedCount, forwardedCount);
    }
    
    public ConnectionTracker getTracker() {
        return tracker;
    }
}
