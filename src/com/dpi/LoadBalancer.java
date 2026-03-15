package com.dpi;

import java.util.List;
import java.util.Optional;

public class LoadBalancer implements Runnable {
    private final int id;
    private final TSQueue<ParsedPacket> inputQueue;
    private final List<TSQueue<ParsedPacket>> fpQueues;
    
    private volatile boolean running = true;
    private long dispatchedCount = 0;

    public LoadBalancer(int id, TSQueue<ParsedPacket> inputQueue, List<TSQueue<ParsedPacket>> fpQueues) {
        this.id = id;
        this.inputQueue = inputQueue;
        this.fpQueues = fpQueues;
    }

    @Override
    public void run() {
        try {
            while (running) {
                Optional<ParsedPacket> packetOpt = inputQueue.poll(100);
                if (packetOpt.isPresent()) {
                    dispatch(packetOpt.get());
                }
            }
            drain();
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
    }

    private void dispatch(ParsedPacket packet) throws InterruptedException {
        int hash = packet.tuple().hashCode();
        int fpIndex = Math.abs(hash) % fpQueues.size();
        fpQueues.get(fpIndex).push(packet);
        dispatchedCount++;
    }

    private void drain() throws InterruptedException {
        Optional<ParsedPacket> packetOpt;
        while ((packetOpt = inputQueue.poll(0)).isPresent()) {
            dispatch(packetOpt.get());
        }
    }

    public void stop() {
        running = false;
    }

    public long getDispatchedCount() {
        return dispatchedCount;
    }
    
    public int getId() {
        return id;
    }
}
