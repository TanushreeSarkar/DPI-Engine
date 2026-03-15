package com.dpi;

import java.util.concurrent.ArrayBlockingQueue;

public class PacketBufferPool {
    private final ArrayBlockingQueue<byte[]> pool;
    private final int maxPacketBytes;

    public PacketBufferPool() {
        this(4096, 65535);
    }

    public PacketBufferPool(int poolSize, int maxPacketBytes) {
        this.maxPacketBytes = maxPacketBytes;
        this.pool = new ArrayBlockingQueue<>(poolSize);
        for (int i = 0; i < poolSize; i++) {
            pool.offer(new byte[maxPacketBytes]);
        }
    }

    public byte[] acquire() {
        try {
            return pool.take();
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return new byte[maxPacketBytes];
        }
    }

    public void release(byte[] buffer) {
        if (buffer != null && buffer.length == maxPacketBytes) {
            pool.offer(buffer); 
        }
    }
}
