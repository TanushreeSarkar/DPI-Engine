package com.dpi;

import java.io.DataInputStream;
import java.io.FileInputStream;
import java.io.InputStream;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.Optional;

public class PcapReader implements AutoCloseable {
    private final DataInputStream dis;
    private final PacketBufferPool pool;

    public PcapReader(String filePath) throws IOException {
        this(new FileInputStream(filePath), null);
    }
    
    public PcapReader(String filePath, PacketBufferPool pool) throws IOException {
        this(new FileInputStream(filePath), pool);
    }
    
    public PcapReader(InputStream is, PacketBufferPool pool) throws IOException {
        this.dis = new DataInputStream(is);
        this.pool = pool;
        byte[] globalHeader = new byte[24];
        dis.readFully(globalHeader);
        
        ByteBuffer bb = ByteBuffer.wrap(globalHeader).order(ByteOrder.LITTLE_ENDIAN);
        int magic = bb.getInt();
        
        if (magic != (int)0xa1b2c3d4) {
            throw new IOException(String.format("Invalid PCAP magic number: 0x%08x", magic));
        }
    }

    public Optional<RawPacket> readNextPacket() throws IOException {
        byte[] packetHeader = new byte[16];
        int readBytes = dis.read(packetHeader, 0, 16);
        if (readBytes == -1) {
            return Optional.empty(); // EOF
        }
        if (readBytes < 16) {
            throw new IOException("Unexpected EOF while reading packet header");
        }

        ByteBuffer bb = ByteBuffer.wrap(packetHeader).order(ByteOrder.LITTLE_ENDIAN);
        long tsSec = Integer.toUnsignedLong(bb.getInt());
        long tsUsec = Integer.toUnsignedLong(bb.getInt());
        int inclLen = bb.getInt(); 
        int origLen = bb.getInt();

        byte[] data = (pool != null) ? pool.acquire() : new byte[inclLen];
        dis.readFully(data, 0, inclLen);

        return Optional.of(new RawPacket(tsSec, tsUsec, inclLen, origLen, data));
    }

    @Override
    public void close() throws IOException {
        dis.close();
    }
}
