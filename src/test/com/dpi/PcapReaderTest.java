package com.dpi;

import java.io.File;
import java.io.FileOutputStream;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.Optional;

public class PcapReaderTest {
    public static void main(String[] args) throws Exception {
        File temp = File.createTempFile("test", ".pcap");
        temp.deleteOnExit();
        try (FileOutputStream out = new FileOutputStream(temp)) {
            ByteBuffer globalHdr = ByteBuffer.allocate(24).order(ByteOrder.LITTLE_ENDIAN);
            globalHdr.putInt((int)0xa1b2c3d4).putShort((short)2).putShort((short)4)
                     .putInt(0).putInt(0).putInt(65535).putInt(1);
            out.write(globalHdr.array());
            
            ByteBuffer pktHdr = ByteBuffer.allocate(16).order(ByteOrder.LITTLE_ENDIAN);
            pktHdr.putInt(100).putInt(200).putInt(4).putInt(4);
            out.write(pktHdr.array());
            out.write(new byte[]{0x11, 0x22, 0x33, 0x44});
        }
        
        try (PcapReader reader = new PcapReader(temp.getAbsolutePath())) {
            Optional<RawPacket> opt = reader.readNextPacket();
            assert opt.isPresent() : "Packet should be present";
            RawPacket rp = opt.get();
            assert rp.tsSec() == 100 : "Sec should be 100";
            assert rp.tsUsec() == 200 : "Usec should be 200";
            assert rp.inclLen() == 4 : "inclLen should be 4";
            assert rp.origLen() == 4 : "origLen should be 4";
            assert rp.data()[0] == 0x11 : "Data[0] should be 0x11";
        }
        System.out.println("PcapReaderTest passed.");
    }
}
