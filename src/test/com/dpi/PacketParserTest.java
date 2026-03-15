package com.dpi;

import java.util.Optional;
import java.nio.ByteBuffer;

public class PacketParserTest {
    public static void main(String[] args) throws Exception {
        byte[] pkt = new byte[42];
        ByteBuffer bb = ByteBuffer.wrap(pkt);
        
        bb.position(12);
        bb.putShort((short)0x0800);
        
        bb.position(14);
        bb.put((byte)0x45);
        bb.position(14 + 9);
        bb.put((byte)17);
        bb.position(14 + 12);
        bb.putInt(0x0A000001);
        bb.putInt(0x0A000002);
        
        bb.position(34);
        bb.putShort((short)1234);
        bb.putShort((short)5678);
        bb.putShort((short)8);
        
        RawPacket raw = new RawPacket(0, 0, pkt.length, pkt.length, pkt);
        Optional<ParsedPacket> opt = PacketParser.parse(raw);
        assert opt.isPresent() : "ParsedPacket should be present";
        
        ParsedPacket parsed = opt.get();
        assert parsed.tuple().srcIp() == 0x0A000001 : "srcIp mismatch";
        assert parsed.tuple().dstIp() == 0x0A000002 : "dstIp mismatch";
        assert parsed.tuple().protocol() == 17 : "protocol mismatch";
        assert parsed.tuple().srcPort() == 1234 : "srcPort mismatch";
        assert parsed.tuple().dstPort() == 5678 : "dstPort mismatch";
        assert parsed.payloadOffset() == 42 : "Payload offset mismatch";
        assert parsed.payloadLength() == 0 : "Payload length mismatch";
        
        System.out.println("PacketParserTest passed.");
    }
}
