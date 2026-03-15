package com.dpi;

import java.util.Optional;

public class SniExtractorTest {
    public static void main(String[] args) {
        byte[] payload = new byte[80];
        payload[0] = 0x16;
        payload[5] = 0x01;
        
        int offset = 43;
        payload[offset] = 0x00; 
        
        offset += 1;
        payload[offset] = 0x00; payload[offset+1] = 0x02;
        offset += 4;
        
        payload[offset] = 0x01;
        payload[offset+1] = 0x00;
        offset += 2;
        
        payload[offset] = 0x00; payload[offset+1] = 0x14;
        offset += 2;
        
        payload[offset] = 0x00; payload[offset+1] = 0x00;
        payload[offset+2] = 0x00; payload[offset+3] = 0x0F;
        offset += 4;
        
        payload[offset] = 0x00; payload[offset+1] = 0x0D;
        offset += 2;
        
        payload[offset] = 0x00;
        offset += 1;
        
        payload[offset] = 0x00; payload[offset+1] = 0x0A;
        offset += 2;
        
        byte[] str = "google.com".getBytes();
        System.arraycopy(str, 0, payload, offset, str.length);
        
        Optional<String> sni = SniExtractor.extract(payload, 0, payload.length);
        assert sni.isPresent() : "SNI should be present";
        assert sni.get().equals("google.com") : "SNI string mismatch";
        
        System.out.println("SniExtractorTest passed.");
    }
}
