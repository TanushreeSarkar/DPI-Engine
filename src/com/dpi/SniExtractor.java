package com.dpi;

import java.nio.charset.StandardCharsets;
import java.util.Optional;

public class SniExtractor {

    public static Optional<String> extract(byte[] payload, int offset, int length) {
        if (payload == null || length < 5 || offset < 0 || offset + length > payload.length) {
            return Optional.empty();
        }
        
        if (payload[offset] != 0x16) return Optional.empty(); // ContentType != Handshake
        if (payload[offset + 5] != 0x01) return Optional.empty(); // HandshakeType != ClientHello

        int pos = offset + 43; // Skip to Session ID length
        if (pos >= offset + length) return Optional.empty();
        
        int sessionIdLen = payload[pos] & 0xFF;
        pos += 1 + sessionIdLen;
        
        if (pos + 1 >= offset + length) return Optional.empty();
        int cipherSuitesLen = ((payload[pos] & 0xFF) << 8) | (payload[pos + 1] & 0xFF);
        pos += 2 + cipherSuitesLen;
        
        if (pos >= offset + length) return Optional.empty();
        int compressionMethodsLen = payload[pos] & 0xFF;
        pos += 1 + compressionMethodsLen;
        
        if (pos + 1 >= offset + length) return Optional.empty();
        int extensionsTotalLen = ((payload[pos] & 0xFF) << 8) | (payload[pos + 1] & 0xFF);
        pos += 2;
        
        int extensionsEnd = pos + extensionsTotalLen;
        if (extensionsEnd > offset + length) {
            extensionsEnd = offset + length;
        }
        
        while (pos + 3 < extensionsEnd) {
            int extType = ((payload[pos] & 0xFF) << 8) | (payload[pos + 1] & 0xFF);
            int extLen = ((payload[pos + 2] & 0xFF) << 8) | (payload[pos + 3] & 0xFF);
            pos += 4;
            
            if (extType == 0x0000) { // Server Name Indication
                if (pos + 4 >= extensionsEnd) return Optional.empty();
                
                int listLen = ((payload[pos] & 0xFF) << 8) | (payload[pos + 1] & 0xFF);
                pos += 2;
                
                int sniType = payload[pos] & 0xFF;
                pos += 1;
                
                if (sniType != 0x00) return Optional.empty(); // Not host_name
                
                int sniLen = ((payload[pos] & 0xFF) << 8) | (payload[pos + 1] & 0xFF);
                pos += 2;
                
                if (pos + sniLen > extensionsEnd) return Optional.empty();
                String sni = new String(payload, pos, sniLen, StandardCharsets.US_ASCII).intern();
                return Optional.of(sni);
            } else {
                pos += extLen;
            }
        }
        
        return Optional.empty();
    }
}
