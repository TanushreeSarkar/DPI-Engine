package com.dpi;

public record ParsedPacket(RawPacket raw, FiveTuple tuple, byte[] payload, int payloadOffset, int payloadLength) {
}
