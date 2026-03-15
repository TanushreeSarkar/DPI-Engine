package com.dpi;

public record RawPacket(long tsSec, long tsUsec, int inclLen, int origLen, byte[] data) {
}
