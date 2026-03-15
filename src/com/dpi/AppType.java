package com.dpi;

public enum AppType {
    UNKNOWN, HTTP, HTTPS, DNS, GOOGLE, YOUTUBE, FACEBOOK, NETFLIX, 
    TWITTER, GITHUB, TWITCH, STEAM, TIKTOK, WHATSAPP, ZOOM, CLOUDFLARE, AKAMAI;

    public static AppType sniToAppType(String sni) {
        if (sni == null || sni.isEmpty()) return UNKNOWN;
        String lower = sni.toLowerCase();
        if (lower.contains("google")) return GOOGLE;
        if (lower.contains("youtube") || lower.contains("googlevideo")) return YOUTUBE;
        if (lower.contains("facebook") || lower.contains("fbcdn")) return FACEBOOK;
        if (lower.contains("netflix") || lower.contains("nflx")) return NETFLIX;
        if (lower.contains("twitter") || lower.contains("twimg") || lower.contains("t.co")) return TWITTER;
        if (lower.contains("github")) return GITHUB;
        if (lower.contains("twitch") || lower.contains("ttvnw")) return TWITCH;
        if (lower.contains("steam") || lower.contains("steampowered")) return STEAM;
        if (lower.contains("tiktok") || lower.contains("byteoversea")) return TIKTOK;
        if (lower.contains("whatsapp") || lower.contains("wa.me")) return WHATSAPP;
        if (lower.contains("zoom.us")) return ZOOM;
        if (lower.contains("cloudflare")) return CLOUDFLARE;
        if (lower.contains("akamai") || lower.contains("akamaiedge")) return AKAMAI;
        return UNKNOWN;
    }
}
