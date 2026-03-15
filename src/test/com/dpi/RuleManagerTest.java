package com.dpi;

import java.io.File;
import java.io.FileWriter;

public class RuleManagerTest {
    public static void main(String[] args) throws Exception {
        RuleManager rm = new RuleManager();
        File f = File.createTempFile("rules", ".txt");
        f.deleteOnExit();
        
        try (FileWriter fw = new FileWriter(f)) {
            fw.write("IP: 192.168.1.1\n");
            fw.write("APP: YOUTUBE\n");
            fw.write("DOMAIN: badsite.com\n");
        }
        
        rm.loadFromFile(f.toPath());
        
        assert rm.isBlocked(0xC0A80101, AppType.UNKNOWN, "") : "IP block failed";
        assert rm.isBlocked(0, AppType.YOUTUBE, "") : "App block failed";
        assert rm.isBlocked(0, AppType.UNKNOWN, "www.badsite.com") : "Domain block failed";
        assert !rm.isBlocked(0, AppType.UNKNOWN, "goodsite.com") : "False positive block";
        
        System.out.println("RuleManagerTest passed.");
    }
}
