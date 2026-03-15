package com.dpi;

import java.io.IOException;
import java.nio.file.*;
import java.util.*;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CopyOnWriteArraySet;
import java.util.logging.Logger;

public class RuleManager {
    private static final Logger LOGGER = Logger.getLogger(RuleManager.class.getName());
    
    private final Set<Long> blockedIps = new CopyOnWriteArraySet<>();
    private final Set<AppType> blockedApps = Collections.synchronizedSet(EnumSet.noneOf(AppType.class));
    private final List<String> blockedDomains = new CopyOnWriteArrayList<>();
    
    private Thread watchThread;
    
    public void blockIp(String ipStr) {
        long ip = parseIp(ipStr);
        blockedIps.add(ip);
    }
    
    public void blockApp(AppType app) {
        blockedApps.add(app);
    }
    
    public void blockDomain(String domain) {
        if (!blockedDomains.contains(domain)) {
            blockedDomains.add(domain);
        }
    }
    
    public boolean isBlocked(int srcIp, AppType app, String sni) {
        if (blockedApps.contains(app)) return true;
        
        long unsignedIp = Integer.toUnsignedLong(srcIp);
        if (blockedIps.contains(unsignedIp)) return true;
        
        if (sni != null && !sni.isEmpty()) {
            for (String domain : blockedDomains) {
                if (sni.contains(domain)) {
                    return true;
                }
            }
        }
        
        return false;
    }
    
    public void loadFromFile(Path file) throws IOException {
        List<String> lines = Files.readAllLines(file);
        
        Set<Long> newIps = new HashSet<>();
        Set<AppType> newApps = EnumSet.noneOf(AppType.class);
        List<String> newDomains = new ArrayList<>();
        
        for (String line : lines) {
            line = line.trim();
            if (line.isEmpty() || line.startsWith("#")) continue;
            
            String[] parts = line.split(":", 2);
            if (parts.length != 2) continue;
            
            String type = parts[0].trim().toUpperCase();
            String value = parts[1].trim();
            
            try {
                switch (type) {
                    case "IP":
                        newIps.add(parseIp(value));
                        break;
                    case "APP":
                        newApps.add(AppType.valueOf(value.toUpperCase()));
                        break;
                    case "DOMAIN":
                        newDomains.add(value);
                        break;
                }
            } catch (IllegalArgumentException e) {
                LOGGER.warning("Invalid rule: " + line);
            }
        }
        
        blockedIps.clear();
        blockedIps.addAll(newIps);
        
        blockedApps.clear();
        blockedApps.addAll(newApps);
        
        blockedDomains.clear();
        blockedDomains.addAll(newDomains);
        
        LOGGER.info(String.format("Loaded %d IP rules, %d App rules, %d Domain rules", 
                newIps.size(), newApps.size(), newDomains.size()));
    }
    
    public void startWatchService(Path file) {
        if (file == null || !Files.exists(file)) return;
        
        watchThread = new Thread(() -> {
            try (WatchService watchService = FileSystems.getDefault().newWatchService()) {
                Path dir = file.getParent();
                if (dir == null) dir = Paths.get(".");
                
                dir.register(watchService, StandardWatchEventKinds.ENTRY_MODIFY);
                
                while (!Thread.currentThread().isInterrupted()) {
                    WatchKey key = watchService.take();
                    for (WatchEvent<?> event : key.pollEvents()) {
                        if (event.kind() == StandardWatchEventKinds.OVERFLOW) continue;
                        
                        Path modifiedFile = (Path) event.context();
                        if (modifiedFile.getFileName().equals(file.getFileName())) {
                            LOGGER.info("Rules file modified, reloading...");
                            try {
                                Thread.sleep(100); // Allow write to complete
                                loadFromFile(file);
                            } catch (Exception e) {
                                LOGGER.warning("Failed to reload rules: " + e.getMessage());
                            }
                        }
                    }
                    if (!key.reset()) break;
                }
            } catch (Exception e) {
                LOGGER.warning("Watch service stopped: " + e.getMessage());
            }
        });
        watchThread.setDaemon(true);
        watchThread.setName("RuleWatchService");
        watchThread.start();
    }
    
    private long parseIp(String ipStr) {
        String[] parts = ipStr.split("\\.");
        if (parts.length != 4) throw new IllegalArgumentException("Invalid IP: " + ipStr);
        long ip = 0;
        for (int i = 0; i < 4; i++) {
            ip = (ip << 8) | (Integer.parseInt(parts[i]) & 0xFF);
        }
        return ip;
    }
}
