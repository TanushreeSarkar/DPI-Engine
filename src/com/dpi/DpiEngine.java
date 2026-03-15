package com.dpi;

import java.io.*;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.*;

public class DpiEngine {
    
    private String inputPcap;
    private String outputPcap;
    private int numLbs = 1;
    private int numFps = 4;
    private RuleManager rules = new RuleManager();
    private String rulesPath;
    private String liveInterface;
    
    private long totalPackets = 0;
    private long totalBytes = 0;
    private long tcpCount = 0;
    private long udpCount = 0;
    
    public void parseArgs(String[] args) {
        if (args.length < 2) {
            System.err.println("Usage: java com.dpi.MultiThreadedMain <input.pcap> <output.pcap> [options]");
            System.exit(1);
        }
        inputPcap = args[0];
        outputPcap = args[1];
        
        for (int i = 2; i < args.length; i++) {
            switch(args[i]) {
                case "--lbs": numLbs = Integer.parseInt(args[++i]); break;
                case "--fps": numFps = Integer.parseInt(args[++i]); break;
                case "--block-app": rules.blockApp(AppType.valueOf(args[++i].toUpperCase())); break;
                case "--block-ip": rules.blockIp(args[++i]); break;
                case "--block-domain": rules.blockDomain(args[++i]); break;
                case "--rules-file": rulesPath = args[++i]; break;
                case "--live": liveInterface = args[++i]; break;
            }
        }
    }
    
    public void run() throws Exception {
        if (rulesPath != null) {
            Path p = Paths.get(rulesPath);
            rules.loadFromFile(p);
            rules.startWatchService(p);
        }
        
        PacketBufferPool pool = new PacketBufferPool();
        TSQueue<ParsedPacket> outputQueue = new TSQueue<>(200000);
        
        List<TSQueue<ParsedPacket>> fpQueues = new ArrayList<>();
        List<FastPath> fps = new ArrayList<>();
        List<Thread> fpThreads = new ArrayList<>();
        
        for (int i = 0; i < numFps; i++) {
            TSQueue<ParsedPacket> q = new TSQueue<>(65536);
            fpQueues.add(q);
            FastPath fp = new FastPath(i, q, outputQueue, rules, pool);
            fps.add(fp);
            Thread t = new Thread(fp, "FP-" + i);
            fpThreads.add(t);
            t.start();
        }
        
        List<TSQueue<ParsedPacket>> lbQueues = new ArrayList<>();
        List<LoadBalancer> lbs = new ArrayList<>();
        List<Thread> lbThreads = new ArrayList<>();
        
        for (int i = 0; i < numLbs; i++) {
            TSQueue<ParsedPacket> q = new TSQueue<>(65536);
            lbQueues.add(q);
            LoadBalancer lb = new LoadBalancer(i, q, fpQueues);
            lbs.add(lb);
            Thread t = new Thread(lb, "LB-" + i);
            lbThreads.add(t);
            t.start();
        }
        
        Thread liveStats = new Thread(() -> {
            try {
                java.util.List<java.lang.management.GarbageCollectorMXBean> gcBeans = 
                    java.lang.management.ManagementFactory.getGarbageCollectorMXBeans();
                while (!Thread.currentThread().isInterrupted()) {
                    Thread.sleep(5000);
                    long processed = 0;
                    long dropped = 0;
                    for (FastPath fp : fps) {
                        FastPath.FastPathStats st = fp.getStats();
                        processed += st.processedCount();
                        dropped += st.droppedCount();
                    }
                    long gcCount = 0;
                    long gcTime = 0;
                    for (java.lang.management.GarbageCollectorMXBean bean : gcBeans) {
                        long count = bean.getCollectionCount();
                        if (count > 0) gcCount += count;
                        long time = bean.getCollectionTime();
                        if (time > 0) gcTime += time;
                    }
                    System.out.printf("[GC] collections=%d total_pause=%dms | pkts=%d fwd=%d drop=%d\n", 
                        gcCount, gcTime, totalPackets, processed - dropped, dropped);
                }
            } catch (InterruptedException e) {
            }
        });
        liveStats.setDaemon(true);
        liveStats.start();
        
        long[] writerStats = new long[]{0, 0}; 
        Thread writerThread = new Thread(() -> {
            try (DataOutputStream out = new DataOutputStream(new FileOutputStream(outputPcap))) {
                ByteBuffer globalHdr = ByteBuffer.allocate(24).order(ByteOrder.LITTLE_ENDIAN);
                globalHdr.putInt((int)0xa1b2c3d4).putShort((short)2).putShort((short)4)
                         .putInt(0).putInt(0).putInt(65535).putInt(1);
                out.write(globalHdr.array());
                
                while (true) {
                    Optional<ParsedPacket> pktOpt = outputQueue.poll(100);
                    if (pktOpt.isPresent()) {
                        ParsedPacket p = pktOpt.get();
                        SimpleMain.writePacket(out, p.raw());
                        pool.release(p.raw().data());
                        writerStats[0]++;
                        writerStats[1] += p.raw().inclLen();
                    } else if (Thread.currentThread().isInterrupted()) {
                        while ((pktOpt = outputQueue.poll(0)).isPresent()) {
                            SimpleMain.writePacket(out, pktOpt.get().raw());
                            pool.release(pktOpt.get().raw().data());
                            writerStats[0]++;
                        }
                        break;
                    }
                }
            } catch (Exception e) {
                e.printStackTrace();
            }
        });
        writerThread.start();
        
        if (liveInterface != null) {
            LiveCapture live = new LiveCapture(pool);
            live.start(liveInterface);
            int lbIdx = 0;
            try {
                while (true) {
                    Optional<RawPacket> rawOpt = live.getQueue().poll(100);
                    if (rawOpt.isPresent()) {
                        RawPacket raw = rawOpt.get();
                        totalPackets++;
                        totalBytes += raw.inclLen();
                        
                        Optional<ParsedPacket> parsedOpt = PacketParser.parse(raw);
                        if (parsedOpt.isPresent()) {
                            ParsedPacket p = parsedOpt.get();
                            if (p.tuple().protocol() == 6) tcpCount++;
                            else if (p.tuple().protocol() == 17) udpCount++;
                            
                            lbQueues.get(lbIdx).push(p);
                            lbIdx = (lbIdx + 1) % numLbs;
                        } else {
                            outputQueue.push(new ParsedPacket(raw, new FiveTuple(0,0,(short)0,(short)0,(byte)0), new byte[0], 0, 0));
                        }
                    } else if (Thread.currentThread().isInterrupted()) {
                        break;
                    }
                }
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            } finally {
                live.stop();
            }
        } else {
            try (PcapReader reader = new PcapReader(inputPcap, pool)) {
                Optional<RawPacket> rawOpt;
                int lbIdx = 0;
                while ((rawOpt = reader.readNextPacket()).isPresent()) {
                    RawPacket raw = rawOpt.get();
                    totalPackets++;
                    totalBytes += raw.inclLen();
                    
                    Optional<ParsedPacket> parsedOpt = PacketParser.parse(raw);
                    if (parsedOpt.isPresent()) {
                        ParsedPacket p = parsedOpt.get();
                        if (p.tuple().protocol() == 6) tcpCount++;
                        else if (p.tuple().protocol() == 17) udpCount++;
                        
                        lbQueues.get(lbIdx).push(p);
                        lbIdx = (lbIdx + 1) % numLbs;
                    } else {
                        outputQueue.push(new ParsedPacket(raw, new FiveTuple(0,0,(short)0,(short)0,(byte)0), new byte[0], 0, 0));
                    }
                }
            }
        }
        
        System.out.println("PCAP exhausted. Signalling shutdown...");
        for (LoadBalancer lb : lbs) lb.stop();
        for (Thread t : lbThreads) t.join();
        
        for (FastPath fp : fps) fp.stop();
        for (Thread t : fpThreads) t.join();
        
        writerThread.interrupt();
        writerThread.join();
        liveStats.interrupt();
        
        generateReport(fps, lbs, writerStats[0]);
    }
    
    private void generateReport(List<FastPath> fps, List<LoadBalancer> lbs, long finalForwarded) throws IOException {
        long dropped = 0;
        long processed = 0;
        Map<AppType, Long> appBreakdown = new HashMap<>();
        Set<String> allSnis = new HashSet<>();
        List<Flow> allFlows = new ArrayList<>();
        
        for (FastPath fp : fps) {
            FastPath.FastPathStats st = fp.getStats();
            dropped += st.droppedCount();
            processed += st.processedCount();
            for (Flow f : fp.getTracker().getFlows()) {
                allFlows.add(f);
                appBreakdown.merge(f.getAppType(), 1L, Long::sum);
                if (!f.getSni().isEmpty()) allSnis.add(f.getSni());
            }
        }
        
        System.out.println("\n+-------------------------------------------------+");
        System.out.println("|               DPI ENGINE REPORT                 |");
        System.out.println("+-------------------------------------------------+");
        System.out.printf("| Total Packets : %-31d |\n", totalPackets);
        System.out.printf("| Total Bytes   : %-31d |\n", totalBytes);
        System.out.printf("| TCP / UDP     : %d / %-25d |\n", tcpCount, udpCount);
        System.out.printf("| Forwarded     : %-31d |\n", finalForwarded);
        System.out.printf("| Dropped       : %-31d |\n", dropped);
        System.out.println("+-------------------------------------------------+");
        
        for (LoadBalancer lb : lbs) {
             System.out.printf("| LB-%-2d dispatched: %-28d |\n", lb.getId(), lb.getDispatchedCount());
        }
        for (FastPath fp : fps) {
             FastPath.FastPathStats st = fp.getStats();
             System.out.printf("| FP-%-2d processed: %-29d |\n", st.id(), st.processedCount());
        }
        System.out.println("+-------------------------------------------------+");
        
        System.out.println("Application Breakdown:");
        for (Map.Entry<AppType, Long> e : appBreakdown.entrySet()) {
             double pct = allFlows.isEmpty() ? 0 : (double) e.getValue() / allFlows.size() * 100.0;
             int bars = (int) (pct / 2);
             StringBuilder sb = new StringBuilder();
             for (int i=0; i<bars; i++) sb.append("#");
             System.out.printf("%-12s: %5d [%-50s] %.1f%%\n", e.getKey().name(), e.getValue(), sb.toString(), pct);
        }
        
        System.out.println("\nDetected SNIs:");
        allSnis.stream().sorted().forEach(s -> System.out.println(" - " + s));
        
        System.out.println("\nTop 10 Flows by Bandwidth:");
        allFlows.sort((a,b) -> Long.compare(b.getByteCount(), a.getByteCount()));
        for (int i=0; i<Math.min(10, allFlows.size()); i++) {
             Flow f = allFlows.get(i);
             long durationUs = (f.getLastSeenNs() - f.getFirstSeenNs()) / 1_000L;
             System.out.printf(" %2d. IP:%s Port:%d App:%-10s Bytes:%d SNI:%s Duration:%d.%03dms\n", 
                 (i+1),
                 intToIp(f.getTuple().srcIp()), 
                 Short.toUnsignedInt(f.getTuple().srcPort()),
                 f.getAppType(), f.getByteCount(), f.getSni(),
                 durationUs / 1000, durationUs % 1000);
        }
        
        StringBuilder json = new StringBuilder();
        json.append("{\n");
        json.append("  \"totalPackets\": ").append(totalPackets).append(",\n");
        json.append("  \"totalBytes\": ").append(totalBytes).append(",\n");
        json.append("  \"forwarded\": ").append(finalForwarded).append(",\n");
        json.append("  \"dropped\": ").append(dropped).append(",\n");
        json.append("  \"apps\": {\n");
        int idx = 0;
        for (Map.Entry<AppType, Long> e : appBreakdown.entrySet()) {
            json.append("    \"").append(e.getKey().name()).append("\": ").append(e.getValue());
            if (++idx < appBreakdown.size()) json.append(",");
            json.append("\n");
        }
        json.append("  }\n}\n");
        
        Path parent = Paths.get(outputPcap).getParent();
        Path reportFile = parent != null ? parent.resolve("report.json") : Paths.get("report.json");
        Files.writeString(reportFile, json.toString());
        System.out.println("Saved JSON report to " + reportFile);
    }
    
    public static String intToIp(int ip) {
        return String.format("%d.%d.%d.%d", 
            (ip >> 24) & 0xFF, (ip >> 16) & 0xFF, (ip >> 8) & 0xFF, ip & 0xFF);
    }
}
