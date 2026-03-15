package com.dpi;

import java.io.InputStream;
import java.lang.reflect.Method;
import java.util.Optional;
import java.util.logging.Logger;

public class LiveCapture {
    private static final Logger LOGGER = Logger.getLogger(LiveCapture.class.getName());

    private final TSQueue<RawPacket> queue = new TSQueue<>(65536);
    private final PacketBufferPool pool;
    private volatile boolean running = false;
    private volatile boolean failed = false;
    private Thread captureThread;
    private String interfaceName;

    public LiveCapture(PacketBufferPool pool) {
        this.pool = pool;
    }

    public void start(String interfaceName) {
        this.interfaceName = interfaceName;
        running = true;
        captureThread = new Thread(this::runCapture, "LiveCapture-" + interfaceName);
        captureThread.setDaemon(true);
        captureThread.start();
    }

    public void stop() {
        running = false;
        if (captureThread != null) captureThread.interrupt();
    }

    public TSQueue<RawPacket> getQueue() { return queue; }

    private void runCapture() {
        boolean usePcap4j = false;
        try {
            Class.forName("org.pcap4j.core.Pcaps");
            usePcap4j = true;
        } catch (ClassNotFoundException e) {
            usePcap4j = false;
        }

        if (usePcap4j) {
            LOGGER.info("Starting live capture using pcap4j on " + interfaceName);
            runPcap4jCapture();
        } else {
            LOGGER.info("Starting live capture using tcpdump fallback on " + interfaceName);
            runTcpdumpCapture();
        }
    }

    @SuppressWarnings({"unchecked", "rawtypes"})
    private void runPcap4jCapture() {
        try {
            Class<?> nifClass = Class.forName("org.pcap4j.core.PcapNetworkInterface");
            Class<?> promiscuousModeClass = Class.forName("org.pcap4j.core.PcapNetworkInterface$PromiscuousMode");
            Object promiscuousMode = Enum.valueOf((Class<Enum>)promiscuousModeClass, "PROMISCUOUS");

            Class<?> pcapsClass = Class.forName("org.pcap4j.core.Pcaps");
            Method getDevByName = pcapsClass.getMethod("getDevByName", String.class);
            Object nif = getDevByName.invoke(null, interfaceName);

            if (nif == null) {
                LOGGER.severe("Interface not found: " + interfaceName);
                failed = true;
                return;
            }

            Method openLive = nifClass.getMethod("openLive", int.class, promiscuousModeClass, int.class);
            Object handle = openLive.invoke(nif, 65535, promiscuousMode, 10);

            Class<?> handleClass = Class.forName("org.pcap4j.core.PcapHandle");
            Method getNextPacket = handleClass.getMethod("getNextPacket");
            Method closeHandle = handleClass.getMethod("close");
            
            Class<?> pcapPacketClass = Class.forName("org.pcap4j.packet.Packet");
            Method getRawData = pcapPacketClass.getMethod("getRawData");
            
            Method getTimestamp = handleClass.getMethod("getTimestamp");

            while (running && !Thread.currentThread().isInterrupted()) {
                Object packet = getNextPacket.invoke(handle);
                if (packet != null) {
                    byte[] rawData = (byte[]) getRawData.invoke(packet);
                    Object tsObj = getTimestamp.invoke(handle);
                    long tsMs = tsObj != null ? ((java.util.Date)tsObj).getTime() : System.currentTimeMillis();
                    long tsSec = tsMs / 1000;
                    long tsUsec = (tsMs % 1000) * 1000;

                    byte[] dataBuf = (pool != null) ? pool.acquire() : new byte[rawData.length];
                    System.arraycopy(rawData, 0, dataBuf, 0, rawData.length);
                    
                    queue.push(new RawPacket(tsSec, tsUsec, rawData.length, rawData.length, dataBuf));
                }
            }
            closeHandle.invoke(handle);

        } catch (Exception e) {
            LOGGER.severe("pcap4j capture failed: " + e.getMessage());
            failed = true;
        }
    }

    private void runTcpdumpCapture() {
        Process process = null;
        try {
            process = Runtime.getRuntime().exec(new String[]{"tcpdump", "-i", interfaceName, "-w", "-", "-U", "--immediate-mode"});
            
            InputStream is = new java.io.BufferedInputStream(process.getInputStream(), 8192);
            
            try (PcapReader reader = new PcapReader(is, pool)) {
                Optional<RawPacket> rawOpt;
                while (running && !Thread.currentThread().isInterrupted()) {
                    rawOpt = reader.readNextPacket();
                    if (rawOpt.isPresent()) {
                        queue.push(rawOpt.get());
                    } else if (process.waitFor(1, java.util.concurrent.TimeUnit.MILLISECONDS) && process.exitValue() != 0) {
                        LOGGER.warning("tcpdump process exited prematurely with code " + process.exitValue());
                        failed = true;
                        break;
                    }
                }
            }
        } catch (Exception e) {
            if (running) {
                LOGGER.warning("tcpdump capture failed: " + e.getMessage());
                failed = true;
            }
        } finally {
            if (process != null) {
                process.destroyForcibly();
            }
        }
    }
}
