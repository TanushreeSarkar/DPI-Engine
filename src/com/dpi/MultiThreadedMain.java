package com.dpi;

public class MultiThreadedMain {
    public static void main(String[] args) throws Exception {
        DpiEngine engine = new DpiEngine();
        engine.parseArgs(args);
        engine.run();
    }
}
