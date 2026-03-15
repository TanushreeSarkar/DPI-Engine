package com.dpi;

import java.util.Optional;
import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.TimeUnit;

public class TSQueue<T> {
    private final ArrayBlockingQueue<T> queue;

    public TSQueue(int capacity) {
        this.queue = new ArrayBlockingQueue<>(capacity);
    }

    public void push(T item) throws InterruptedException {
        queue.put(item);
    }

    public T pop() throws InterruptedException {
        return queue.take();
    }

    public Optional<T> poll(long timeoutMs) throws InterruptedException {
        T item = queue.poll(timeoutMs, TimeUnit.MILLISECONDS);
        return Optional.ofNullable(item);
    }

    public int size() {
        return queue.size();
    }
}
