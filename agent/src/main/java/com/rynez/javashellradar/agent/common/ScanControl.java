package com.rynez.javashellradar.agent.common;

public final class ScanControl {
    private static volatile Thread workerThread;
    private static volatile long deadlineMillis;

    private ScanControl() {
    }

    public static void begin(Thread worker, long timeoutMillis) {
        workerThread = worker;
        deadlineMillis = timeoutMillis <= 0L ? 0L : System.currentTimeMillis() + timeoutMillis;
    }

    public static void end(Thread worker) {
        if (workerThread == worker) {
            workerThread = null;
            deadlineMillis = 0L;
        }
    }

    public static void cancel(Thread worker) {
        if (worker != null && workerThread == worker) {
            worker.interrupt();
        }
    }

    public static void checkpoint() {
        if (Thread.currentThread().isInterrupted()) {
            throw new ScanCancelledException("scan interrupted");
        }
        long deadline = deadlineMillis;
        if (deadline > 0L && System.currentTimeMillis() >= deadline) {
            Thread.currentThread().interrupt();
            throw new ScanCancelledException("scan deadline exceeded");
        }
    }

    public static boolean deadlineExceeded() {
        long deadline = deadlineMillis;
        return deadline > 0L && System.currentTimeMillis() >= deadline;
    }
}
