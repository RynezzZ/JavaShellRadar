package com.rynez.javashellradar.agent.common;

public class ScanCancelledException extends RuntimeException {
    public ScanCancelledException(String message) {
        super(message);
    }
}
