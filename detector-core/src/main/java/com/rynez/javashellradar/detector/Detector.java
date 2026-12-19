package com.rynez.javashellradar.detector;

public interface Detector {
    String getName();

    void detect(DetectionContext context, DetectionResult result);
}
