package com.rynez.javashellradar.detector;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

public class DetectorChain {
    private final List<Detector> detectors = new ArrayList<Detector>();

    public DetectorChain addDetector(Detector detector) {
        if (detector != null) {
            detectors.add(detector);
        }
        return this;
    }

    public DetectionResult detect(DetectionContext context) {
        DetectionResult result = new DetectionResult(context);
        detect(context, result);
        return result;
    }

    public DetectionResult detect(DetectionContext context, DetectionResult result) {
        if (result == null) {
            result = new DetectionResult(context);
        }
        for (int i = 0; i < detectors.size(); i++) {
            Detector detector = detectors.get(i);
            detector.detect(context, result);
        }
        return result;
    }

    public List<Detector> getDetectors() {
        return Collections.unmodifiableList(detectors);
    }
}
