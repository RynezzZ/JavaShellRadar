package com.rynez.javashellradar.detector.rules;

import com.rynez.javashellradar.detector.DetectionContext;
import com.rynez.javashellradar.detector.DetectionResult;
import com.rynez.javashellradar.detector.Detector;
import com.rynez.javashellradar.detector.Evidence;
import com.rynez.javashellradar.detector.score.RiskScore;

public class ProxyDetector implements Detector {
    public String getName() {
        return "proxy-shape";
    }

    public void detect(DetectionContext context, DetectionResult result) {
        if (context == null || context.getClassName() == null || result == null || !result.hasEvidence()) {
            return;
        }
        String className = context.getClassName();
        if (className.indexOf("$Proxy") >= 0 && result.getScore() >= RiskScore.MEDIUM) {
            result.addEvidence(new Evidence(getName(), "proxy-with-risk-evidence", "Dynamic proxy class also has other risky evidence: " + className, RiskScore.LOW, "proxy"));
        }
    }
}
