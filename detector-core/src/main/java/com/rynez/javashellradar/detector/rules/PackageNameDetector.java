package com.rynez.javashellradar.detector.rules;

import com.rynez.javashellradar.detector.DetectionContext;
import com.rynez.javashellradar.detector.DetectionResult;
import com.rynez.javashellradar.detector.Detector;
import com.rynez.javashellradar.detector.Evidence;
import com.rynez.javashellradar.detector.score.RiskScore;

public class PackageNameDetector implements Detector {
    private static final String[] RISK_PREFIXES = new String[]{
            "net.rebeyond.",
            "com.metasploit."
    };

    public String getName() {
        return "package-name";
    }

    public void detect(DetectionContext context, DetectionResult result) {
        if (context == null || context.getClassName() == null) {
            return;
        }
        String className = context.getClassName();
        for (int i = 0; i < RISK_PREFIXES.length; i++) {
            String prefix = RISK_PREFIXES[i];
            if (className.startsWith(prefix)) {
                result.addEvidence(new Evidence(getName(), "risk-package-prefix",
                        "Class name starts with known memshell package prefix: " + prefix,
                        RiskScore.HIGH, "package"));
                return;
            }
        }
    }
}
