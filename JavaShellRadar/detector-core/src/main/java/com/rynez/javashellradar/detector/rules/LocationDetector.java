package com.rynez.javashellradar.detector.rules;

import com.rynez.javashellradar.detector.DetectionContext;
import com.rynez.javashellradar.detector.DetectionResult;
import com.rynez.javashellradar.detector.Detector;
import com.rynez.javashellradar.detector.Evidence;
import com.rynez.javashellradar.detector.score.RiskScore;

public class LocationDetector implements Detector {
    private static final String[] REMOTE_PROTOCOLS = new String[]{
            "http:",
            "https:",
            "ldap:",
            "rmi:",
            "ftp:"
    };

    public String getName() {
        return "location";
    }

    public void detect(DetectionContext context, DetectionResult result) {
        if (context == null) {
            return;
        }
        String location = context.getLocation();
        if (location == null || location.length() == 0) {
            if (isPlatformClass(context.getClassName())) {
                return;
            }
            result.addEvidence(new Evidence(getName(), "location-none",
                    "Class has no CodeSource location", 5, "location"));
            return;
        }
        String lower = location.toLowerCase();
        for (int i = 0; i < REMOTE_PROTOCOLS.length; i++) {
            if (lower.startsWith(REMOTE_PROTOCOLS[i])) {
                result.addEvidence(new Evidence(getName(), "location-remote",
                        "Class CodeSource uses remote protocol: " + location,
                        RiskScore.HIGH, "location"));
                return;
            }
        }
    }

    private boolean isPlatformClass(String className) {
        if (className == null) {
            return false;
        }
        return className.startsWith("java.")
                || className.startsWith("javax.")
                || className.startsWith("sun.")
                || className.startsWith("com.sun.")
                || className.startsWith("jdk.")
                || className.startsWith("org.w3c.")
                || className.startsWith("org.xml.");
    }
}
