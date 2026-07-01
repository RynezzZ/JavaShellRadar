package com.rynez.javashellradar.detector.rules;

import com.rynez.javashellradar.detector.DetectionContext;
import com.rynez.javashellradar.detector.DetectionResult;
import com.rynez.javashellradar.detector.Detector;
import com.rynez.javashellradar.detector.Evidence;
import com.rynez.javashellradar.detector.score.RiskScore;

public class ClassLoaderDetector implements Detector {
    public String getName() {
        return "class-loader";
    }

    public void detect(DetectionContext context, DetectionResult result) {
        if (context == null || context.getClassLoaderName() == null) {
            return;
        }
        String classLoaderName = context.getClassLoaderName();
        String lower = classLoaderName.toLowerCase();
        if (classLoaderName.endsWith(".JasperLoader") || classLoaderName.indexOf("JasperLoader") >= 0) {
            result.addEvidence(new Evidence(getName(), "jasper-loader",
                    "ClassLoader looks like JSP JasperLoader: " + classLoaderName,
                    RiskScore.MEDIUM, "class-loader"));
        } else if (lower.indexOf("payload") >= 0) {
            result.addEvidence(new Evidence(getName(), "payload-loader",
                    "ClassLoader name contains payload marker: " + classLoaderName,
                    RiskScore.MEDIUM, "class-loader"));
        } else if (lower.indexOf("jsp") >= 0 && lower.indexOf("loader") >= 0) {
            result.addEvidence(new Evidence(getName(), "jsp-loader",
                    "ClassLoader name looks JSP related: " + classLoaderName,
                    RiskScore.LOW, "class-loader"));
        }
    }
}
