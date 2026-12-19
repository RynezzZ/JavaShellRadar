package com.rynez.javashellradar.detector.rules;

import com.rynez.javashellradar.detector.DetectionContext;
import com.rynez.javashellradar.detector.DetectionResult;
import com.rynez.javashellradar.detector.Detector;
import com.rynez.javashellradar.detector.Evidence;
import com.rynez.javashellradar.detector.score.RiskScore;

public class DecompiledKeywordDetector implements Detector {
    private static final String[] RISK_KEYWORDS = new String[]{
            "javax.crypto.",
            "ProcessBuilder",
            "getRuntime",
            "shell"
    };

    public String getName() {
        return "decompiled-keyword";
    }

    public void detect(DetectionContext context, DetectionResult result) {
        if (context == null || context.getDecompiledText() == null) {
            return;
        }
        String content = context.getDecompiledText();
        for (int i = 0; i < RISK_KEYWORDS.length; i++) {
            String keyword = RISK_KEYWORDS[i];
            if (content.indexOf(keyword) >= 0) {
                result.addEvidence(new Evidence(getName(), "risk-keyword",
                        "Decompiled class contains risk keyword: " + keyword,
                        RiskScore.HIGH, "keyword"));
                return;
            }
        }
    }
}
