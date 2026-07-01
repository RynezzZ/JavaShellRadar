package com.rynez.javashellradar.detector.rules;

import com.rynez.javashellradar.detector.DetectionContext;
import com.rynez.javashellradar.detector.DetectionResult;
import com.rynez.javashellradar.detector.Detector;
import com.rynez.javashellradar.detector.Evidence;
import com.rynez.javashellradar.detector.score.RiskScore;

public class ClassNameDetector implements Detector {
    public String getName() {
        return "class-name";
    }

    public void detect(DetectionContext context, DetectionResult result) {
        if (context == null || context.getClassName() == null) {
            return;
        }
        String className = context.getClassName();
        if (className.indexOf("$$BCEL$$") >= 0 || className.indexOf("$l$8b$I$A$A$A") >= 0) {
            add(result, "bcel", "Class name contains BCEL payload marker: " + className, RiskScore.HIGH);
        } else if (className.startsWith("jdk.nashorn.internal.scripts.Script$")) {
            add(result, "nashorn-script", "Class name looks like Nashorn generated script: " + className, RiskScore.MEDIUM);
        } else if (className.startsWith("org.mozilla.javascript.gen.")) {
            add(result, "rhino-script", "Class name looks like Rhino generated script: " + className, RiskScore.MEDIUM);
        } else if (className.indexOf("$Proxy") >= 0) {
            add(result, "dynamic-proxy", "Class name looks like JDK dynamic proxy: " + className, RiskScore.LOW);
        } else if (looksLikeJspClass(className)) {
            add(result, "jsp-class", "Class name looks like generated JSP class: " + className, RiskScore.LOW);
        }
    }

    private void add(DetectionResult result, String ruleName, String description, int score) {
        result.addEvidence(new Evidence(getName(), ruleName, description, score, "class-name"));
    }

    private boolean looksLikeJspClass(String className) {
        String lower = className.toLowerCase();
        return lower.indexOf("_jsp") >= 0 || lower.indexOf(".jsp.") >= 0 || lower.endsWith("jsp");
    }
}
