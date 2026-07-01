package com.rynez.javashellradar.detector.rules;

import com.rynez.javashellradar.detector.DetectionContext;
import com.rynez.javashellradar.detector.DetectionResult;
import com.rynez.javashellradar.detector.Detector;
import com.rynez.javashellradar.detector.Evidence;
import com.rynez.javashellradar.detector.score.RiskScore;

public class MethodHandleDetector implements Detector {
    public String getName() {
        return "method-handle-shape";
    }

    public void detect(DetectionContext context, DetectionResult result) {
        if (context == null || context.getClassName() == null) {
            return;
        }
        String className = context.getClassName();
        if (className.indexOf("java.lang.invoke.BoundMethodHandle$Species_") < 0) {
            return;
        }
        Class targetClass = context.getTargetClass();
        Class superclass = targetClass == null ? null : targetClass.getSuperclass();
        String superclassName = superclass == null ? null : superclass.getName();
        if (!"java.lang.invoke.BoundMethodHandle".equals(superclassName)) {
            result.addEvidence(new Evidence(getName(), "unexpected-bound-method-handle-superclass", "BoundMethodHandle species class has unexpected superclass: " + superclassName, RiskScore.HIGH, "method-handle"));
        }
    }
}
