package com.rynez.javashellradar.detector.rules;

import com.rynez.javashellradar.detector.DetectionContext;
import com.rynez.javashellradar.detector.DetectionResult;
import com.rynez.javashellradar.detector.Detector;
import com.rynez.javashellradar.detector.Evidence;
import com.rynez.javashellradar.detector.score.RiskScore;

import java.lang.reflect.Method;
import java.lang.reflect.Proxy;

public class ClassNameDetector implements Detector {
    public String getName() {
        return "class-name";
    }

    public void detect(DetectionContext context, DetectionResult result) {
        if (context == null || context.getClassName() == null) {
            return;
        }
        String className = context.getClassName();
        Class targetClass = context.getTargetClass();
        boolean noLocation = context.getLocation() == null || context.getLocation().length() == 0;

        if (className.indexOf("$$BCEL$$") >= 0 || className.indexOf("$l$8b$I$A$A$A") >= 0) {
            add(result, "bcel", "Class name contains BCEL payload marker: " + className, RiskScore.HIGH);
        } else if (isSpoofedLambdaClassName(className, targetClass, context.getModifiableClass(), noLocation)) {
            result.addEvidence(new Evidence(getName(), "spoofed-lambda-class-name",
                    "Normal definable class spoofs JVM lambda naming convention: " + className,
                    RiskScore.HIGH, "class-name.spoof"));
        } else if (className.startsWith("jdk.nashorn.internal.scripts.Script$")) {
            add(result, "nashorn-script", "Class name looks like Nashorn generated script: " + className, RiskScore.MEDIUM);
        } else if (className.startsWith("org.mozilla.javascript.gen.")) {
            add(result, "rhino-script", "Class name looks like Rhino generated script: " + className, RiskScore.MEDIUM);
        } else if (looksLikeJdkProxy(className)) {
            if (targetClass != null && !Proxy.isProxyClass(targetClass) && noLocation) {
                result.addEvidence(new Evidence(getName(), "spoofed-proxy-class-name",
                        "Non-Proxy memory class spoofs JDK dynamic proxy naming convention: " + className,
                        RiskScore.HIGH, "class-name.spoof"));
            } else {
                add(result, "dynamic-proxy", "Class name looks like JDK dynamic proxy: " + className, RiskScore.LOW);
            }
        } else if (looksLikeJspClass(className)) {
            add(result, "jsp-class", "Class name looks like generated JSP class: " + className, RiskScore.LOW);
        }
    }

    private void add(DetectionResult result, String ruleName, String description, int score) {
        result.addEvidence(new Evidence(getName(), ruleName, description, score, "class-name"));
    }

    private static boolean isSpoofedLambdaClassName(String className, Class targetClass,
                                                    Boolean modifiableClass, boolean noLocation) {
        if (className.indexOf("$$Lambda$") < 0) {
            return false;
        }
        // Genuine JVM anonymous/hidden lambdas carry '/' in Class#getName() across JDK 8-21+.
        if (className.indexOf('/') >= 0) {
            return false;
        }
        if (targetClass != null && isHiddenClass(targetClass)) {
            return false;
        }
        if (Boolean.TRUE.equals(modifiableClass)) {
            return true;
        }
        return noLocation && (targetClass == null || !targetClass.isSynthetic());
    }

    public static boolean isHiddenClass(Class targetClass) {
        if (targetClass == null) {
            return false;
        }
        try {
            Method method = Class.class.getMethod("isHidden");
            Object value = method.invoke(targetClass);
            return Boolean.TRUE.equals(value);
        } catch (Throwable ignored) {
            return false;
        }
    }

    private boolean looksLikeJspClass(String className) {
        String lower = className.toLowerCase();
        return lower.startsWith("org.apache.jsp.")
                || lower.startsWith("jsp_servlet.")
                || lower.startsWith("com.tongweb.jsp.")
                || lower.endsWith("_jsp")
                || lower.indexOf("_jsp$") >= 0;
    }

    private boolean looksLikeJdkProxy(String className) {
        int index = className.lastIndexOf("$Proxy");
        if (index < 0) {
            return false;
        }
        int numberStart = index + "$Proxy".length();
        if (numberStart >= className.length()) {
            return false;
        }
        for (int i = numberStart; i < className.length(); i++) {
            char c = className.charAt(i);
            if (c < '0' || c > '9') {
                return false;
            }
        }
        return true;
    }
}
