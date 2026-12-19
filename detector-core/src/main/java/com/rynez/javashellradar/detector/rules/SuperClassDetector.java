package com.rynez.javashellradar.detector.rules;

import com.rynez.javashellradar.detector.DetectionContext;
import com.rynez.javashellradar.detector.DetectionResult;
import com.rynez.javashellradar.detector.Detector;
import com.rynez.javashellradar.detector.Evidence;
import com.rynez.javashellradar.detector.score.RiskScore;

public class SuperClassDetector implements Detector {
    private static final String[] RISK_SUPER_CLASSES = new String[]{
            "javax.servlet.http.HttpServlet",
            "jakarta.servlet.http.HttpServlet",
            "javax.websocket.Endpoint",
            "jakarta.websocket.Endpoint",
            "io.netty.channel.ChannelHandlerAdapter",
            "io.netty.channel.ChannelInboundHandlerAdapter",
            "io.netty.channel.ChannelOutboundHandlerAdapter",
            "io.netty.channel.ChannelDuplexHandler",
            "io.netty.channel.SimpleChannelInboundHandler",
            "org.eclipse.jetty.server.Handler$Abstract",
            "org.eclipse.jetty.server.Handler$Wrapper",
            "com.opensymphony.xwork2.ActionSupport",
            "org.apache.struts2.ActionSupport",
            "io.undertow.websockets.core.AbstractReceiveListener",
            "com.sun.org.apache.xalan.internal.xsltc.runtime.AbstractTranslet"
    };

    private static final String[] RISK_HIERARCHY_CLASSES = new String[]{
            "org.springframework.web.servlet.handler.AbstractHandlerMapping",
            "org.springframework.web.reactive.result.method.AbstractHandlerMethodMapping"
    };

    public String getName() {
        return "super-class";
    }

    public void detect(DetectionContext context, DetectionResult result) {
        if (context == null || context.getTargetClass() == null) {
            return;
        }
        Class current = context.getTargetClass();
        while (current != null && !"java.lang.Object".equals(current.getName())) {
            if (isRiskHierarchyClass(current.getName())) {
                result.addEvidence(new Evidence(getName(), "risk-hierarchy-class",
                        "Class hierarchy contains risk class: " + current.getName(),
                        RiskScore.LOW, "super-class"));
                return;
            }
            Class superClass = current.getSuperclass();
            if (superClass != null && "java.lang.ClassLoader".equals(superClass.getName()) && isSuspiciousClassLoaderSubclass(context)) {
                result.addEvidence(new Evidence(getName(), "classloader-subclass-no-location",
                        "Class extends java.lang.ClassLoader without CodeSource location: " + current.getName(),
                        RiskScore.LOW, "super-class"));
                return;
            }
            if (superClass != null && isRiskSuperClass(superClass.getName())) {
                result.addEvidence(new Evidence(getName(), "risk-super-class",
                        "Class extends risk superclass: " + superClass.getName(),
                        RiskScore.LOW, "super-class"));
                return;
            }
            current = superClass;
        }
    }

    private boolean isRiskSuperClass(String className) {
        for (int i = 0; i < RISK_SUPER_CLASSES.length; i++) {
            if (RISK_SUPER_CLASSES[i].equals(className)) {
                return true;
            }
        }
        return false;
    }

    private boolean isRiskHierarchyClass(String className) {
        for (int i = 0; i < RISK_HIERARCHY_CLASSES.length; i++) {
            if (RISK_HIERARCHY_CLASSES[i].equals(className)) {
                return true;
            }
        }
        return false;
    }

    private boolean isSuspiciousClassLoaderSubclass(DetectionContext context) {
        if (context == null || context.getClassName() == null) {
            return false;
        }
        String location = context.getLocation();
        return (location == null || location.length() == 0) && !isPlatformClass(context.getClassName());
    }

    private boolean isPlatformClass(String className) {
        return className.startsWith("java.")
                || className.startsWith("javax.")
                || className.startsWith("sun.")
                || className.startsWith("com.sun.")
                || className.startsWith("jdk.")
                || className.startsWith("org.w3c.")
                || className.startsWith("org.xml.");
    }
}
