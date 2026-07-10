package com.rynez.javashellradar.detector.rules;

import com.rynez.javashellradar.detector.DetectionContext;
import com.rynez.javashellradar.detector.DetectionResult;
import com.rynez.javashellradar.detector.Detector;
import com.rynez.javashellradar.detector.Evidence;

import java.lang.annotation.Annotation;
import java.lang.reflect.Method;

public class AnnotationDetector implements Detector {
    private static final String[] RISK_ANNOTATIONS = new String[]{
            "org.springframework.stereotype.Controller",
            "org.springframework.web.bind.annotation.RestController",
            "org.springframework.web.bind.annotation.RequestMapping",
            "org.springframework.web.bind.annotation.GetMapping",
            "org.springframework.web.bind.annotation.PostMapping",
            "org.springframework.web.bind.annotation.PatchMapping",
            "org.springframework.web.bind.annotation.PutMapping",
            "org.springframework.web.bind.annotation.DeleteMapping",
            "org.springframework.web.bind.annotation.Mapping",
            "org.springframework.web.bind.annotation.RequestHeader",
            "org.springframework.messaging.handler.annotation.MessageMapping",
            "org.springframework.messaging.handler.annotation.SubscribeMapping",
            "javax.websocket.server.ServerEndpoint",
            "jakarta.websocket.server.ServerEndpoint",
            "org.apache.struts2.convention.annotation.Action",
            "org.apache.struts2.convention.annotation.Namespace",
            "org.apache.struts2.convention.annotation.ParentPackage",
            "org.apache.dubbo.config.annotation.DubboService",
            "org.apache.dubbo.config.annotation.Service",
            "com.alibaba.dubbo.config.annotation.Service"
    };

    public String getName() {
        return "annotation";
    }

    public void detect(DetectionContext context, DetectionResult result) {
        if (context == null || context.getTargetClass() == null) {
            return;
        }
        try {
            Annotation[] annotations = context.getTargetClass().getDeclaredAnnotations();
            for (int i = 0; i < annotations.length; i++) {
                String annotationName = annotations[i].annotationType().getName();
                if (isRiskAnnotation(annotationName)) {
                    result.addEvidence(new Evidence(getName(), "spring-web-annotation",
                            "Class declares web mapping annotation: " + annotationName,
                            5, "annotation"));
                    return;
                }
            }
            Method[] methods = context.getTargetClass().getDeclaredMethods();
            for (int i = 0; i < methods.length; i++) {
                Annotation[] methodAnnotations = methods[i].getDeclaredAnnotations();
                for (int j = 0; j < methodAnnotations.length; j++) {
                    String annotationName = methodAnnotations[j].annotationType().getName();
                    if (isRiskAnnotation(annotationName)) {
                        result.addEvidence(new Evidence(getName(), "spring-web-method-annotation",
                                "Method declares web mapping annotation: " + methods[i].getName() + " -> " + annotationName,
                                5, "annotation"));
                        return;
                    }
                }
            }
        } catch (Throwable ignored) {
        }
    }

    private boolean isRiskAnnotation(String annotationName) {
        for (int i = 0; i < RISK_ANNOTATIONS.length; i++) {
            if (RISK_ANNOTATIONS[i].equals(annotationName)) {
                return true;
            }
        }
        return false;
    }
}
