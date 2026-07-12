package com.rynez.javashellradar.detector.rules;

import com.rynez.javashellradar.detector.DetectionContext;
import com.rynez.javashellradar.detector.DetectionResult;
import com.rynez.javashellradar.detector.Detector;
import com.rynez.javashellradar.detector.Evidence;

import java.lang.annotation.Annotation;
import java.lang.reflect.Method;
import org.objectweb.asm.AnnotationVisitor;
import org.objectweb.asm.ClassReader;
import org.objectweb.asm.ClassVisitor;
import org.objectweb.asm.MethodVisitor;
import org.objectweb.asm.Opcodes;
import org.objectweb.asm.Type;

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
        if (result != null && result.getTags().contains("annotation")) {
            return;
        }
        byte[] bytecode = context.getBytecode();
        if (bytecode != null && bytecode.length > 0) {
            try {
                detectBytecode(bytecode, result);
                return;
            } catch (Throwable ignored) {
                // Fall back to reflection only when class-file parsing is unavailable.
            }
        }
        detectReflection(context, result);
    }

    private void detectBytecode(byte[] bytecode, final DetectionResult result) {
        final String[] classAnnotation = new String[1];
        final String[] methodAnnotation = new String[2];
        ClassReader reader = new ClassReader(bytecode);
        reader.accept(new ClassVisitor(Opcodes.ASM9) {
            public AnnotationVisitor visitAnnotation(String descriptor, boolean visible) {
                String name = annotationName(descriptor);
                if (classAnnotation[0] == null && isRiskAnnotation(name)) {
                    classAnnotation[0] = name;
                }
                return null;
            }

            public MethodVisitor visitMethod(int access, final String name, String descriptor,
                                             String signature, String[] exceptions) {
                return new MethodVisitor(Opcodes.ASM9) {
                    public AnnotationVisitor visitAnnotation(String descriptor, boolean visible) {
                        String annotation = annotationName(descriptor);
                        if (methodAnnotation[0] == null && isRiskAnnotation(annotation)) {
                            methodAnnotation[0] = name;
                            methodAnnotation[1] = annotation;
                        }
                        return null;
                    }
                };
            }
        }, ClassReader.SKIP_CODE | ClassReader.SKIP_DEBUG | ClassReader.SKIP_FRAMES);
        if (classAnnotation[0] != null) {
            result.addEvidence(new Evidence(getName(), "spring-web-annotation",
                    "Class declares web mapping annotation: " + classAnnotation[0],
                    5, "annotation"));
        } else if (methodAnnotation[0] != null) {
            result.addEvidence(new Evidence(getName(), "spring-web-method-annotation",
                    "Method declares web mapping annotation: " + methodAnnotation[0] + " -> " + methodAnnotation[1],
                    5, "annotation"));
        }
    }

    private static String annotationName(String descriptor) {
        try {
            return Type.getType(descriptor).getClassName();
        } catch (Throwable ignored) {
            return "";
        }
    }

    private void detectReflection(DetectionContext context, DetectionResult result) {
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
