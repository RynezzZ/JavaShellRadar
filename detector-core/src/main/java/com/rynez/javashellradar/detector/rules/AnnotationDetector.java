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
        if (context == null || result == null || result.getTags().contains("annotation")) {
            return;
        }
        if (detectBytecode(context.getBytecode(), result)) {
            return;
        }
        if (context.getTargetClass() == null) {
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

    private boolean detectBytecode(byte[] bytecode, final DetectionResult result) {
        if (bytecode == null || bytecode.length == 0) {
            return false;
        }
        final boolean[] matched = new boolean[] { false };
        try {
            new ClassReader(bytecode).accept(new ClassVisitor(Opcodes.ASM9) {
                public AnnotationVisitor visitAnnotation(String descriptor, boolean visible) {
                    if (!matched[0] && isRiskDescriptor(descriptor)) {
                        result.addEvidence(new Evidence(getName(), "spring-web-annotation",
                                "Class declares web mapping annotation: " + Type.getType(descriptor).getClassName(),
                                5, "annotation"));
                        matched[0] = true;
                    }
                    return null;
                }

                public MethodVisitor visitMethod(int access, final String name, String descriptor,
                                                 String signature, String[] exceptions) {
                    return new MethodVisitor(Opcodes.ASM9) {
                        public AnnotationVisitor visitAnnotation(String annotationDescriptor, boolean visible) {
                            if (!matched[0] && isRiskDescriptor(annotationDescriptor)) {
                                result.addEvidence(new Evidence(getName(), "spring-web-method-annotation",
                                        "Method declares web mapping annotation: " + name + " -> "
                                                + Type.getType(annotationDescriptor).getClassName(),
                                        5, "annotation"));
                                matched[0] = true;
                            }
                            return null;
                        }
                    };
                }
            }, ClassReader.SKIP_CODE | ClassReader.SKIP_DEBUG | ClassReader.SKIP_FRAMES);
        } catch (Throwable ignored) {
            return false;
        }
        return matched[0];
    }

    private boolean isRiskDescriptor(String descriptor) {
        if (descriptor == null || descriptor.length() < 3) {
            return false;
        }
        try {
            return isRiskAnnotation(Type.getType(descriptor).getClassName());
        } catch (Throwable ignored) {
            return false;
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
