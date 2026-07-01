package com.rynez.javashellradar.detector.rules;

import com.rynez.javashellradar.detector.DetectionContext;
import com.rynez.javashellradar.detector.DetectionResult;
import com.rynez.javashellradar.detector.Detector;
import com.rynez.javashellradar.detector.Evidence;
import com.rynez.javashellradar.detector.score.RiskScore;
import org.objectweb.asm.ClassReader;
import org.objectweb.asm.ClassVisitor;
import org.objectweb.asm.Opcodes;

import java.util.LinkedHashSet;
import java.util.Set;
import java.util.regex.Pattern;

public class AccessorDetector implements Detector {
    private static final Pattern METHOD_ACCESSOR = Pattern.compile("(sun|jdk\\.internal)\\.reflect\\.GeneratedMethodAccessor(\\d)+");
    private static final Pattern CONSTRUCTOR_ACCESSOR = Pattern.compile("(sun|jdk\\.internal)\\.reflect\\.GeneratedConstructorAccessor(\\d)+");

    public String getName() {
        return "accessor-shape";
    }

    public void detect(DetectionContext context, DetectionResult result) {
        if (context == null || context.getClassName() == null || context.getBytecode() == null) {
            return;
        }
        String className = context.getClassName();
        final boolean methodAccessor = METHOD_ACCESSOR.matcher(className).matches();
        final boolean constructorAccessor = CONSTRUCTOR_ACCESSOR.matcher(className).matches();
        if (!methodAccessor && !constructorAccessor) {
            return;
        }
        try {
            final Set<String> methods = new LinkedHashSet<String>();
            ClassReader reader = new ClassReader(context.getBytecode());
            reader.accept(new ClassVisitor(Opcodes.ASM9) {
                public org.objectweb.asm.MethodVisitor visitMethod(int access, String name, String descriptor, String signature, String[] exceptions) {
                    methods.add(name + descriptor);
                    return null;
                }
            }, ClassReader.SKIP_CODE | ClassReader.SKIP_DEBUG | ClassReader.SKIP_FRAMES);
            for (String method : methods) {
                if ("<init>()V".equals(method)) {
                    continue;
                }
                if (methodAccessor && method.startsWith("invoke(")) {
                    continue;
                }
                if (constructorAccessor && method.startsWith("newInstance(")) {
                    continue;
                }
                result.addEvidence(new Evidence(getName(), "unexpected-accessor-method", "Generated accessor contains unexpected method: " + method, RiskScore.HIGH, "accessor"));
                return;
            }
        } catch (Throwable ignored) {
        }
    }
}
