package com.rynez.javashellradar.detector.rules;

import com.rynez.javashellradar.detector.DetectionContext;
import com.rynez.javashellradar.detector.DetectionResult;
import com.rynez.javashellradar.detector.Detector;
import com.rynez.javashellradar.detector.Evidence;
import com.rynez.javashellradar.detector.bytecode.BytecodeRules;
import org.objectweb.asm.ClassReader;
import org.objectweb.asm.ClassVisitor;
import org.objectweb.asm.MethodVisitor;
import org.objectweb.asm.Opcodes;

import java.util.LinkedHashSet;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Set;

public class InvokeRuleDetector implements Detector {
    public String getName() {
        return "bytecode-invoke";
    }

    public void detect(DetectionContext context, DetectionResult result) {
        if (context == null || context.getBytecode() == null || context.getBytecode().length == 0) {
            return;
        }
        try {
            final Set<String> matched = new LinkedHashSet<String>();
            final boolean classLoaderSubclass = isClassLoaderSubclass(context.getTargetClass());
            ClassReader reader = new ClassReader(context.getBytecode());
            reader.accept(new ClassVisitor(Opcodes.ASM9) {
                public MethodVisitor visitMethod(int access, String name, String descriptor, String signature, String[] exceptions) {
                    return new MethodVisitor(Opcodes.ASM9) {
                        public void visitMethodInsn(int opcode, String owner, String name, String descriptor, boolean isInterface) {
                            String ownerName = owner == null ? null : owner.replace('/', '.');
                            for (int i = 0; i < BytecodeRules.METHOD_RULES.length; i++) {
                                BytecodeRules.MethodRule rule = BytecodeRules.METHOD_RULES[i];
                                if (rule.matches(ownerName, name)) {
                                    matched.add(rule.getId() + "|" + rule.getTag() + "|" + rule.getScore() + "|" + ownerName + "." + name);
                                }
                            }
                            if (classLoaderSubclass && isDefineClassMethod(name) && !isKnownClassLoaderOwner(ownerName)) {
                                matched.add("defineClass.classloader-subclass|defineClass|" + com.rynez.javashellradar.detector.score.RiskScore.HIGH
                                        + "|" + ownerName + "." + name);
                            }
                        }
                    };
                }
            }, ClassReader.SKIP_DEBUG | ClassReader.SKIP_FRAMES);
            Map<String, Integer> scoresByRule = new LinkedHashMap<String, Integer>();
            for (String item : matched) {
                String[] parts = item.split("\\|", 4);
                int score = Integer.parseInt(parts[2]);
                if (!allowRuleScore(parts[0], score, scoresByRule)) {
                    continue;
                }
                result.addEvidence(new Evidence(getName(), parts[0], "Bytecode invokes risky method: " + parts[3], score, parts[1]));
            }
        } catch (Throwable ignored) {
        }
    }

    private static boolean allowRuleScore(String rule, int score, Map<String, Integer> scoresByRule) {
        int cap = ruleCap(rule);
        if (cap <= 0) {
            return true;
        }
        Integer current = scoresByRule.get(rule);
        int used = current == null ? 0 : current.intValue();
        if (used + score > cap) {
            return false;
        }
        scoresByRule.put(rule, Integer.valueOf(used + score));
        return true;
    }

    private static int ruleCap(String rule) {
        if ("source.webflux.http".equals(rule)) {
            return 40;
        }
        if ("method.reactor.tcp".equals(rule)) {
            return 60;
        }
        if ("method.reactive.sink".equals(rule)) {
            return 20;
        }
        if ("source.netty.http".equals(rule)) {
            return 60;
        }
        if ("method.netty.pipeline".equals(rule)) {
            return 45;
        }
        return 0;
    }

    private static boolean isDefineClassMethod(String name) {
        return "defineClass".equals(name) || "defineClass0".equals(name);
    }

    private static boolean isKnownClassLoaderOwner(String ownerName) {
        return ownerName != null && ("java.lang.ClassLoader".equals(ownerName) || ownerName.endsWith("ClassLoader"));
    }

    private static boolean isClassLoaderSubclass(Class<?> clazz) {
        Class<?> current = clazz;
        while (current != null) {
            if ("java.lang.ClassLoader".equals(current.getName())) {
                return true;
            }
            current = current.getSuperclass();
        }
        return false;
    }
}
