package com.rynez.javashellradar.detector.rules;

import com.rynez.javashellradar.detector.DetectionContext;
import com.rynez.javashellradar.detector.DetectionResult;
import com.rynez.javashellradar.detector.Detector;
import com.rynez.javashellradar.detector.Evidence;
import com.rynez.javashellradar.detector.bytecode.BytecodeRules;
import com.rynez.javashellradar.detector.score.RiskScore;
import org.objectweb.asm.ClassReader;
import org.objectweb.asm.ClassVisitor;
import org.objectweb.asm.Handle;
import org.objectweb.asm.MethodVisitor;
import org.objectweb.asm.Opcodes;

import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.Map;
import java.util.Set;

public class InvokeRuleDetector implements Detector {
    private static final String[] STANDARD_INDY_BSM_PREFIXES = new String[]{
            "java/lang/invoke/",
            "java/lang/runtime/",
            "jdk/dynalink/",
            "org/codehaus/groovy/",
            "org/jruby/",
            "scala/",
            "kotlin/"
    };

    public String getName() {
        return "bytecode-invoke";
    }

    public void detect(DetectionContext context, DetectionResult result) {
        if (context == null || context.getBytecode() == null || context.getBytecode().length == 0) {
            return;
        }
        try {
            final Set<String> matched = new LinkedHashSet<String>();
            final ClassReader reader = new ClassReader(context.getBytecode());
            final String classInternalName = reader.getClassName();
            final boolean classLoaderSubclass = isClassLoaderSubclass(context.getTargetClass(), reader);
            final boolean memoryOrMismatched = isMemoryOnlyOrMismatched(context);
            final IndySignals indySignals = new IndySignals();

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
                                matched.add("defineClass.classloader-subclass|defineClass|" + RiskScore.HIGH
                                        + "|" + ownerName + "." + name);
                            }
                        }

                        public void visitInvokeDynamicInsn(String name, String descriptor,
                                                           Handle bootstrapMethodHandle,
                                                           Object... bootstrapMethodArguments) {
                            if (bootstrapMethodHandle == null) {
                                return;
                            }
                            String bsmOwner = bootstrapMethodHandle.getOwner();
                            if (isStandardIndyBootstrap(bsmOwner)) {
                                return;
                            }
                            indySignals.customIndySites++;
                            if (bsmOwner != null && bsmOwner.equals(classInternalName)) {
                                indySignals.selfHostedBsm = true;
                            }
                            if (indySignals.sampleBsm == null && bsmOwner != null) {
                                indySignals.sampleBsm = bsmOwner.replace('/', '.') + "." + bootstrapMethodHandle.getName();
                            }
                            if (bootstrapMethodArguments != null) {
                                for (int i = 0; i < bootstrapMethodArguments.length; i++) {
                                    Object arg = bootstrapMethodArguments[i];
                                    if (arg instanceof String) {
                                        inspectIndyArg((String) arg, indySignals);
                                    }
                                }
                            }
                        }
                    };
                }
            }, ClassReader.SKIP_DEBUG | ClassReader.SKIP_FRAMES);

            Map<String, Integer> scoresByRule = new LinkedHashMap<String, Integer>();
            for (String item : matched) {
                String[] parts = item.split("\\|", 4);
                String ruleId = parts[0];
                int score = adjustedScore(ruleId, Integer.parseInt(parts[2]), memoryOrMismatched);
                if (!allowRuleScore(ruleId, score, memoryOrMismatched, scoresByRule)) {
                    continue;
                }
                result.addEvidence(new Evidence(getName(), ruleId, "Bytecode invokes risky method: " + parts[3], score, parts[1]));
            }

            if (indySignals.customIndySites > 0 && memoryOrMismatched) {
                int score = (indySignals.selfHostedBsm || indySignals.customIndySites >= 3)
                        ? RiskScore.HIGH : RiskScore.MEDIUM;
                result.addEvidence(new Evidence(getName(), "obfuscation.custom-indy",
                        "No-CodeSource class uses non-standard InvokeDynamic bootstrap method ("
                                + indySignals.sampleBsm + ", sites=" + indySignals.customIndySites + ")",
                        score, "obfuscation.indy"));
            }
            if (indySignals.riskyArgDetail != null && memoryOrMismatched) {
                result.addEvidence(new Evidence(getName(), "indy.risky-target",
                        "InvokeDynamic bootstrap arguments reference risky target: " + indySignals.riskyArgDetail,
                        RiskScore.HIGH, "obfuscation.indy"));
            }
        } catch (Throwable ignored) {
        }
    }

    private static boolean isMemoryOnlyOrMismatched(DetectionContext context) {
        String location = context.getLocation();
        if (location == null || location.length() == 0) {
            return true;
        }
        return context.isCodeSourceBytecodeCompared() && !context.isCodeSourceBytecodeMatch();
    }

    private static boolean isStandardIndyBootstrap(String bsmOwner) {
        if (bsmOwner == null) {
            return true;
        }
        for (int i = 0; i < STANDARD_INDY_BSM_PREFIXES.length; i++) {
            if (bsmOwner.startsWith(STANDARD_INDY_BSM_PREFIXES[i])) {
                return true;
            }
        }
        return false;
    }

    private static void inspectIndyArg(String text, IndySignals signals) {
        if (text == null || signals.riskyArgDetail != null) {
            return;
        }
        String normalized = text.replace('/', '.');
        if (normalized.indexOf("java.lang.Runtime") >= 0
                || normalized.indexOf("java.lang.ProcessBuilder") >= 0
                || normalized.indexOf("java.lang.ProcessImpl") >= 0
                || normalized.indexOf("sun.misc.Unsafe") >= 0
                || normalized.indexOf("defineClass") >= 0
                || normalized.indexOf("forkAndExec") >= 0) {
            signals.riskyArgDetail = normalized;
        }
    }

    private static int adjustedScore(String rule, int defaultScore, boolean memoryOrMismatched) {
        if (!memoryOrMismatched && "method.reactive.sink".equals(rule)) {
            return 5;
        }
        return defaultScore;
    }

    private static boolean allowRuleScore(String rule, int score, boolean memoryOrMismatched,
                                          Map<String, Integer> scoresByRule) {
        int cap = ruleCap(rule, memoryOrMismatched);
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

    private static int ruleCap(String rule, boolean memoryOrMismatched) {
        if ("source.webflux.http".equals(rule)) {
            return memoryOrMismatched ? 40 : 10;
        }
        if ("method.reactor.tcp".equals(rule)) {
            return 60;
        }
        if ("method.reactive.sink".equals(rule)) {
            return memoryOrMismatched ? 20 : 5;
        }
        if ("source.netty.http".equals(rule)) {
            return memoryOrMismatched ? 60 : 10;
        }
        if ("source.tomcat.input".equals(rule)) {
            return memoryOrMismatched ? 0 : 10;
        }
        if ("method.netty.pipeline".equals(rule)) {
            return memoryOrMismatched ? 45 : 15;
        }
        return 0;
    }

    private static boolean isDefineClassMethod(String name) {
        return "defineClass".equals(name) || "defineClass0".equals(name);
    }

    private static boolean isKnownClassLoaderOwner(String ownerName) {
        return ownerName != null && ("java.lang.ClassLoader".equals(ownerName) || ownerName.endsWith("ClassLoader"));
    }

    private static boolean isClassLoaderSubclass(Class<?> clazz, ClassReader reader) {
        Class<?> current = clazz;
        while (current != null) {
            if ("java.lang.ClassLoader".equals(current.getName())) {
                return true;
            }
            current = current.getSuperclass();
        }
        // Offline forensic replay has no loadable Class<?>; preserve the direct-superclass signal from bytecode.
        return reader != null && "java/lang/ClassLoader".equals(reader.getSuperName());
    }

    private static final class IndySignals {
        private int customIndySites;
        private boolean selfHostedBsm;
        private String sampleBsm;
        private String riskyArgDetail;
    }
}
