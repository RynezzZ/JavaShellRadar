package com.rynez.javashellradar.detector.rules;

import com.rynez.javashellradar.detector.DetectionContext;
import com.rynez.javashellradar.detector.DetectionResult;
import com.rynez.javashellradar.detector.Detector;
import com.rynez.javashellradar.detector.Evidence;
import com.rynez.javashellradar.detector.agent.AgentHookTargets;
import com.rynez.javashellradar.detector.score.RiskScore;
import org.objectweb.asm.ClassReader;
import org.objectweb.asm.ClassVisitor;
import org.objectweb.asm.MethodVisitor;
import org.objectweb.asm.Opcodes;

/** Identifies memory-shell injectors that use Instrumentation to patch request-path methods. */
public class AgentTransformerDetector implements Detector {
    private static final String[] KNOWN_BENIGN_AGENT_PREFIXES = new String[]{
            "com.taobao.arthas.",
            "com.alibaba.arthas.",
            "com.rynez.javashellradar.",
            "com.rynez.javashellkiller.",
            "org.springframework.instrument.",
            "net.bytebuddy.",
            "org.jacoco.",
            "io.opentelemetry.",
            "org.apache.skywalking.",
            "com.navercorp.pinpoint.",
            "datadog.",
            "com.newrelic.",
            "com.dynatrace.",
            "com.baidu.openrasp.",
            "com.jrasp.",
            "com.alibaba.jvm.sandbox."
    };

    public String getName() {
        return "agent-transformer";
    }

    public void detect(DetectionContext context, DetectionResult result) {
        if (context == null || result == null
                || context.getBytecode() == null || context.getBytecode().length == 0) {
            return;
        }
        try {
            final Signals signals = new Signals();
            ClassReader reader = new ClassReader(context.getBytecode());
            boolean isTransformer = implementsTransformer(context.getTargetClass(), reader);
            boolean memoryOrMismatched = isMemoryOnlyOrMismatched(context);
            if (!isTransformer && !memoryOrMismatched) {
                return;
            }
            reader.accept(new ClassVisitor(Opcodes.ASM9) {
                public MethodVisitor visitMethod(int access, String name, String descriptor,
                                                 String signature, String[] exceptions) {
                    if ("premain".equals(name) || "agentmain".equals(name)) {
                        signals.agentEntry = true;
                    }
                    return new MethodVisitor(Opcodes.ASM9) {
                        public void visitLdcInsn(Object value) {
                            if (value instanceof String) {
                                String text = (String) value;
                                if ("defineClass".equals(text)) {
                                    signals.defineClassName = true;
                                }
                                if (AgentHookTargets.isProtectedClassName(text)) {
                                    signals.protectedTarget = true;
                                }
                            }
                        }

                        public void visitMethodInsn(int opcode, String owner, String name,
                                                    String descriptor, boolean isInterface) {
                            if ("java/lang/instrument/Instrumentation".equals(owner)) {
                                if ("addTransformer".equals(name)) {
                                    signals.addTransformer = true;
                                } else if ("retransformClasses".equals(name)) {
                                    signals.retransform = true;
                                } else if ("redefineClasses".equals(name)) {
                                    signals.redefine = true;
                                } else if ("getAllLoadedClasses".equals(name)) {
                                    signals.loadedClasses = true;
                                }
                            }
                            if ("java/lang/Class".equals(owner) && "getDeclaredMethod".equals(name)) {
                                signals.reflectiveLookup = true;
                            }
                        }
                    };
                }
            }, ClassReader.SKIP_DEBUG | ClassReader.SKIP_FRAMES);

            if (isTransformer && signals.matches() && result.getTags().contains("payload")) {
                result.addEvidence(new Evidence(getName(), "embedded-payload-request-hook-injector",
                        "ClassFileTransformer has agent entrypoint, registers retransformation for protected request hooks, "
                                + "and reflectively defines an embedded payload class",
                        RiskScore.CRITICAL, "agent.injector"));
                return;
            }

            if (!memoryOrMismatched && isKnownBenignAgentClass(context.getClassName())) {
                return;
            }

            boolean mutatesInstrumentation = signals.retransform || signals.redefine || signals.addTransformer;
            if (isTransformer && signals.protectedTarget
                    && (memoryOrMismatched
                    || ((signals.agentEntry || signals.defineClassName) && (signals.retransform || signals.redefine)))) {
                result.addEvidence(new Evidence(getName(), "request-hook-transformer",
                        "ClassFileTransformer targets protected container request-dispatch class for runtime patching",
                        RiskScore.HIGH, "agent.injector"));
                return;
            }

            if (isTransformer && memoryOrMismatched && mutatesInstrumentation) {
                result.addEvidence(new Evidence(getName(), "memory-classfile-transformer",
                        "No-CodeSource ClassFileTransformer registers or triggers Instrumentation class modification",
                        RiskScore.HIGH, "agent.injector"));
                return;
            }

            if (!isTransformer && memoryOrMismatched && (signals.retransform || signals.redefine)
                    && (signals.addTransformer || signals.loadedClasses || signals.protectedTarget
                    || signals.defineClassName)) {
                result.addEvidence(new Evidence(getName(), "memory-instrumentation-mutator",
                        "No-CodeSource helper invokes Instrumentation retransformClasses/redefineClasses",
                        RiskScore.HIGH, "agent.injector"));
            }
        } catch (Throwable ignored) {
            // Malformed transformer bytecode must not interrupt the scan.
        }
    }

    private static boolean isMemoryOnlyOrMismatched(DetectionContext context) {
        String location = context.getLocation();
        if (location == null || location.length() == 0) {
            return true;
        }
        return context.isCodeSourceBytecodeCompared() && !context.isCodeSourceBytecodeMatch();
    }

    private static boolean isKnownBenignAgentClass(String className) {
        if (className == null) {
            return false;
        }
        for (int i = 0; i < KNOWN_BENIGN_AGENT_PREFIXES.length; i++) {
            if (className.startsWith(KNOWN_BENIGN_AGENT_PREFIXES[i])) {
                return true;
            }
        }
        return false;
    }

    private static boolean implementsTransformer(Class<?> type, ClassReader reader) {
        Class<?> current = type;
        while (current != null) {
            Class<?>[] interfaces = current.getInterfaces();
            for (int i = 0; i < interfaces.length; i++) {
                if (interfaceMatches(interfaces[i])) {
                    return true;
                }
            }
            current = current.getSuperclass();
        }
        if (reader != null) {
            String[] interfaces = reader.getInterfaces();
            for (int i = 0; i < interfaces.length; i++) {
                if ("java/lang/instrument/ClassFileTransformer".equals(interfaces[i])) {
                    return true;
                }
            }
        }
        return false;
    }

    private static boolean interfaceMatches(Class<?> type) {
        if (type == null) {
            return false;
        }
        if ("java.lang.instrument.ClassFileTransformer".equals(type.getName())) {
            return true;
        }
        Class<?>[] parents = type.getInterfaces();
        for (int i = 0; i < parents.length; i++) {
            if (interfaceMatches(parents[i])) {
                return true;
            }
        }
        return false;
    }

    private static final class Signals {
        private boolean agentEntry;
        private boolean addTransformer;
        private boolean retransform;
        private boolean redefine;
        private boolean loadedClasses;
        private boolean defineClassName;
        private boolean reflectiveLookup;
        private boolean protectedTarget;

        private boolean matches() {
            return agentEntry && addTransformer && retransform && loadedClasses
                    && defineClassName && reflectiveLookup && protectedTarget;
        }
    }
}
