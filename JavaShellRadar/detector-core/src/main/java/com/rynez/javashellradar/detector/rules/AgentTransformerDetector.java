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
    public String getName() {
        return "agent-transformer";
    }

    public void detect(DetectionContext context, DetectionResult result) {
        if (context == null || result == null || context.getTargetClass() == null
                || context.getBytecode() == null || context.getBytecode().length == 0
                || !implementsTransformer(context.getTargetClass())) {
            return;
        }
        try {
            final Signals signals = new Signals();
            ClassReader reader = new ClassReader(context.getBytecode());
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
            if (signals.matches() && result.getTags().contains("payload")) {
                result.addEvidence(new Evidence(getName(), "embedded-payload-request-hook-injector",
                        "ClassFileTransformer has agent entrypoint, registers retransformation for protected request hooks, "
                                + "and reflectively defines an embedded payload class",
                        RiskScore.CRITICAL, "agent.injector"));
            }
        } catch (Throwable ignored) {
            // Malformed transformer bytecode must not interrupt the scan.
        }
    }

    private static boolean implementsTransformer(Class<?> type) {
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
