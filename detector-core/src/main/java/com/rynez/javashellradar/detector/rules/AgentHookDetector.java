package com.rynez.javashellradar.detector.rules;

import com.rynez.javashellradar.detector.DetectionContext;
import com.rynez.javashellradar.detector.DetectionResult;
import com.rynez.javashellradar.detector.Detector;
import com.rynez.javashellradar.detector.Evidence;
import com.rynez.javashellradar.detector.agent.AgentHookTargets;
import com.rynez.javashellradar.detector.score.RiskScore;
import org.objectweb.asm.ClassReader;
import org.objectweb.asm.ClassVisitor;
import org.objectweb.asm.Label;
import org.objectweb.asm.MethodVisitor;
import org.objectweb.asm.Opcodes;

import java.util.ArrayList;
import java.util.List;

/** Detects the short-circuit prologue emitted by common agent memory-shell generators. */
public class AgentHookDetector implements Detector {
    private static final int MAX_PROLOGUE_INSTRUCTIONS = 128;

    public String getName() {
        return "agent-hook";
    }

    public void detect(final DetectionContext context, final DetectionResult result) {
        if (context == null || result == null
                || context.getBytecode() == null || context.getBytecode().length == 0) {
            return;
        }
        try {
            final List<HookSignal> signals = new ArrayList<HookSignal>();
            ClassReader reader = new ClassReader(context.getBytecode());
            final String bytecodeClassName = reader.getClassName().replace('/', '.');
            if (context.getTargetClass() != null) {
                if (!AgentHookTargets.isProtectedTarget(context.getTargetClass())) {
                    return;
                }
            } else if (!AgentHookTargets.isProtectedClassName(bytecodeClassName)) {
                return;
            }
            reader.accept(new ClassVisitor(Opcodes.ASM9) {
                public MethodVisitor visitMethod(int access, final String name, String descriptor,
                                                 String signature, String[] exceptions) {
                    MethodVisitor delegate = super.visitMethod(access, name, descriptor, signature, exceptions);
                    if (!AgentHookTargets.isProtectedMethod(bytecodeClassName, name)) {
                        return delegate;
                    }
                    return new HookMethodVisitor(delegate, name, signals);
                }
            }, ClassReader.SKIP_DEBUG | ClassReader.SKIP_FRAMES);

            for (int i = 0; i < signals.size(); i++) {
                HookSignal signal = signals.get(i);
                result.addEvidence(new Evidence(getName(), "short-circuit-request-hook",
                        "Protected request hook " + bytecodeClassName + "." + signal.methodName
                                + " creates helper " + signal.helperClassName
                                + " and short-circuits through Object.equals(Object[]) with swallowed Throwable",
                        RiskScore.HIGH, "agent.hook"));
                return;
            }
        } catch (Throwable ignored) {
            // A malformed or concurrently redefined class must not stop the scan.
        }
    }

    /** Extracts external helper class names referenced by detected agent-hook evidence. */
    public static List<String> extractHelperClassNames(DetectionResult result) {
        List<String> helpers = new ArrayList<String>();
        if (result == null) {
            return helpers;
        }
        String marker = " creates helper ";
        String endMarker = " and short-circuits";
        List<Evidence> list = result.getEvidenceList();
        for (int i = 0; i < list.size(); i++) {
            Evidence ev = list.get(i);
            if (!"agent-hook".equals(ev.getDetectorName()) || ev.getDescription() == null) {
                continue;
            }
            String desc = ev.getDescription();
            int start = desc.indexOf(marker);
            if (start < 0) {
                continue;
            }
            int end = desc.indexOf(endMarker, start + marker.length());
            if (end > start + marker.length()) {
                String helper = desc.substring(start + marker.length(), end).trim();
                if (helper.length() > 0 && !helpers.contains(helper)) {
                    helpers.add(helper);
                }
            }
        }
        return helpers;
    }

    private static final class HookMethodVisitor extends MethodVisitor {
        private final String methodName;
        private final List<HookSignal> signals;
        private String helperClassName;
        private int stage;
        private int instructionCount;
        private int conditionalInstruction;
        private boolean catchesThrowable;

        private HookMethodVisitor(MethodVisitor delegate, String methodName, List<HookSignal> signals) {
            super(Opcodes.ASM9, delegate);
            this.methodName = methodName;
            this.signals = signals;
        }

        public void visitTryCatchBlock(Label start, Label end, Label handler, String type) {
            if ("java/lang/Throwable".equals(type)) {
                catchesThrowable = true;
            }
            super.visitTryCatchBlock(start, end, handler, type);
        }

        public void visitTypeInsn(int opcode, String type) {
            tick();
            if (opcode == Opcodes.NEW && stage == 0 && withinPrologue()) {
                helperClassName = type == null ? null : type.replace('/', '.');
                stage = 1;
            }
            super.visitTypeInsn(opcode, type);
        }

        public void visitMethodInsn(int opcode, String owner, String name, String descriptor, boolean isInterface) {
            tick();
            String ownerDot = owner == null ? null : owner.replace('/', '.');
            if (stage == 1 && opcode == Opcodes.INVOKESPECIAL && "<init>".equals(name)
                    && helperClassName != null && helperClassName.equals(ownerDot)
                    && withinPrologue()) {
                stage = 2;
            } else if (stage == 2 && opcode == Opcodes.INVOKEVIRTUAL
                    && ("java/lang/Object".equals(owner) || (helperClassName != null && helperClassName.equals(ownerDot)))
                    && "equals".equals(name)
                    && "(Ljava/lang/Object;)Z".equals(descriptor) && withinPrologue()) {
                stage = 3;
            }
            super.visitMethodInsn(opcode, owner, name, descriptor, isInterface);
        }

        public void visitJumpInsn(int opcode, Label label) {
            tick();
            if (stage == 3 && opcode == Opcodes.IFEQ && withinPrologue()) {
                stage = 4;
                conditionalInstruction = instructionCount;
            }
            super.visitJumpInsn(opcode, label);
        }

        public void visitInsn(int opcode) {
            tick();
            if (stage == 4 && (opcode == Opcodes.RETURN || opcode == Opcodes.IRETURN) && catchesThrowable
                    && instructionCount - conditionalInstruction <= 8) {
                stage = 5;
            }
            super.visitInsn(opcode);
        }

        public void visitIntInsn(int opcode, int operand) {
            tick();
            super.visitIntInsn(opcode, operand);
        }

        public void visitVarInsn(int opcode, int var) {
            tick();
            super.visitVarInsn(opcode, var);
        }

        public void visitFieldInsn(int opcode, String owner, String name, String descriptor) {
            tick();
            super.visitFieldInsn(opcode, owner, name, descriptor);
        }

        public void visitLdcInsn(Object value) {
            tick();
            super.visitLdcInsn(value);
        }

        public void visitEnd() {
            if (stage == 5 && helperClassName != null) {
                signals.add(new HookSignal(methodName, helperClassName));
            }
            super.visitEnd();
        }

        private void tick() {
            instructionCount += 1;
        }

        private boolean withinPrologue() {
            return instructionCount <= MAX_PROLOGUE_INSTRUCTIONS;
        }
    }

    private static final class HookSignal {
        private final String methodName;
        private final String helperClassName;

        private HookSignal(String methodName, String helperClassName) {
            this.methodName = methodName;
            this.helperClassName = helperClassName;
        }
    }
}
