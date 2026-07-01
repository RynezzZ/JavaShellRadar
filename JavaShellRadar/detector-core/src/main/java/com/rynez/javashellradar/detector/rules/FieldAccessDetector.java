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
import java.util.Set;

public class FieldAccessDetector implements Detector {
    public String getName() {
        return "bytecode-field";
    }

    public void detect(DetectionContext context, DetectionResult result) {
        if (context == null || context.getBytecode() == null || context.getBytecode().length == 0) {
            return;
        }
        try {
            final Set<String> matched = new LinkedHashSet<String>();
            ClassReader reader = new ClassReader(context.getBytecode());
            reader.accept(new ClassVisitor(Opcodes.ASM9) {
                public MethodVisitor visitMethod(int access, String name, String descriptor, String signature, String[] exceptions) {
                    return new MethodVisitor(Opcodes.ASM9) {
                        public void visitFieldInsn(int opcode, String owner, String name, String descriptor) {
                            String ownerName = owner == null ? null : owner.replace('/', '.');
                            for (int i = 0; i < BytecodeRules.FIELD_RULES.length; i++) {
                                BytecodeRules.FieldRule rule = BytecodeRules.FIELD_RULES[i];
                                if (rule.matches(ownerName, name)) {
                                    matched.add(rule.getId() + "|" + rule.getTag() + "|" + rule.getScore() + "|field " + ownerName + "." + name);
                                }
                            }
                        }

                        public void visitLdcInsn(Object value) {
                            if (!(value instanceof String)) {
                                return;
                            }
                            String fieldName = (String) value;
                            for (int i = 0; i < BytecodeRules.FIELD_RULES.length; i++) {
                                BytecodeRules.FieldRule rule = BytecodeRules.FIELD_RULES[i];
                                if (rule.matchesFieldName(fieldName)) {
                                    matched.add(rule.getId() + "|" + rule.getTag() + "|" + rule.getScore() + "|string constant " + fieldName);
                                }
                            }
                        }
                    };
                }
            }, ClassReader.SKIP_DEBUG | ClassReader.SKIP_FRAMES);
            for (String item : matched) {
                String[] parts = item.split("\\|", 4);
                result.addEvidence(new Evidence(getName(), parts[0], "Bytecode references risky " + parts[3], Integer.parseInt(parts[2]), parts[1]));
            }
        } catch (Throwable ignored) {
        }
    }
}
