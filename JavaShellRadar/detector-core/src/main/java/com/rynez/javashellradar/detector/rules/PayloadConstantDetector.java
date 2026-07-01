package com.rynez.javashellradar.detector.rules;

import com.rynez.javashellradar.detector.DetectionContext;
import com.rynez.javashellradar.detector.DetectionResult;
import com.rynez.javashellradar.detector.Detector;
import com.rynez.javashellradar.detector.Evidence;
import com.rynez.javashellradar.detector.score.RiskScore;
import org.objectweb.asm.ClassReader;
import org.objectweb.asm.ClassVisitor;
import org.objectweb.asm.FieldVisitor;
import org.objectweb.asm.MethodVisitor;
import org.objectweb.asm.Opcodes;

import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;

public class PayloadConstantDetector implements Detector {
    private static final int[] JAVA_CLASS_MAGIC = new int[]{0xCA, 0xFE, 0xBA, 0xBE};
    private static final int[] GZIP_MAGIC = new int[]{0x1F, 0x8B, 0x08, 0x00};

    public String getName() {
        return "payload-constant";
    }

    public void detect(DetectionContext context, DetectionResult result) {
        if (context == null || context.getBytecode() == null || context.getBytecode().length == 0 || result == null) {
            return;
        }
        try {
            final Set<String> matched = new LinkedHashSet<String>();
            ClassReader reader = new ClassReader(context.getBytecode());
            reader.accept(new ClassVisitor(Opcodes.ASM9) {
                public FieldVisitor visitField(int access, String name, String descriptor, String signature, Object value) {
                    if (value instanceof String) {
                        detectString((String) value, matched);
                    }
                    return super.visitField(access, name, descriptor, signature, value);
                }

                public MethodVisitor visitMethod(int access, String name, String descriptor, String signature, String[] exceptions) {
                    return new MethodVisitor(Opcodes.ASM9) {
                        private final List<Integer> arrayValues = new ArrayList<Integer>();
                        private Integer lastIntConstant;

                        public void visitLdcInsn(Object value) {
                            if (value instanceof String) {
                                detectString((String) value, matched);
                            } else if (value instanceof Integer) {
                                lastIntConstant = (Integer) value;
                            } else {
                                lastIntConstant = null;
                            }
                        }

                        public void visitIntInsn(int opcode, int operand) {
                            if (opcode == Opcodes.BIPUSH || opcode == Opcodes.SIPUSH) {
                                lastIntConstant = Integer.valueOf(operand);
                            } else {
                                lastIntConstant = null;
                            }
                        }

                        public void visitInsn(int opcode) {
                            Integer value = intConstantFromOpcode(opcode);
                            if (value != null) {
                                lastIntConstant = value;
                                return;
                            }
                            if (opcode == Opcodes.BASTORE || opcode == Opcodes.IASTORE) {
                                if (lastIntConstant != null) {
                                    arrayValues.add(Integer.valueOf(lastIntConstant.intValue() & 0xff));
                                    detectArrayValues(arrayValues, matched);
                                }
                            } else if (opcode != Opcodes.DUP) {
                                lastIntConstant = null;
                            }
                        }
                    };
                }
            }, ClassReader.SKIP_DEBUG | ClassReader.SKIP_FRAMES);
            for (String item : matched) {
                String[] parts = item.split("\\|", 5);
                result.addEvidence(new Evidence(getName(), parts[0], parts[3], Integer.parseInt(parts[2]), parts[1]));
            }
        } catch (Throwable ignored) {
        }
    }

    private static void detectString(String value, Set<String> matched) {
        if (value == null || value.length() == 0) {
            return;
        }
        String lower = value.toLowerCase(Locale.ENGLISH);
        if (value.indexOf("yv66vg") >= 0 || lower.indexOf("cafebabe") >= 0) {
            add(matched, "java-class-magic-string", "payload", RiskScore.CRITICAL,
                    "String constant contains embedded Java class magic: " + sample(value));
        }
        if (value.indexOf("H4sIAAAA") >= 0 || lower.indexOf("1f8b0800") >= 0) {
            add(matched, "gzip-magic-string", "payload", RiskScore.HIGH,
                    "String constant contains embedded gzip payload magic: " + sample(value));
        }
        if (value.indexOf("$$BCEL$$") >= 0 || value.indexOf("$l$8b$I$A$A$A") >= 0) {
            add(matched, "bcel-payload-string", "bcel", RiskScore.CRITICAL,
                    "String constant contains BCEL payload marker: " + sample(value));
        }
        if (lower.indexOf("-54") >= 0 && lower.indexOf("-2") >= 0 && lower.indexOf("-70") >= 0 && lower.indexOf("-66") >= 0) {
            add(matched, "java-class-magic-signed-array-string", "payload", RiskScore.HIGH,
                    "String constant looks like signed CA FE BA BE byte array: " + sample(value));
        }
    }

    private static void detectArrayValues(List<Integer> values, Set<String> matched) {
        if (containsSequence(values, JAVA_CLASS_MAGIC)) {
            add(matched, "java-class-magic-byte-array", "payload", RiskScore.CRITICAL,
                    "Bytecode initializes byte/int array with Java class magic CA FE BA BE");
        }
        if (containsSequence(values, GZIP_MAGIC)) {
            add(matched, "gzip-magic-byte-array", "payload", RiskScore.HIGH,
                    "Bytecode initializes byte/int array with gzip magic 1F 8B 08 00");
        }
        if (values.size() > 32) {
            values.remove(0);
        }
    }

    private static boolean containsSequence(List<Integer> values, int[] sequence) {
        if (values == null || values.size() < sequence.length) {
            return false;
        }
        int start = values.size() - sequence.length;
        for (int i = 0; i < sequence.length; i++) {
            if (values.get(start + i).intValue() != sequence[i]) {
                return false;
            }
        }
        return true;
    }

    private static Integer intConstantFromOpcode(int opcode) {
        if (opcode == Opcodes.ICONST_M1) {
            return Integer.valueOf(-1);
        }
        if (opcode >= Opcodes.ICONST_0 && opcode <= Opcodes.ICONST_5) {
            return Integer.valueOf(opcode - Opcodes.ICONST_0);
        }
        return null;
    }

    private static void add(Set<String> matched, String rule, String tag, int score, String description) {
        matched.add(rule + "|" + tag + "|" + score + "|" + description);
    }

    private static String sample(String value) {
        if (value == null) {
            return "";
        }
        String clean = value.replace('\n', ' ').replace('\r', ' ');
        if (clean.length() > 80) {
            return clean.substring(0, 80) + "...";
        }
        return clean;
    }
}
