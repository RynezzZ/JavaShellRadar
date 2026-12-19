package com.rynez.javashellradar.detector.rules;

import com.rynez.javashellradar.detector.DetectionContext;
import com.rynez.javashellradar.detector.DetectionResult;
import com.rynez.javashellradar.detector.Detector;
import com.rynez.javashellradar.detector.Evidence;
import com.rynez.javashellradar.detector.score.RiskScore;
import org.objectweb.asm.ClassReader;
import org.objectweb.asm.ClassVisitor;
import org.objectweb.asm.FieldVisitor;
import org.objectweb.asm.Label;
import org.objectweb.asm.MethodVisitor;
import org.objectweb.asm.Opcodes;

import java.util.Arrays;
import java.util.HashSet;
import java.util.Set;

/**
 * Detects high-confidence bytecode obfuscation patterns (AES string decryption in {@code <clinit>},
 * dense XOR constant reconstruction, control-flow flattening, and illegal/confusable identifiers)
 * strictly gated to memory-only (no CodeSource) or memory/disk-mismatched classes so legitimate
 * on-disk business or commercial libraries never false-positive.
 */
public class ObfuscationAnomalyDetector implements Detector {
    private static final Set<String> JAVA_RESERVED_KEYWORDS = new HashSet<String>(Arrays.asList(
            "abstract", "assert", "boolean", "break", "byte", "case", "catch", "char", "class",
            "const", "continue", "default", "do", "double", "else", "enum", "extends", "final",
            "finally", "float", "for", "goto", "if", "implements", "import", "instanceof", "int",
            "interface", "long", "native", "new", "package", "private", "protected", "public",
            "return", "short", "static", "strictfp", "super", "switch", "synchronized", "this",
            "throw", "throws", "transient", "try", "void", "volatile", "while"
    ));

    public String getName() {
        return "obfuscation-anomaly";
    }

    public void detect(DetectionContext context, DetectionResult result) {
        if (context == null || result == null
                || context.getBytecode() == null || context.getBytecode().length == 0) {
            return;
        }
        if (!isMemoryOnlyOrMismatched(context)) {
            return;
        }
        try {
            final Signals signals = new Signals();
            final ClassReader reader = new ClassReader(context.getBytecode());
            final String classInternalName = reader.getClassName();

            reader.accept(new ClassVisitor(Opcodes.ASM9) {
                public void visitSource(String source, String debug) {
                    if (source != null && source.length() > 0) {
                        signals.hasSourceFile = true;
                    }
                }

                public FieldVisitor visitField(int access, String name, String descriptor,
                                               String signature, Object value) {
                    if ((access & Opcodes.ACC_SYNTHETIC) == 0) {
                        inspectIdentifier(name, signals);
                    }
                    return null;
                }

                public MethodVisitor visitMethod(int access, final String methodName, String descriptor,
                                                 String signature, String[] exceptions) {
                    final boolean isClinit = "<clinit>".equals(methodName);
                    if (!isClinit && !"<init>".equals(methodName)
                            && (access & (Opcodes.ACC_SYNTHETIC | Opcodes.ACC_BRIDGE)) == 0) {
                        inspectIdentifier(methodName, signals);
                    }
                    return new MethodVisitor(Opcodes.ASM9) {
                        public void visitInsn(int opcode) {
                            if (opcode == Opcodes.IXOR || opcode == Opcodes.LXOR) {
                                signals.xorCount++;
                                if (isClinit) {
                                    signals.clinitXorCount++;
                                }
                            } else if (opcode == Opcodes.BASTORE) {
                                signals.bastoreCount++;
                            }
                        }

                        public void visitTableSwitchInsn(int min, int max, Label dflt, Label... labels) {
                            signals.switchCount++;
                        }

                        public void visitLookupSwitchInsn(Label dflt, int[] keys, Label[] labels) {
                            signals.switchCount++;
                        }

                        public void visitFieldInsn(int opcode, String owner, String name, String descriptor) {
                            if (isClinit && opcode == Opcodes.PUTSTATIC && classInternalName.equals(owner)
                                    && ("Ljava/lang/String;".equals(descriptor)
                                    || "[Ljava/lang/String;".equals(descriptor)
                                    || "[B".equals(descriptor))) {
                                signals.clinitStaticConstantWrites++;
                            }
                        }

                        public void visitMethodInsn(int opcode, String owner, String name,
                                                    String descriptor, boolean isInterface) {
                            if ("javax/crypto/Cipher".equals(owner)
                                    && ("getInstance".equals(name) || "init".equals(name) || "doFinal".equals(name))) {
                                signals.usesCipher = true;
                                if (isClinit) {
                                    signals.clinitDirectCrypto = true;
                                }
                            } else if ("javax/crypto/spec/SecretKeySpec".equals(owner) && "<init>".equals(name)) {
                                signals.usesSecretKeySpec = true;
                                if (isClinit) {
                                    signals.clinitDirectCrypto = true;
                                }
                            }
                            if (isClinit && opcode == Opcodes.INVOKESTATIC && classInternalName.equals(owner)) {
                                signals.clinitCallsOwnStaticHelper = true;
                            }
                        }
                    };
                }
            }, ClassReader.SKIP_FRAMES);

            if ((signals.clinitDirectCrypto
                    || (signals.usesCipher && signals.usesSecretKeySpec && signals.clinitCallsOwnStaticHelper))
                    && signals.clinitStaticConstantWrites >= 1) {
                result.addEvidence(new Evidence(getName(), "obfuscation.clinit-crypto-decrypt",
                        "No-CodeSource class decrypts static String/byte constants via javax.crypto.Cipher in <clinit>",
                        RiskScore.HIGH, "obfuscation"));
            }

            if (signals.abnormalIdentifierSample != null) {
                result.addEvidence(new Evidence(getName(), "obfuscation.abnormal-identifiers",
                        "No-CodeSource class declares obfuscated/illegal member identifiers (e.g. "
                                + signals.abnormalIdentifierSample + ")",
                        RiskScore.HIGH, "obfuscation"));
            }

            if (signals.switchCount >= 3 && signals.xorCount >= 12) {
                result.addEvidence(new Evidence(getName(), "obfuscation.control-flow-flattening",
                        "No-CodeSource class combines multi-switch state dispatching (switches="
                                + signals.switchCount + ") with dense XOR operations (xor=" + signals.xorCount + ")",
                        RiskScore.HIGH, "obfuscation"));
            } else if (signals.xorCount >= 24
                    || (signals.clinitXorCount >= 12 && signals.clinitStaticConstantWrites >= 1)
                    || (signals.xorCount >= 12 && signals.bastoreCount >= 16)) {
                int score = (signals.xorCount >= 40 || !signals.hasSourceFile) ? RiskScore.HIGH : RiskScore.MEDIUM;
                result.addEvidence(new Evidence(getName(), "obfuscation.xor-constant-obfuscation",
                        "No-CodeSource class exhibits dense XOR constant/array reconstruction (xor="
                                + signals.xorCount + ", bastore=" + signals.bastoreCount + ")",
                        score, "obfuscation"));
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

    private static void inspectIdentifier(String name, Signals signals) {
        if (name == null || name.length() == 0 || signals.abnormalIdentifierSample != null) {
            return;
        }
        if (JAVA_RESERVED_KEYWORDS.contains(name)) {
            signals.abnormalIdentifierSample = "keyword:" + name;
            return;
        }
        boolean hasLatin = false;
        boolean hasConfusableScript = false;
        for (int i = 0; i < name.length(); i++) {
            char ch = name.charAt(i);
            if (ch < 0x20 || ch == 0x7F
                    || (ch >= 0x200B && ch <= 0x200F)
                    || (ch >= 0x202A && ch <= 0x202E)
                    || (ch >= 0x2060 && ch <= 0x206F)
                    || ch == 0xFEFF) {
                signals.abnormalIdentifierSample = "invisible-char:U+" + Integer.toHexString(ch);
                return;
            }
            int type = Character.getType(ch);
            if (type == Character.FORMAT || type == Character.CONTROL || type == Character.PRIVATE_USE) {
                signals.abnormalIdentifierSample = "control-or-format:U+" + Integer.toHexString(ch);
                return;
            }
            if ((ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z')) {
                hasLatin = true;
            } else if ((ch >= 0x0370 && ch <= 0x03FF) || (ch >= 0x0400 && ch <= 0x04FF)) {
                // Greek or Cyrillic characters frequently used for homoglyph/confusable obfuscation
                hasConfusableScript = true;
            }
        }
        if (hasLatin && hasConfusableScript) {
            signals.abnormalIdentifierSample = "confusable-mixed-script";
        }
    }

    private static final class Signals {
        private boolean hasSourceFile;
        private int xorCount;
        private int clinitXorCount;
        private int bastoreCount;
        private int switchCount;
        private int clinitStaticConstantWrites;
        private boolean usesCipher;
        private boolean usesSecretKeySpec;
        private boolean clinitDirectCrypto;
        private boolean clinitCallsOwnStaticHelper;
        private String abnormalIdentifierSample;
    }
}
