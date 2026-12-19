package com.rynez.javashellradar.agent.jvmti;

import com.rynez.javashellkiller.arthas.agent.JvmtiNativeBridge;
import com.rynez.javashellkiller.arthas.agent.LiveConstantPool;
import com.rynez.javashellradar.detector.DetectionContext;
import com.rynez.javashellradar.detector.DetectionResult;
import com.rynez.javashellradar.detector.agent.AgentHookTargets;
import com.rynez.javashellradar.detector.rules.AgentHookDetector;
import org.objectweb.asm.ClassReader;
import org.objectweb.asm.ClassVisitor;
import org.objectweb.asm.ConstantDynamic;
import org.objectweb.asm.Handle;
import org.objectweb.asm.Label;
import org.objectweb.asm.MethodVisitor;
import org.objectweb.asm.Opcodes;
import org.objectweb.asm.Type;

import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Zero-retransform live bytecode decoder and disk comparator backed by JVMTI
 * {@code GetBytecodes} + {@code GetConstantPool}.
 *
 * <p>Produces identical canonical symbolic instruction streams from both raw JVMTI
 * live method bytecodes and ASM-parsed on-disk {@code .class} files, allowing accurate
 * detection of Mode A/B/C/D agent tampering without ever triggering {@code retransformClasses}.
 */
public final class LiveBytecodeAnalyzer {
    private static final int MAX_PROLOGUE_INSTRUCTIONS = 128;

    private LiveBytecodeAnalyzer() { }

    public static ProbeReport inspect(Class<?> targetClass, byte[] diskBytes) {
        if (targetClass == null) {
            throw new IllegalArgumentException("targetClass is required");
        }
        JvmtiNativeBridge.LiveClassSnapshot snapshot = JvmtiNativeBridge.inspectClass(targetClass);
        if (snapshot == null) {
            return null;
        }
        return analyzeSnapshot(snapshot, diskBytes);
    }

    static ProbeReport analyzeSnapshot(JvmtiNativeBridge.LiveClassSnapshot snapshot, byte[] diskBytes) {
        Class<?> targetClass = snapshot.getTargetClass();
        String className = targetClass.getName();
        String protectedMethod = AgentHookTargets.methodNameFor(targetClass);
        LiveConstantPool cp = snapshot.getConstantPool();

        Map<String, List<String>> diskMethods = diskBytes == null || diskBytes.length == 0
                ? Collections.<String, List<String>>emptyMap()
                : extractDiskNormalizedMethods(diskBytes);

        List<String> modifiedMethods = new ArrayList<String>();
        Set<String> detectedHelpers = new LinkedHashSet<String>();
        Set<String> inlineRiskyCalls = new LinkedHashSet<String>();
        Set<String> addedInvokeTargets = new LinkedHashSet<String>();
        boolean protectedMethodModified = false;
        boolean protectedShortCircuitHook = false;
        StringBuilder digestInput = new StringBuilder();

        List<JvmtiNativeBridge.LiveMethod> liveMethods = snapshot.getMethods();
        List<JvmtiNativeBridge.LiveMethod> sortedMethods = new ArrayList<JvmtiNativeBridge.LiveMethod>(liveMethods);
        Collections.sort(sortedMethods, new Comparator<JvmtiNativeBridge.LiveMethod>() {
            public int compare(JvmtiNativeBridge.LiveMethod a, JvmtiNativeBridge.LiveMethod b) {
                return a.getKey().compareTo(b.getKey());
            }
        });

        for (int i = 0; i < sortedMethods.size(); i++) {
            JvmtiNativeBridge.LiveMethod method = sortedMethods.get(i);
            byte[] code = method.getBytecodes();
            if (code == null || code.length == 0) {
                continue;
            }
            List<String> liveInsns = normalizeLiveMethod(code, cp);
            digestInput.append(method.getKey()).append('\n');
            for (int j = 0; j < liveInsns.size(); j++) {
                digestInput.append(liveInsns.get(j)).append('\n');
            }

            boolean isTargetMethod = protectedMethod != null && protectedMethod.equals(method.getName());
            if (!diskMethods.isEmpty()) {
                List<String> diskInsns = diskMethods.get(method.getKey());
                if (diskInsns == null || !diskInsns.equals(liveInsns)) {
                    modifiedMethods.add(method.getKey());
                    if (isTargetMethod) {
                        protectedMethodModified = true;
                    }
                    collectAddedInvokeTargets(diskInsns, liveInsns, addedInvokeTargets);
                }
            }

            if (isTargetMethod || protectedMethod == null) {
                PrologueScanResult prologue = scanShortCircuitPrologue(liveInsns);
                if (prologue.detected) {
                    if (isTargetMethod) {
                        protectedShortCircuitHook = true;
                    }
                    if (prologue.helperClassName != null) {
                        detectedHelpers.add(prologue.helperClassName);
                    }
                }
                if (isTargetMethod) {
                    collectInlineRiskyCalls(liveInsns, inlineRiskyCalls);
                }
            }
        }

        boolean diskHasAgentHook = false;
        if (diskBytes != null && diskBytes.length > 0 && AgentHookTargets.isProtectedTarget(targetClass)) {
            diskHasAgentHook = detectHookInClassBytes(className, diskBytes);
        }

        String liveDigest = sha256(digestInput.toString());
        return new ProbeReport(
                className,
                protectedMethod,
                liveDigest,
                diskBytes != null && diskBytes.length > 0,
                !modifiedMethods.isEmpty(),
                protectedMethodModified,
                protectedShortCircuitHook,
                diskHasAgentHook,
                Collections.unmodifiableList(modifiedMethods),
                Collections.unmodifiableList(new ArrayList<String>(detectedHelpers)),
                Collections.unmodifiableList(new ArrayList<String>(inlineRiskyCalls)),
                Collections.unmodifiableList(new ArrayList<String>(addedInvokeTargets)));
    }

    public static boolean detectHookInClassBytes(String expectedClassName, byte[] classBytes) {
        if (classBytes == null || classBytes.length == 0) {
            return false;
        }
        DetectionContext ctx = new DetectionContext();
        ctx.setClassName(expectedClassName);
        ctx.setBytecode(classBytes);
        DetectionResult res = new DetectionResult(ctx);
        new AgentHookDetector().detect(ctx, res);
        if (!res.getEvidenceList().isEmpty()) {
            return true;
        }
        String protectedMethod = expectedClassName == null
                ? null : AgentHookTargets.methodNameForClassName(expectedClassName);
        if (protectedMethod != null) {
            Map<String, List<String>> methods = extractDiskNormalizedMethods(classBytes);
            for (Map.Entry<String, List<String>> entry : methods.entrySet()) {
                if (entry.getKey().startsWith(protectedMethod + "(")) {
                    if (scanShortCircuitPrologue(entry.getValue()).detected) {
                        return true;
                    }
                    Set<String> risky = new LinkedHashSet<String>();
                    collectInlineRiskyCalls(entry.getValue(), risky);
                    if (!risky.isEmpty()) {
                        return true;
                    }
                }
            }
        }
        return false;
    }

    private static void collectAddedInvokeTargets(List<String> diskInsns, List<String> liveInsns,
                                                  Set<String> out) {
        Set<String> baseline = new LinkedHashSet<String>();
        if (diskInsns != null) {
            for (int i = 0; i < diskInsns.size(); i++) {
                String target = extractInvokeTargetDot(diskInsns.get(i));
                if (target != null) {
                    baseline.add(target);
                }
            }
        }
        for (int i = 0; i < liveInsns.size(); i++) {
            String target = extractInvokeTargetDot(liveInsns.get(i));
            if (target != null && !baseline.contains(target)) {
                out.add(target);
            }
        }
    }

    private static String extractInvokeTargetDot(String insn) {
        if (insn == null || !insn.startsWith("INVOKE")) {
            return null;
        }
        int colon = insn.indexOf(':');
        if (colon < 0) { return null; }
        String rest = insn.substring(colon + 1);
        int sigColon = rest.lastIndexOf(':');
        String ownerAndMethod = sigColon > 0 ? rest.substring(0, sigColon) : rest;
        return ownerAndMethod.replace('/', '.');
    }

    public static List<String> normalizeLiveMethod(byte[] code, LiveConstantPool cp) {
        List<String> out = new ArrayList<String>();
        if (code == null || code.length == 0) {
            return out;
        }
        int pc = 0;
        int len = code.length;
        while (pc < len) {
            int op = code[pc] & 0xFF;
            switch (op) {
                case 0x00: out.add("NOP"); pc += 1; break;
                case 0x01: out.add("ACONST_NULL"); pc += 1; break;
                case 0x02: out.add("ICONST_M1"); pc += 1; break;
                case 0x03: out.add("ICONST_0"); pc += 1; break;
                case 0x04: out.add("ICONST_1"); pc += 1; break;
                case 0x05: out.add("ICONST_2"); pc += 1; break;
                case 0x06: out.add("ICONST_3"); pc += 1; break;
                case 0x07: out.add("ICONST_4"); pc += 1; break;
                case 0x08: out.add("ICONST_5"); pc += 1; break;
                case 0x09: out.add("LCONST_0"); pc += 1; break;
                case 0x0A: out.add("LCONST_1"); pc += 1; break;
                case 0x0B: out.add("FCONST_0"); pc += 1; break;
                case 0x0C: out.add("FCONST_1"); pc += 1; break;
                case 0x0D: out.add("FCONST_2"); pc += 1; break;
                case 0x0E: out.add("DCONST_0"); pc += 1; break;
                case 0x0F: out.add("DCONST_1"); pc += 1; break;

                case 0x10:
                    out.add("BIPUSH:" + (pc + 1 < len ? (int) code[pc + 1] : 0));
                    pc += 2;
                    break;
                case 0x11:
                    out.add("SIPUSH:" + (pc + 2 < len ? s2(code, pc + 1) : 0));
                    pc += 3;
                    break;
                case 0x12:
                    out.add("LDC:" + cp.resolveLdc(pc + 1 < len ? (code[pc + 1] & 0xFF) : 0));
                    pc += 2;
                    break;
                case 0x13:
                case 0x14:
                    out.add("LDC:" + cp.resolveLdc(pc + 2 < len ? u2(code, pc + 1) : 0));
                    pc += 3;
                    break;

                case 0x15: out.add("ILOAD:" + u1(code, pc + 1)); pc += 2; break;
                case 0x16: out.add("LLOAD:" + u1(code, pc + 1)); pc += 2; break;
                case 0x17: out.add("FLOAD:" + u1(code, pc + 1)); pc += 2; break;
                case 0x18: out.add("DLOAD:" + u1(code, pc + 1)); pc += 2; break;
                case 0x19: out.add("ALOAD:" + u1(code, pc + 1)); pc += 2; break;
                case 0x1A: case 0x1B: case 0x1C: case 0x1D:
                    out.add("ILOAD:" + (op - 0x1A)); pc += 1; break;
                case 0x1E: case 0x1F: case 0x20: case 0x21:
                    out.add("LLOAD:" + (op - 0x1E)); pc += 1; break;
                case 0x22: case 0x23: case 0x24: case 0x25:
                    out.add("FLOAD:" + (op - 0x22)); pc += 1; break;
                case 0x26: case 0x27: case 0x28: case 0x29:
                    out.add("DLOAD:" + (op - 0x26)); pc += 1; break;
                case 0x2A: case 0x2B: case 0x2C: case 0x2D:
                    out.add("ALOAD:" + (op - 0x2A)); pc += 1; break;

                case 0x2E: case 0x2F: case 0x30: case 0x31:
                case 0x32: case 0x33: case 0x34: case 0x35:
                    out.add("OP:" + op); pc += 1; break;

                case 0x36: out.add("ISTORE:" + u1(code, pc + 1)); pc += 2; break;
                case 0x37: out.add("LSTORE:" + u1(code, pc + 1)); pc += 2; break;
                case 0x38: out.add("FSTORE:" + u1(code, pc + 1)); pc += 2; break;
                case 0x39: out.add("DSTORE:" + u1(code, pc + 1)); pc += 2; break;
                case 0x3A: out.add("ASTORE:" + u1(code, pc + 1)); pc += 2; break;
                case 0x3B: case 0x3C: case 0x3D: case 0x3E:
                    out.add("ISTORE:" + (op - 0x3B)); pc += 1; break;
                case 0x3F: case 0x40: case 0x41: case 0x42:
                    out.add("LSTORE:" + (op - 0x3F)); pc += 1; break;
                case 0x43: case 0x44: case 0x45: case 0x46:
                    out.add("FSTORE:" + (op - 0x43)); pc += 1; break;
                case 0x47: case 0x48: case 0x49: case 0x4A:
                    out.add("DSTORE:" + (op - 0x47)); pc += 1; break;
                case 0x4B: case 0x4C: case 0x4D: case 0x4E:
                    out.add("ASTORE:" + (op - 0x4B)); pc += 1; break;

                case 0x84:
                    out.add("IINC:" + u1(code, pc + 1) + ":" + (pc + 2 < len ? (int) code[pc + 2] : 0));
                    pc += 3;
                    break;

                case 0x99: out.add("IFEQ"); pc += 3; break;
                case 0x9A: out.add("IFNE"); pc += 3; break;
                case 0x9B: case 0x9C: case 0x9D: case 0x9E:
                case 0x9F: case 0xA0: case 0xA1: case 0xA2:
                case 0xA3: case 0xA4: case 0xA5: case 0xA6:
                case 0xC6: case 0xC7:
                    out.add("JMP:" + op); pc += 3; break;
                case 0xA7:
                case 0xC8:
                    out.add("GOTO");
                    pc += (op == 0xC8 ? 5 : 3);
                    break;
                case 0xA8:
                case 0xC9:
                    out.add("JSR");
                    pc += (op == 0xC9 ? 5 : 3);
                    break;
                case 0xA9:
                    out.add("RET:" + u1(code, pc + 1));
                    pc += 2;
                    break;

                case 0xAA: {
                    int pad = (4 - ((pc + 1) & 3)) & 3;
                    int pos = pc + 1 + pad;
                    if (pos + 12 > len) { return out; }
                    int low = s4(code, pos + 4);
                    int high = s4(code, pos + 8);
                    out.add("TABLESWITCH:" + low + ":" + high);
                    int count = high - low + 1;
                    if (count < 0 || pos + 12 + count * 4 > len) { return out; }
                    pc = pos + 12 + count * 4;
                    break;
                }
                case 0xAB: {
                    int pad = (4 - ((pc + 1) & 3)) & 3;
                    int pos = pc + 1 + pad;
                    if (pos + 8 > len) { return out; }
                    int npairs = s4(code, pos + 4);
                    if (npairs < 0 || pos + 8 + npairs * 8 > len) { return out; }
                    StringBuilder sb = new StringBuilder("LOOKUPSWITCH:");
                    for (int i = 0; i < npairs; i++) {
                        if (i > 0) { sb.append(','); }
                        sb.append(s4(code, pos + 8 + i * 8));
                    }
                    out.add(sb.toString());
                    pc = pos + 8 + npairs * 8;
                    break;
                }

                case 0xAC: out.add("IRETURN"); pc += 1; break;
                case 0xAD: out.add("LRETURN"); pc += 1; break;
                case 0xAE: out.add("FRETURN"); pc += 1; break;
                case 0xAF: out.add("DRETURN"); pc += 1; break;
                case 0xB0: out.add("ARETURN"); pc += 1; break;
                case 0xB1: out.add("RETURN"); pc += 1; break;

                case 0xB2: case 0xB3: case 0xB4: case 0xB5: {
                    LiveConstantPool.MemberRef ref = cp.resolveMember(pc + 2 < len ? u2(code, pc + 1) : 0);
                    out.add(fieldOpName(op) + ":" + ref.owner + "." + ref.name + ":" + ref.descriptor);
                    pc += 3;
                    break;
                }
                case 0xB6: case 0xB7: case 0xB8: {
                    LiveConstantPool.MemberRef ref = cp.resolveMember(pc + 2 < len ? u2(code, pc + 1) : 0);
                    out.add(invokeOpName(op) + ":" + ref.owner + "." + ref.name + ":" + ref.descriptor);
                    pc += 3;
                    break;
                }
                case 0xB9: {
                    LiveConstantPool.MemberRef ref = cp.resolveMember(pc + 2 < len ? u2(code, pc + 1) : 0);
                    out.add("INVOKEINTERFACE:" + ref.owner + "." + ref.name + ":" + ref.descriptor);
                    pc += 5;
                    break;
                }
                case 0xBA: {
                    LiveConstantPool.InvokeDynamicRef ref = cp.resolveInvokeDynamic(pc + 2 < len ? u2(code, pc + 1) : 0);
                    out.add("INVOKEDYNAMIC:" + ref.name + ":" + ref.descriptor);
                    pc += 5;
                    break;
                }

                case 0xBB:
                    out.add("NEW:" + cp.resolveClass(pc + 2 < len ? u2(code, pc + 1) : 0));
                    pc += 3;
                    break;
                case 0xBC:
                    out.add("NEWARRAY:" + u1(code, pc + 1));
                    pc += 2;
                    break;
                case 0xBD:
                    out.add("ANEWARRAY:" + cp.resolveClass(pc + 2 < len ? u2(code, pc + 1) : 0));
                    pc += 3;
                    break;
                case 0xC0:
                    out.add("CHECKCAST:" + cp.resolveClass(pc + 2 < len ? u2(code, pc + 1) : 0));
                    pc += 3;
                    break;
                case 0xC1:
                    out.add("INSTANCEOF:" + cp.resolveClass(pc + 2 < len ? u2(code, pc + 1) : 0));
                    pc += 3;
                    break;
                case 0xC4: {
                    if (pc + 1 >= len) { return out; }
                    int sub = code[pc + 1] & 0xFF;
                    if (sub == 0x84) {
                        out.add("IINC:" + (pc + 3 < len ? u2(code, pc + 2) : 0)
                                + ":" + (pc + 5 < len ? s2(code, pc + 4) : 0));
                        pc += 6;
                    } else {
                        int idx = pc + 3 < len ? u2(code, pc + 2) : 0;
                        out.add(varOpName(sub) + ":" + idx);
                        pc += 4;
                    }
                    break;
                }
                case 0xC5:
                    out.add("MULTIANEWARRAY:" + cp.resolveClass(pc + 2 < len ? u2(code, pc + 1) : 0)
                            + ":" + u1(code, pc + 3));
                    pc += 4;
                    break;

                default:
                    out.add("OP:" + op);
                    pc += 1;
                    break;
            }
        }
        return out;
    }

    public static Map<String, List<String>> extractDiskNormalizedMethods(byte[] classBytes) {
        final Map<String, List<String>> methods = new LinkedHashMap<String, List<String>>();
        if (classBytes == null || classBytes.length == 0) {
            return methods;
        }
        ClassReader reader = new ClassReader(classBytes);
        reader.accept(new ClassVisitor(Opcodes.ASM9) {
            public MethodVisitor visitMethod(int access, String name, String descriptor,
                                             String signature, String[] exceptions) {
                if ((access & (Opcodes.ACC_NATIVE | Opcodes.ACC_ABSTRACT)) != 0) {
                    return null;
                }
                final List<String> insns = new ArrayList<String>();
                methods.put(name + descriptor, insns);
                return new MethodVisitor(Opcodes.ASM9) {
                    public void visitInsn(int opcode) {
                        switch (opcode) {
                            case Opcodes.NOP: insns.add("NOP"); break;
                            case Opcodes.ACONST_NULL: insns.add("ACONST_NULL"); break;
                            case Opcodes.ICONST_M1: insns.add("ICONST_M1"); break;
                            case Opcodes.ICONST_0: insns.add("ICONST_0"); break;
                            case Opcodes.ICONST_1: insns.add("ICONST_1"); break;
                            case Opcodes.ICONST_2: insns.add("ICONST_2"); break;
                            case Opcodes.ICONST_3: insns.add("ICONST_3"); break;
                            case Opcodes.ICONST_4: insns.add("ICONST_4"); break;
                            case Opcodes.ICONST_5: insns.add("ICONST_5"); break;
                            case Opcodes.LCONST_0: insns.add("LCONST_0"); break;
                            case Opcodes.LCONST_1: insns.add("LCONST_1"); break;
                            case Opcodes.FCONST_0: insns.add("FCONST_0"); break;
                            case Opcodes.FCONST_1: insns.add("FCONST_1"); break;
                            case Opcodes.FCONST_2: insns.add("FCONST_2"); break;
                            case Opcodes.DCONST_0: insns.add("DCONST_0"); break;
                            case Opcodes.DCONST_1: insns.add("DCONST_1"); break;
                            case Opcodes.IRETURN: insns.add("IRETURN"); break;
                            case Opcodes.LRETURN: insns.add("LRETURN"); break;
                            case Opcodes.FRETURN: insns.add("FRETURN"); break;
                            case Opcodes.DRETURN: insns.add("DRETURN"); break;
                            case Opcodes.ARETURN: insns.add("ARETURN"); break;
                            case Opcodes.RETURN: insns.add("RETURN"); break;
                            default: insns.add("OP:" + opcode); break;
                        }
                    }

                    public void visitIntInsn(int opcode, int operand) {
                        if (opcode == Opcodes.BIPUSH) { insns.add("BIPUSH:" + operand); }
                        else if (opcode == Opcodes.SIPUSH) { insns.add("SIPUSH:" + operand); }
                        else if (opcode == Opcodes.NEWARRAY) { insns.add("NEWARRAY:" + operand); }
                        else { insns.add("OP:" + opcode); }
                    }

                    public void visitVarInsn(int opcode, int var) {
                        insns.add(varOpName(opcode) + ":" + var);
                    }

                    public void visitTypeInsn(int opcode, String type) {
                        if (opcode == Opcodes.NEW) { insns.add("NEW:" + type); }
                        else if (opcode == Opcodes.ANEWARRAY) { insns.add("ANEWARRAY:" + type); }
                        else if (opcode == Opcodes.CHECKCAST) { insns.add("CHECKCAST:" + type); }
                        else if (opcode == Opcodes.INSTANCEOF) { insns.add("INSTANCEOF:" + type); }
                        else { insns.add("OP:" + opcode); }
                    }

                    public void visitFieldInsn(int opcode, String owner, String name, String desc) {
                        insns.add(fieldOpName(opcode) + ":" + owner + "." + name + ":" + desc);
                    }

                    public void visitMethodInsn(int opcode, String owner, String name, String desc, boolean isInterface) {
                        insns.add(invokeOpName(opcode) + ":" + owner + "." + name + ":" + desc);
                    }

                    public void visitInvokeDynamicInsn(String name, String desc, Handle bsm, Object... bsmArgs) {
                        insns.add("INVOKEDYNAMIC:" + name + ":" + desc);
                    }

                    public void visitJumpInsn(int opcode, Label label) {
                        if (opcode == Opcodes.IFEQ) { insns.add("IFEQ"); }
                        else if (opcode == Opcodes.IFNE) { insns.add("IFNE"); }
                        else if (opcode == Opcodes.GOTO) { insns.add("GOTO"); }
                        else if (opcode == Opcodes.JSR) { insns.add("JSR"); }
                        else { insns.add("JMP:" + opcode); }
                    }

                    public void visitLdcInsn(Object value) {
                        insns.add("LDC:" + formatAsmLdc(value));
                    }

                    public void visitIincInsn(int var, int increment) {
                        insns.add("IINC:" + var + ":" + increment);
                    }

                    public void visitTableSwitchInsn(int min, int max, Label dflt, Label... labels) {
                        insns.add("TABLESWITCH:" + min + ":" + max);
                    }

                    public void visitLookupSwitchInsn(Label dflt, int[] keys, Label[] labels) {
                        StringBuilder sb = new StringBuilder("LOOKUPSWITCH:");
                        if (keys != null) {
                            for (int i = 0; i < keys.length; i++) {
                                if (i > 0) { sb.append(','); }
                                sb.append(keys[i]);
                            }
                        }
                        insns.add(sb.toString());
                    }

                    public void visitMultiANewArrayInsn(String descriptor, int numDimensions) {
                        insns.add("MULTIANEWARRAY:" + descriptor + ":" + numDimensions);
                    }
                };
            }
        }, ClassReader.SKIP_DEBUG | ClassReader.SKIP_FRAMES);
        return methods;
    }

    private static PrologueScanResult scanShortCircuitPrologue(List<String> insns) {
        String helperDot = null;
        String helperInternal = null;
        int stage = 0;
        int condIdx = -1;
        int limit = Math.min(insns.size(), MAX_PROLOGUE_INSTRUCTIONS);
        for (int i = 0; i < limit; i++) {
            String insn = insns.get(i);
            if (stage == 0 && insn.startsWith("NEW:")) {
                helperInternal = insn.substring(4);
                helperDot = helperInternal.replace('/', '.');
                stage = 1;
            } else if (stage == 1 && insn.startsWith("INVOKESPECIAL:" + helperInternal + ".<init>:")) {
                stage = 2;
            } else if (stage == 2 && (insn.equals("INVOKEVIRTUAL:java/lang/Object.equals:(Ljava/lang/Object;)Z")
                    || insn.equals("INVOKEVIRTUAL:" + helperInternal + ".equals:(Ljava/lang/Object;)Z"))) {
                stage = 3;
            } else if (stage == 3 && insn.equals("IFEQ")) {
                stage = 4;
                condIdx = i;
            } else if (stage == 4 && (insn.equals("RETURN") || insn.equals("IRETURN")) && i - condIdx <= 8) {
                return new PrologueScanResult(true, helperDot);
            }
        }
        return new PrologueScanResult(false, null);
    }

    private static void collectInlineRiskyCalls(List<String> insns, Set<String> out) {
        for (int i = 0; i < insns.size(); i++) {
            String insn = insns.get(i);
            if (!insn.startsWith("INVOKE")) {
                continue;
            }
            int colon = insn.indexOf(':');
            if (colon < 0) { continue; }
            String target = insn.substring(colon + 1);
            if (target.startsWith("java/lang/Runtime.exec:")
                    || target.startsWith("java/lang/ProcessBuilder.<init>:")
                    || target.startsWith("java/lang/ProcessBuilder.start:")
                    || target.startsWith("java/lang/ProcessImpl.forkAndExec:")
                    || target.startsWith("java/lang/UNIXProcess.forkAndExec:")
                    || target.startsWith("java/lang/ClassLoader.defineClass:")
                    || target.startsWith("java/lang/ClassLoader.defineClass0:")
                    || target.startsWith("sun/misc/Unsafe.defineClass:")
                    || target.startsWith("sun/misc/Unsafe.defineAnonymousClass:")
                    || target.startsWith("jdk/internal/misc/Unsafe.defineClass:")
                    || target.startsWith("javax/script/ScriptEngine.eval:")
                    || target.startsWith("javax/el/ELProcessor.eval:")
                    || target.startsWith("java/net/Socket.connect:")
                    || target.startsWith("java/nio/channels/SocketChannel.connect:")) {
                int sigColon = target.lastIndexOf(':');
                out.add((sigColon > 0 ? target.substring(0, sigColon) : target).replace('/', '.'));
            }
        }
    }

    private static String formatAsmLdc(Object value) {
        if (value instanceof Integer) { return "INT:" + value; }
        if (value instanceof Float) { return "FLOAT:" + Float.floatToRawIntBits(((Float) value).floatValue()); }
        if (value instanceof Long) { return "LONG:" + value; }
        if (value instanceof Double) { return "DOUBLE:" + Double.doubleToRawLongBits(((Double) value).doubleValue()); }
        if (value instanceof String) { return "STR:" + value; }
        if (value instanceof Type) {
            Type t = (Type) value;
            if (t.getSort() == Type.METHOD) { return "MT:" + t.getDescriptor(); }
            return "CLASS:" + t.getInternalName();
        }
        if (value instanceof Handle) {
            Handle h = (Handle) value;
            return "MH:" + h.getTag() + ":" + h.getOwner() + "." + h.getName() + h.getDesc();
        }
        if (value instanceof ConstantDynamic) {
            ConstantDynamic cd = (ConstantDynamic) value;
            return "CONDY:" + cd.getName() + ":" + cd.getDescriptor();
        }
        return String.valueOf(value);
    }

    private static String varOpName(int op) {
        switch (op) {
            case 0x15: return "ILOAD";
            case 0x16: return "LLOAD";
            case 0x17: return "FLOAD";
            case 0x18: return "DLOAD";
            case 0x19: return "ALOAD";
            case 0x36: return "ISTORE";
            case 0x37: return "LSTORE";
            case 0x38: return "FSTORE";
            case 0x39: return "DSTORE";
            case 0x3A: return "ASTORE";
            case 0xA9: return "RET";
            default: return "VAR:" + op;
        }
    }

    private static String fieldOpName(int op) {
        switch (op) {
            case 0xB2: return "GETSTATIC";
            case 0xB3: return "PUTSTATIC";
            case 0xB4: return "GETFIELD";
            case 0xB5: return "PUTFIELD";
            default: return "FIELD:" + op;
        }
    }

    private static String invokeOpName(int op) {
        switch (op) {
            case 0xB6: return "INVOKEVIRTUAL";
            case 0xB7: return "INVOKESPECIAL";
            case 0xB8: return "INVOKESTATIC";
            case 0xB9: return "INVOKEINTERFACE";
            default: return "INVOKE:" + op;
        }
    }

    private static int u1(byte[] b, int off) {
        return off < b.length ? (b[off] & 0xFF) : 0;
    }

    private static int u2(byte[] b, int off) {
        return ((b[off] & 0xFF) << 8) | (b[off + 1] & 0xFF);
    }

    private static int s2(byte[] b, int off) {
        return (short) u2(b, off);
    }

    private static int s4(byte[] b, int off) {
        return ((b[off] & 0xFF) << 24)
                | ((b[off + 1] & 0xFF) << 16)
                | ((b[off + 2] & 0xFF) << 8)
                | (b[off + 3] & 0xFF);
    }

    private static String sha256(String value) {
        try {
            byte[] digest = MessageDigest.getInstance("SHA-256").digest(value.getBytes("UTF-8"));
            StringBuilder out = new StringBuilder(64);
            for (int i = 0; i < digest.length; i++) {
                int v = digest[i] & 0xFF;
                if (v < 16) { out.append('0'); }
                out.append(Integer.toHexString(v));
            }
            return out.toString();
        } catch (Exception e) {
            throw new IllegalStateException("SHA-256 unavailable", e);
        }
    }

    private static final class PrologueScanResult {
        final boolean detected;
        final String helperClassName;

        PrologueScanResult(boolean detected, String helperClassName) {
            this.detected = detected;
            this.helperClassName = helperClassName;
        }
    }

    public static final class ProbeReport {
        private final String className;
        private final String protectedMethod;
        private final String liveMethodDigest;
        private final boolean diskCompared;
        private final boolean liveDiffersFromDisk;
        private final boolean protectedMethodModified;
        private final boolean protectedShortCircuitHook;
        private final boolean diskHasAgentHook;
        private final List<String> modifiedMethods;
        private final List<String> helperClassNames;
        private final List<String> inlineRiskyCalls;
        private final List<String> addedInvokeTargets;

        public ProbeReport(String className, String protectedMethod, String liveMethodDigest,
                           boolean diskCompared, boolean liveDiffersFromDisk,
                           boolean protectedMethodModified, boolean protectedShortCircuitHook,
                           boolean diskHasAgentHook, List<String> modifiedMethods,
                           List<String> helperClassNames, List<String> inlineRiskyCalls,
                           List<String> addedInvokeTargets) {
            this.className = className;
            this.protectedMethod = protectedMethod;
            this.liveMethodDigest = liveMethodDigest;
            this.diskCompared = diskCompared;
            this.liveDiffersFromDisk = liveDiffersFromDisk;
            this.protectedMethodModified = protectedMethodModified;
            this.protectedShortCircuitHook = protectedShortCircuitHook;
            this.diskHasAgentHook = diskHasAgentHook;
            this.modifiedMethods = modifiedMethods;
            this.helperClassNames = helperClassNames;
            this.inlineRiskyCalls = inlineRiskyCalls;
            this.addedInvokeTargets = addedInvokeTargets == null
                    ? Collections.<String>emptyList() : addedInvokeTargets;
        }

        public String getClassName() { return className; }
        public String getProtectedMethod() { return protectedMethod; }
        public String getLiveMethodDigest() { return liveMethodDigest; }
        public boolean isDiskCompared() { return diskCompared; }
        public boolean isLiveDiffersFromDisk() { return liveDiffersFromDisk; }
        public boolean isProtectedMethodModified() { return protectedMethodModified; }
        public boolean isProtectedShortCircuitHook() { return protectedShortCircuitHook; }
        public boolean isDiskHasAgentHook() { return diskHasAgentHook; }
        public List<String> getModifiedMethods() { return modifiedMethods; }
        public List<String> getHelperClassNames() { return helperClassNames; }
        public List<String> getInlineRiskyCalls() { return inlineRiskyCalls; }
        public List<String> getAddedInvokeTargets() { return addedInvokeTargets; }

        public boolean hasMaliciousHookSignals() {
            return protectedShortCircuitHook || !inlineRiskyCalls.isEmpty() || diskHasAgentHook;
        }

        public boolean isBenignApmOnly(Set<String> verifiedBenignPrefixes) {
            if (!liveDiffersFromDisk || hasMaliciousHookSignals()) {
                return false;
            }
            if (verifiedBenignPrefixes == null || verifiedBenignPrefixes.isEmpty() || addedInvokeTargets.isEmpty()) {
                return false;
            }
            boolean matchedAtLeastOneBenign = false;
            for (int i = 0; i < addedInvokeTargets.size(); i++) {
                String target = addedInvokeTargets.get(i);
                if (BenignAgentRegistry.matchesAnyPrefix(target, verifiedBenignPrefixes)) {
                    matchedAtLeastOneBenign = true;
                } else if (!BenignAgentRegistry.isHarmlessUtilityCall(target, className)) {
                    return false;
                }
            }
            return matchedAtLeastOneBenign;
        }

        public boolean isTampered() {
            return liveDiffersFromDisk || protectedShortCircuitHook || !inlineRiskyCalls.isEmpty() || diskHasAgentHook;
        }
    }
}
