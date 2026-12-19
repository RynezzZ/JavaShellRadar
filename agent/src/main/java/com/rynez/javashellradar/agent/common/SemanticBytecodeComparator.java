package com.rynez.javashellradar.agent.common;

import org.objectweb.asm.ClassReader;
import org.objectweb.asm.ClassWriter;
import org.objectweb.asm.Opcodes;
import org.objectweb.asm.tree.AnnotationNode;
import org.objectweb.asm.tree.ClassNode;
import org.objectweb.asm.tree.FieldNode;
import org.objectweb.asm.tree.MethodNode;
import org.objectweb.asm.tree.TryCatchBlockNode;

import java.util.Arrays;
import java.util.Collections;
import java.util.Comparator;
import java.util.List;

/**
 * Normalizes non-behavioral debug/frame/layout differences before comparing class files.
 *
 * <p>On JDK 11-25+, HotSpot's {@code JvmtiClassFileReconstituter} reorders methods, fields,
 * interfaces, and drops compile-time-only metadata ({@code ACC_DEPRECATED}, invisible annotations)
 * when producing {@code classfileBuffer} during {@code retransformClasses}. Canonicalizing
 * declaration order before re-emitting ensures unmodified on-disk classes match reliably while any
 * instruction, constant, descriptor, exception handler, or visible annotation change still fails
 * equivalence.
 */
public final class SemanticBytecodeComparator {
    private static final Comparator<FieldNode> FIELD_ORDER = new Comparator<FieldNode>() {
        public int compare(FieldNode a, FieldNode b) {
            int byName = safe(a.name).compareTo(safe(b.name));
            return byName != 0 ? byName : safe(a.desc).compareTo(safe(b.desc));
        }
    };

    private static final Comparator<MethodNode> METHOD_ORDER = new Comparator<MethodNode>() {
        public int compare(MethodNode a, MethodNode b) {
            int byName = safe(a.name).compareTo(safe(b.name));
            return byName != 0 ? byName : safe(a.desc).compareTo(safe(b.desc));
        }
    };

    private static final Comparator<AnnotationNode> ANNOTATION_ORDER = new Comparator<AnnotationNode>() {
        public int compare(AnnotationNode a, AnnotationNode b) {
            return safe(a == null ? null : a.desc).compareTo(safe(b == null ? null : b.desc));
        }
    };

    private SemanticBytecodeComparator() {
    }

    public static boolean equivalent(byte[] left, byte[] right) {
        if (left == null || right == null) {
            return false;
        }
        if (Arrays.equals(left, right)) {
            return true;
        }
        try {
            return Arrays.equals(normalize(left), normalize(right));
        } catch (Throwable ignored) {
            return false;
        }
    }

    private static byte[] normalize(byte[] bytecode) {
        ClassNode node = new ClassNode(Opcodes.ASM9);
        new ClassReader(bytecode).accept(node, ClassReader.SKIP_DEBUG | ClassReader.SKIP_FRAMES);

        node.access &= ~Opcodes.ACC_DEPRECATED;
        node.sourceFile = null;
        node.sourceDebug = null;
        node.innerClasses = Collections.emptyList();
        node.nestHostClass = null;
        node.nestMembers = null;
        node.permittedSubclasses = null;
        node.outerClass = null;
        node.outerMethod = null;
        node.outerMethodDesc = null;
        node.attrs = null;
        node.invisibleAnnotations = null;
        node.invisibleTypeAnnotations = null;

        if (node.interfaces != null && node.interfaces.size() > 1) {
            Collections.sort(node.interfaces);
        }
        sortAnnotations(node.visibleAnnotations);

        if (node.fields != null) {
            for (int i = 0; i < node.fields.size(); i++) {
                FieldNode f = node.fields.get(i);
                f.access &= ~Opcodes.ACC_DEPRECATED;
                f.attrs = null;
                f.invisibleAnnotations = null;
                f.invisibleTypeAnnotations = null;
                sortAnnotations(f.visibleAnnotations);
            }
            if (node.fields.size() > 1) {
                Collections.sort(node.fields, FIELD_ORDER);
            }
        }

        if (node.methods != null) {
            for (int i = 0; i < node.methods.size(); i++) {
                MethodNode m = node.methods.get(i);
                m.access &= ~Opcodes.ACC_DEPRECATED;
                m.parameters = null;
                m.localVariables = null;
                m.visibleLocalVariableAnnotations = null;
                m.invisibleLocalVariableAnnotations = null;
                m.invisibleAnnotations = null;
                m.invisibleTypeAnnotations = null;
                m.invisibleParameterAnnotations = null;
                m.invisibleAnnotableParameterCount = 0;
                m.attrs = null;
                if (m.tryCatchBlocks != null) {
                    for (int j = 0; j < m.tryCatchBlocks.size(); j++) {
                        TryCatchBlockNode tcb = m.tryCatchBlocks.get(j);
                        if (tcb != null) {
                            tcb.invisibleTypeAnnotations = null;
                        }
                    }
                }
                if (m.exceptions != null && m.exceptions.size() > 1) {
                    Collections.sort(m.exceptions);
                }
                sortAnnotations(m.visibleAnnotations);
            }
            if (node.methods.size() > 1) {
                Collections.sort(node.methods, METHOD_ORDER);
            }
        }

        ClassWriter writer = new ClassWriter(0);
        node.accept(writer);
        return writer.toByteArray();
    }

    private static void sortAnnotations(List<AnnotationNode> list) {
        if (list != null && list.size() > 1) {
            Collections.sort(list, ANNOTATION_ORDER);
        }
    }

    private static String safe(String value) {
        return value == null ? "" : value;
    }
}
