package com.rynez.javashellradar.detector;

import org.junit.jupiter.api.Test;
import org.objectweb.asm.AnnotationVisitor;
import org.objectweb.asm.ClassWriter;
import org.objectweb.asm.MethodVisitor;
import org.objectweb.asm.Opcodes;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

public class DefaultDetectorChainsTest {
    @Test
    public void shouldKeepPhase1PackageRuleIdAndScore() {
        DetectionContext context = new DetectionContext();
        context.setClassName("net.rebeyond.memory.Shell");

        DetectionResult result = DefaultDetectorChains.outlook().detect(context);

        assertEquals(65, result.getScore());
        Evidence packageEvidence = null;
        for (int i = 0; i < result.getEvidenceList().size(); i++) {
            Evidence evidence = result.getEvidenceList().get(i);
            if ("risk-package-prefix".equals(evidence.getRuleName())) {
                packageEvidence = evidence;
            }
        }
        assertNotNull(packageEvidence);
        assertEquals(60, packageEvidence.getScore());
    }

    @Test
    public void shouldKeepPhase1RuntimeExecBytecodeRuleId() {
        DetectionContext context = new DetectionContext();
        context.setClassName("sample.CommandShell");
        context.setBytecode(runtimeExecClass());

        DetectionResult result = DefaultDetectorChains.bytecode().detect(context);

        boolean found = false;
        for (int i = 0; i < result.getEvidenceList().size(); i++) {
            if ("method.command.exec".equals(result.getEvidenceList().get(i).getRuleName())) {
                found = true;
            }
        }
        assertTrue(found);
    }

    @Test
    public void shouldRecognizeDirectClassLoaderSubclassDuringOfflineReplay() {
        DetectionContext context = new DetectionContext();
        context.setClassName("sample.OfflineLoader");
        context.setBytecode(classLoaderSubclass());

        DetectionResult result = DefaultDetectorChains.bytecode().detect(context);

        boolean found = false;
        for (int i = 0; i < result.getEvidenceList().size(); i++) {
            if ("defineClass.classloader-subclass".equals(result.getEvidenceList().get(i).getRuleName())) {
                found = true;
            }
        }
        assertTrue(found);
    }

    @Test
    public void shouldReadEntrypointAnnotationFromBytecodeWithoutLoadingAnnotationType() {
        DetectionContext context = new DetectionContext();
        context.setClassName("sample.OfflineController");
        context.setBytecode(annotatedController());

        DetectionResult result = DefaultDetectorChains.outlook().detect(context);

        boolean annotationFound = false;
        for (int i = 0; i < result.getEvidenceList().size(); i++) {
            if ("spring-web-annotation".equals(result.getEvidenceList().get(i).getRuleName())) {
                annotationFound = true;
            }
        }
        assertTrue(annotationFound);
        assertTrue(result.getTags().contains("annotation"));
    }

    private static byte[] runtimeExecClass() {
        ClassWriter writer = new ClassWriter(0);
        writer.visit(Opcodes.V1_6, Opcodes.ACC_PUBLIC, "sample/CommandShell", null, "java/lang/Object", null);
        MethodVisitor method = writer.visitMethod(Opcodes.ACC_PUBLIC, "run", "(Ljava/lang/String;)V", null, null);
        method.visitCode();
        method.visitMethodInsn(Opcodes.INVOKESTATIC, "java/lang/Runtime", "getRuntime", "()Ljava/lang/Runtime;", false);
        method.visitVarInsn(Opcodes.ALOAD, 1);
        method.visitMethodInsn(Opcodes.INVOKEVIRTUAL, "java/lang/Runtime", "exec", "(Ljava/lang/String;)Ljava/lang/Process;", false);
        method.visitInsn(Opcodes.POP);
        method.visitInsn(Opcodes.RETURN);
        method.visitMaxs(2, 2);
        method.visitEnd();
        writer.visitEnd();
        return writer.toByteArray();
    }

    private static byte[] classLoaderSubclass() {
        ClassWriter writer = new ClassWriter(0);
        writer.visit(Opcodes.V1_6, Opcodes.ACC_PUBLIC, "sample/OfflineLoader", null,
                "java/lang/ClassLoader", null);
        MethodVisitor method = writer.visitMethod(Opcodes.ACC_PUBLIC, "load", "([B)Ljava/lang/Class;", null, null);
        method.visitCode();
        method.visitVarInsn(Opcodes.ALOAD, 0);
        method.visitVarInsn(Opcodes.ALOAD, 1);
        method.visitInsn(Opcodes.ICONST_0);
        method.visitVarInsn(Opcodes.ALOAD, 1);
        method.visitInsn(Opcodes.ARRAYLENGTH);
        method.visitMethodInsn(Opcodes.INVOKEVIRTUAL, "sample/OfflineLoader", "defineClass",
                "([BII)Ljava/lang/Class;", false);
        method.visitInsn(Opcodes.ARETURN);
        method.visitMaxs(4, 2);
        method.visitEnd();
        writer.visitEnd();
        return writer.toByteArray();
    }

    private static byte[] annotatedController() {
        ClassWriter writer = new ClassWriter(0);
        writer.visit(Opcodes.V1_6, Opcodes.ACC_PUBLIC, "sample/OfflineController", null,
                "java/lang/Object", null);
        AnnotationVisitor annotation = writer.visitAnnotation(
                "Lorg/springframework/web/bind/annotation/RestController;", true);
        annotation.visitEnd();
        writer.visitEnd();
        return writer.toByteArray();
    }
}
