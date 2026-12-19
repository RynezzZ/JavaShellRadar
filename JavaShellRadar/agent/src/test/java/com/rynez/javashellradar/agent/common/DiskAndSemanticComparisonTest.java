package com.rynez.javashellradar.agent.common;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.objectweb.asm.AnnotationVisitor;
import org.objectweb.asm.ClassWriter;
import org.objectweb.asm.FieldVisitor;
import org.objectweb.asm.MethodVisitor;
import org.objectweb.asm.Opcodes;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileOutputStream;
import java.util.jar.Attributes;
import java.util.jar.JarEntry;
import java.util.jar.JarOutputStream;
import java.util.jar.Manifest;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

public class DiskAndSemanticComparisonTest {
    @TempDir
    File tempDir;

    @Test
    public void semanticComparatorIgnoresDeprecatedFlagInvisibleAnnotationsAndReordering() {
        byte[] diskBytes = buildClassBytes(
                Opcodes.ACC_PUBLIC | Opcodes.ACC_DEPRECATED,
                new String[]{"java/io/Serializable", "java/lang/Cloneable"},
                true, true, false);
        byte[] reconstitutedBytes = buildClassBytes(
                Opcodes.ACC_PUBLIC,
                new String[]{"java/lang/Cloneable", "java/io/Serializable"},
                false, false, false);
        byte[] tamperedBytes = buildClassBytes(
                Opcodes.ACC_PUBLIC,
                new String[]{"java/lang/Cloneable", "java/io/Serializable"},
                false, false, true);

        assertTrue(SemanticBytecodeComparator.equivalent(diskBytes, reconstitutedBytes));
        assertTrue(DiskClassBytecodeProvider.equivalent(diskBytes, reconstitutedBytes));
        assertFalse(SemanticBytecodeComparator.equivalent(diskBytes, tamperedBytes));
    }

    @Test
    public void diskProviderSupportsSpringBootNestedJarAndMultiReleaseJar() throws Exception {
        byte[] baseBytes = simpleClass("com/example/MrClass", 1);
        byte[] jdk9Bytes = simpleClass("com/example/MrClass", 9);

        // Build Multi-Release nested jar
        ByteArrayOutputStream nestedOut = new ByteArrayOutputStream();
        Manifest mf = new Manifest();
        mf.getMainAttributes().put(Attributes.Name.MANIFEST_VERSION, "1.0");
        mf.getMainAttributes().putValue("Multi-Release", "true");
        JarOutputStream inner = new JarOutputStream(nestedOut, mf);
        inner.putNextEntry(new JarEntry("com/example/MrClass.class"));
        inner.write(baseBytes);
        inner.closeEntry();
        inner.putNextEntry(new JarEntry("META-INF/versions/9/com/example/MrClass.class"));
        inner.write(jdk9Bytes);
        inner.closeEntry();
        inner.close();

        File fatJar = new File(tempDir, "boot-mr-app.jar");
        JarOutputStream outer = new JarOutputStream(new FileOutputStream(fatJar));
        outer.putNextEntry(new JarEntry("BOOT-INF/classes/com/app/RootApp.class"));
        outer.write(baseBytes);
        outer.closeEntry();
        outer.putNextEntry(new JarEntry("BOOT-INF/lib/mr-lib-1.0.jar"));
        outer.write(nestedOut.toByteArray());
        outer.closeEntry();
        outer.close();

        String nestedRootLoc = "jar:nested:" + fatJar.toURI().getRawPath() + "/!BOOT-INF/classes/!/";
        String nestedLibLoc = "jar:nested:" + fatJar.toURI().getRawPath() + "/!BOOT-INF/lib/mr-lib-1.0.jar!/";

        DiskClassBytecodeProvider provider = new DiskClassBytecodeProvider();
        try {
            DiskClassBytecodeProvider.Result rootRes = provider.readLocation(nestedRootLoc, "com/app/RootApp.class");
            assertTrue(rootRes.isFound());
            assertTrue(rootRes.isArchive());
            assertArrayEquals(baseBytes, rootRes.getBytecode());

            DiskClassBytecodeProvider.Result mrRes = provider.readLocation(nestedLibLoc, "com/example/MrClass.class");
            assertTrue(mrRes.isFound());
            if (DiskClassBytecodeProvider.runtimeFeatureVersion() >= 9) {
                assertArrayEquals(jdk9Bytes, mrRes.getBytecode());
            } else {
                assertArrayEquals(baseBytes, mrRes.getBytecode());
            }

            assertEquals(DiskClassBytecodeProvider.DiskEntryPresence.FOUND,
                    DiskClassBytecodeProvider.checkLocationPresence(nestedLibLoc, "com/example/MrClass.class"));
            assertEquals(DiskClassBytecodeProvider.DiskEntryPresence.MISSING,
                    DiskClassBytecodeProvider.checkLocationPresence(nestedLibLoc, "com/example/Missing.class"));
        } finally {
            provider.close();
        }
    }

    private static byte[] buildClassBytes(int classAccess, String[] interfaces,
                                          boolean includeInvisibleAnnotations,
                                          boolean reversedMembers,
                                          boolean tamperBody) {
        ClassWriter cw = new ClassWriter(ClassWriter.COMPUTE_MAXS);
        cw.visit(Opcodes.V1_8, classAccess, "com/example/Sample", null, "java/lang/Object", interfaces);
        cw.visitSource("Sample.java", null);
        if (includeInvisibleAnnotations) {
            AnnotationVisitor av = cw.visitAnnotation("Ledu/umd/cs/findbugs/annotations/SuppressFBWarnings;", false);
            av.visit("value", "DM_DEFAULT_ENCODING");
            av.visitEnd();
        }
        AnnotationVisitor vis = cw.visitAnnotation("Ljava/lang/Deprecated;", true);
        vis.visitEnd();

        if (reversedMembers) {
            emitField(cw, "b", "I", includeInvisibleAnnotations);
            emitField(cw, "a", "Ljava/lang/String;", includeInvisibleAnnotations);
            emitMethod(cw, "m2", tamperBody, includeInvisibleAnnotations);
            emitMethod(cw, "m1", false, includeInvisibleAnnotations);
        } else {
            emitField(cw, "a", "Ljava/lang/String;", includeInvisibleAnnotations);
            emitField(cw, "b", "I", includeInvisibleAnnotations);
            emitMethod(cw, "m1", false, includeInvisibleAnnotations);
            emitMethod(cw, "m2", tamperBody, includeInvisibleAnnotations);
        }
        cw.visitEnd();
        return cw.toByteArray();
    }

    private static void emitField(ClassWriter cw, String name, String desc, boolean invisible) {
        FieldVisitor fv = cw.visitField(Opcodes.ACC_PRIVATE | (invisible ? Opcodes.ACC_DEPRECATED : 0),
                name, desc, null, null);
        if (invisible) {
            fv.visitAnnotation("Ljavax/annotation/Nullable;", false).visitEnd();
        }
        fv.visitEnd();
    }

    private static void emitMethod(ClassWriter cw, String name, boolean tamper, boolean invisible) {
        MethodVisitor mv = cw.visitMethod(Opcodes.ACC_PUBLIC | (invisible ? Opcodes.ACC_DEPRECATED : 0),
                name, "()I", null, new String[]{"java/io/IOException", "java/lang/IllegalStateException"});
        if (invisible) {
            mv.visitAnnotation("Ljavax/annotation/CheckForNull;", false).visitEnd();
        }
        mv.visitCode();
        mv.visitInsn(tamper ? Opcodes.ICONST_2 : Opcodes.ICONST_1);
        mv.visitInsn(Opcodes.IRETURN);
        mv.visitMaxs(1, 1);
        mv.visitEnd();
    }

    private static byte[] simpleClass(String internalName, int returnVal) {
        ClassWriter cw = new ClassWriter(ClassWriter.COMPUTE_MAXS);
        cw.visit(Opcodes.V1_8, Opcodes.ACC_PUBLIC, internalName, null, "java/lang/Object", null);
        MethodVisitor mv = cw.visitMethod(Opcodes.ACC_PUBLIC, "ver", "()I", null, null);
        mv.visitCode();
        mv.visitIntInsn(Opcodes.BIPUSH, returnVal);
        mv.visitInsn(Opcodes.IRETURN);
        mv.visitMaxs(1, 1);
        mv.visitEnd();
        cw.visitEnd();
        return cw.toByteArray();
    }
}
