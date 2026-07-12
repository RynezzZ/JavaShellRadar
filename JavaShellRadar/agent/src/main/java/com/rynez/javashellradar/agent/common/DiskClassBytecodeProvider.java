package com.rynez.javashellradar.agent.common;

import com.rynez.javashellradar.detector.DetectionContext;

import java.io.ByteArrayOutputStream;
import java.io.Closeable;
import java.io.File;
import java.io.FileInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.net.URL;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.jar.JarEntry;
import java.util.jar.JarFile;
import java.util.jar.JarInputStream;
import java.util.Arrays;
import java.util.ArrayList;
import java.util.Collections;
import java.util.IdentityHashMap;
import java.util.List;
import org.objectweb.asm.ClassReader;
import org.objectweb.asm.ClassVisitor;
import org.objectweb.asm.AnnotationVisitor;
import org.objectweb.asm.FieldVisitor;
import org.objectweb.asm.Handle;
import org.objectweb.asm.Label;
import org.objectweb.asm.MethodVisitor;
import org.objectweb.asm.Opcodes;
import org.objectweb.asm.Type;

public class DiskClassBytecodeProvider implements Closeable {
    private static final int MAX_CLASS_BYTES = 20 * 1024 * 1024;
    private static final int MAX_OPEN_ARCHIVES = 64;
    private final Map<File, JarFile> jarFiles = new LinkedHashMap<File, JarFile>(16, 0.75f, true);

    public Result read(Class<?> clazz) {
        if (clazz == null || clazz.getName() == null || clazz.getName().indexOf('/') >= 0) {
            return Result.missing();
        }
        String location = DetectionContext.fromClass(clazz).getLocation();
        if (location == null || location.length() == 0) {
            return Result.missing();
        }
        String classEntry = clazz.getName().replace('.', '/') + ".class";
        try {
            Source source = parse(location);
            if (source == null || source.file == null || !source.file.exists()) {
                return Result.missing();
            }
            if (source.file.isDirectory()) {
                File classFile = new File(source.file, classEntry.replace('/', File.separatorChar));
                if (!classFile.isFile()) {
                    return Result.missing(source.file, classEntry);
                }
                return Result.found(readAll(new FileInputStream(classFile)), classFile, classEntry, false);
            }
            String lower = source.file.getName().toLowerCase();
            if (!lower.endsWith(".jar") && !lower.endsWith(".zip") && !lower.endsWith(".war")) {
                return Result.missing(source.file, classEntry);
            }
            if (source.nestedJarEntry != null && source.nestedJarEntry.length() > 0) {
                return readNestedJar(source, classEntry);
            }
            String entryName = joinEntry(source.entryPrefix, classEntry);
            JarFile jarFile = jarFile(source.file);
            JarEntry entry = jarFile.getJarEntry(entryName);
            if (entry == null) {
                return Result.missing(source.file, entryName);
            }
            return Result.found(readAll(jarFile.getInputStream(entry)), source.file, entryName, true);
        } catch (Throwable ignored) {
            return Result.missing();
        }
    }

    public static boolean equivalent(byte[] left, byte[] right) {
        if (left == null || right == null) {
            return false;
        }
        if (Arrays.equals(left, right)) {
            return true;
        }
        try {
            return semanticFingerprint(left).equals(semanticFingerprint(right));
        } catch (Throwable ignored) {
            return false;
        }
    }

    private static String semanticFingerprint(byte[] bytecode) {
        final StringBuilder fingerprint = new StringBuilder();
        final List<String> members = new ArrayList<String>();
        ClassReader reader = new ClassReader(bytecode);
        reader.accept(new ClassVisitor(Opcodes.ASM9) {
            public void visit(int version, int access, String name, String signature, String superName, String[] interfaces) {
                fingerprint.append("C|").append(version).append('|').append(access).append('|').append(name)
                        .append('|').append(signature).append('|').append(superName).append('|');
                appendValues(fingerprint, interfaces);
            }

            public FieldVisitor visitField(int access, String name, String descriptor, String signature, Object value) {
                final StringBuilder field = new StringBuilder();
                field.append("F|").append(access).append('|').append(name).append('|').append(descriptor)
                        .append('|').append(signature).append('|');
                appendValue(field, value);
                return new FieldVisitor(Opcodes.ASM9) {
                    public AnnotationVisitor visitAnnotation(String descriptor, boolean visible) {
                        return annotationFingerprint(field, "FA|" + descriptor + "|" + visible + '|');
                    }

                    public void visitEnd() {
                        members.add(field.toString());
                    }
                };
            }

            public MethodVisitor visitMethod(int access, String name, String descriptor, String signature, String[] exceptions) {
                final StringBuilder method = new StringBuilder();
                method.append("M|").append(access).append('|').append(name).append('|').append(descriptor)
                        .append('|').append(signature).append('|');
                appendValues(method, exceptions);
                return new MethodVisitor(Opcodes.ASM9) {
                    private final IdentityHashMap<Label, Integer> labels = new IdentityHashMap<Label, Integer>();

                    private int labelId(Label label) {
                        Integer id = labels.get(label);
                        if (id == null) {
                            id = Integer.valueOf(labels.size());
                            labels.put(label, id);
                        }
                        return id.intValue();
                    }

                    public void visitInsn(int opcode) {
                        method.append("I|").append(opcode).append(';');
                    }

                    public AnnotationVisitor visitAnnotationDefault() {
                        return annotationFingerprint(method, "MAD|");
                    }

                    public AnnotationVisitor visitAnnotation(String descriptor, boolean visible) {
                        return annotationFingerprint(method, "MA|" + descriptor + "|" + visible + '|');
                    }

                    public AnnotationVisitor visitParameterAnnotation(int parameter, String descriptor, boolean visible) {
                        return annotationFingerprint(method, "MPA|" + parameter + '|' + descriptor + '|' + visible + '|');
                    }

                    public void visitIntInsn(int opcode, int operand) {
                        method.append("II|").append(opcode).append('|').append(operand).append(';');
                    }

                    public void visitVarInsn(int opcode, int var) {
                        method.append("V|").append(opcode).append('|').append(var).append(';');
                    }

                    public void visitTypeInsn(int opcode, String type) {
                        method.append("T|").append(opcode).append('|').append(type).append(';');
                    }

                    public void visitFieldInsn(int opcode, String owner, String name, String descriptor) {
                        method.append("FI|").append(opcode).append('|').append(owner).append('|')
                                .append(name).append('|').append(descriptor).append(';');
                    }

                    public void visitMethodInsn(int opcode, String owner, String name, String descriptor, boolean isInterface) {
                        method.append("MI|").append(opcode).append('|').append(owner).append('|')
                                .append(name).append('|').append(descriptor).append('|').append(isInterface).append(';');
                    }

                    public void visitInvokeDynamicInsn(String name, String descriptor, Handle bootstrapMethodHandle,
                                                       Object... bootstrapMethodArguments) {
                        method.append("D|").append(name).append('|').append(descriptor).append('|');
                        appendValue(method, bootstrapMethodHandle);
                        appendValues(method, bootstrapMethodArguments);
                    }

                    public void visitJumpInsn(int opcode, Label label) {
                        method.append("J|").append(opcode).append('|').append(labelId(label)).append(';');
                    }

                    public void visitLabel(Label label) {
                        method.append("L|").append(labelId(label)).append(';');
                    }

                    public void visitLdcInsn(Object value) {
                        method.append("LDC|");
                        appendValue(method, value);
                    }

                    public void visitIincInsn(int var, int increment) {
                        method.append("INC|").append(var).append('|').append(increment).append(';');
                    }

                    public void visitTableSwitchInsn(int min, int max, Label dflt, Label... labels) {
                        method.append("TS|").append(min).append('|').append(max).append('|').append(labelId(dflt)).append('|');
                        for (int i = 0; i < labels.length; i++) {
                            method.append(labelId(labels[i])).append(',');
                        }
                    }

                    public void visitLookupSwitchInsn(Label dflt, int[] keys, Label[] labels) {
                        method.append("LS|").append(labelId(dflt)).append('|');
                        for (int i = 0; i < keys.length; i++) {
                            method.append(keys[i]).append(':').append(labelId(labels[i])).append(',');
                        }
                    }

                    public void visitMultiANewArrayInsn(String descriptor, int numDimensions) {
                        method.append("MA|").append(descriptor).append('|').append(numDimensions).append(';');
                    }

                    public void visitTryCatchBlock(Label start, Label end, Label handler, String type) {
                        method.append("TC|").append(labelId(start)).append('|').append(labelId(end)).append('|')
                                .append(handler == null ? -1 : labelId(handler)).append('|').append(type).append(';');
                    }

                    public void visitEnd() {
                        members.add(method.toString());
                    }
                };
            }

            public AnnotationVisitor visitAnnotation(String descriptor, boolean visible) {
                return annotationFingerprint(fingerprint, "CA|" + descriptor + "|" + visible + '|');
            }

            public void visitEnd() {
                Collections.sort(members);
                for (int i = 0; i < members.size(); i++) {
                    fingerprint.append(members.get(i));
                }
            }
        }, ClassReader.SKIP_DEBUG | ClassReader.SKIP_FRAMES);
        return fingerprint.toString();
    }

    private static AnnotationVisitor annotationFingerprint(final StringBuilder output, String prefix) {
        output.append(prefix);
        return new AnnotationVisitor(Opcodes.ASM9) {
            public void visit(String name, Object value) {
                output.append("AV|").append(name).append('|');
                appendValue(output, value);
            }

            public void visitEnum(String name, String descriptor, String value) {
                output.append("AE|").append(name).append('|').append(descriptor).append('|').append(value).append(';');
            }

            public AnnotationVisitor visitAnnotation(String name, String descriptor) {
                return annotationFingerprint(output, "AN|" + name + '|' + descriptor + '|');
            }

            public AnnotationVisitor visitArray(String name) {
                return annotationFingerprint(output, "AA|" + name + '|');
            }

            public void visitEnd() {
                output.append("AZ;");
            }
        };
    }

    private static void appendValues(StringBuilder output, Object[] values) {
        if (values == null) {
            output.append("null;");
            return;
        }
        for (int i = 0; i < values.length; i++) {
            appendValue(output, values[i]);
        }
    }

    private static void appendValue(StringBuilder output, Object value) {
        if (value == null) {
            output.append("null;");
        } else if (value instanceof Type) {
            output.append("type:").append(((Type) value).getDescriptor()).append(';');
        } else if (value instanceof Handle) {
            Handle handle = (Handle) value;
            output.append("handle:").append(handle.getTag()).append('|').append(handle.getOwner()).append('|')
                    .append(handle.getName()).append('|').append(handle.getDesc()).append('|')
                    .append(handle.isInterface()).append(';');
        } else {
            output.append(value.getClass().getName()).append(':').append(String.valueOf(value)).append(';');
        }
    }

    private Result readNestedJar(Source source, String classEntry) throws IOException {
        JarFile outer = jarFile(source.file);
        JarEntry nested = outer.getJarEntry(source.nestedJarEntry);
        if (nested == null) {
            return Result.missing(source.file, source.nestedJarEntry);
        }
        JarInputStream input = null;
        try {
            input = new JarInputStream(outer.getInputStream(nested));
            String wanted = joinEntry(source.entryPrefix, classEntry);
            JarEntry entry;
            while ((entry = input.getNextJarEntry()) != null) {
                if (wanted.equals(entry.getName())) {
                    return Result.found(readAll(input), source.file, source.nestedJarEntry + "!/" + wanted, true);
                }
            }
            return Result.missing(source.file, source.nestedJarEntry + "!/" + wanted);
        } finally {
            if (input != null) {
                try {
                    input.close();
                } catch (IOException ignored) {
                }
            }
        }
    }

    private JarFile jarFile(File file) throws IOException {
        File key = file.getCanonicalFile();
        JarFile value = jarFiles.get(key);
        if (value == null) {
            closeEldestArchiveIfNecessary();
            value = new JarFile(key);
            jarFiles.put(key, value);
        }
        return value;
    }

    private void closeEldestArchiveIfNecessary() {
        if (jarFiles.size() < MAX_OPEN_ARCHIVES) {
            return;
        }
        Map.Entry<File, JarFile> eldest = jarFiles.entrySet().iterator().next();
        try {
            eldest.getValue().close();
        } catch (IOException ignored) {
        }
        jarFiles.remove(eldest.getKey());
    }

    private static Source parse(String location) {
        String raw = location;
        if (raw.startsWith("jar:")) {
            raw = raw.substring("jar:".length());
        }
        String suffix = "";
        int bang = raw.indexOf('!');
        if (bang >= 0) {
            suffix = raw.substring(bang + 1);
            raw = raw.substring(0, bang);
        }
        try {
            URL url = new URL(raw);
            if (!"file".equalsIgnoreCase(url.getProtocol())) {
                return null;
            }
            String normalized = suffix.replace('\\', '/');
            while (normalized.startsWith("/")) {
                normalized = normalized.substring(1);
            }
            String nestedJar = "";
            String prefix = "";
            if (normalized.length() > 0) {
                String[] parts = normalized.split("!/");
                for (int i = 0; i < parts.length; i++) {
                    String part = trimSlashes(parts[i]);
                    if (part.length() == 0) {
                        continue;
                    }
                    if (nestedJar.length() == 0 && (part.endsWith(".jar") || part.endsWith(".zip"))) {
                        nestedJar = part;
                    } else if (nestedJar.length() == 0 || i > 0) {
                        prefix = joinEntry(prefix, part);
                    }
                }
            }
            return new Source(new File(url.toURI()), prefix, nestedJar);
        } catch (Throwable ignored) {
            return null;
        }
    }

    private static String trimSlashes(String value) {
        String result = value == null ? "" : value;
        while (result.startsWith("/")) {
            result = result.substring(1);
        }
        while (result.endsWith("/")) {
            result = result.substring(0, result.length() - 1);
        }
        return result;
    }

    private static String joinEntry(String prefix, String entry) {
        String left = trimSlashes(prefix);
        String right = trimSlashes(entry);
        if (left.length() == 0) {
            return right;
        }
        if (right.length() == 0) {
            return left;
        }
        return left + "/" + right;
    }

    private static byte[] readAll(InputStream input) throws IOException {
        try {
            ByteArrayOutputStream output = new ByteArrayOutputStream();
            byte[] buffer = new byte[8192];
            int total = 0;
            int count;
            while ((count = input.read(buffer)) >= 0) {
                if (count == 0) {
                    continue;
                }
                total += count;
                if (total > MAX_CLASS_BYTES) {
                    throw new IOException("class entry exceeds size limit");
                }
                output.write(buffer, 0, count);
            }
            return output.toByteArray();
        } finally {
            try {
                input.close();
            } catch (IOException ignored) {
            }
        }
    }

    public void close() {
        for (JarFile jarFile : jarFiles.values()) {
            try {
                jarFile.close();
            } catch (IOException ignored) {
            }
        }
        jarFiles.clear();
    }

    private static final class Source {
        private final File file;
        private final String entryPrefix;
        private final String nestedJarEntry;

        private Source(File file, String entryPrefix, String nestedJarEntry) {
            this.file = file;
            this.entryPrefix = entryPrefix;
            this.nestedJarEntry = nestedJarEntry;
        }
    }

    public static final class Result {
        private final byte[] bytecode;
        private final File sourceFile;
        private final String entryName;
        private final boolean archive;

        private Result(byte[] bytecode, File sourceFile, String entryName, boolean archive) {
            this.bytecode = bytecode;
            this.sourceFile = sourceFile;
            this.entryName = entryName;
            this.archive = archive;
        }

        private static Result found(byte[] bytecode, File sourceFile, String entryName, boolean archive) {
            return new Result(bytecode, sourceFile, entryName, archive);
        }

        private static Result missing() {
            return new Result(null, null, "", false);
        }

        private static Result missing(File sourceFile, String entryName) {
            return new Result(null, sourceFile, entryName, false);
        }

        public boolean isFound() {
            return bytecode != null && bytecode.length > 0;
        }

        public byte[] getBytecode() {
            return bytecode;
        }

        public long getLastModified() {
            return sourceFile == null ? 0L : sourceFile.lastModified();
        }

        public boolean isArchive() {
            return archive;
        }

        public String getDescription() {
            return (sourceFile == null ? "" : sourceFile.getAbsolutePath()) + "!/" + entryName;
        }
    }
}
