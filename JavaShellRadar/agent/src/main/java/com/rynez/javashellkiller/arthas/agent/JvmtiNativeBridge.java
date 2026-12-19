package com.rynez.javashellkiller.arthas.agent;

import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.InputStream;
import java.lang.reflect.Field;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Locale;
import java.util.UUID;

/**
 * Shared thin JNI bridge to the precompiled C99 JVMTI read-only probe libraries
 * ({@code windows-x86_64}, {@code linux-x86_64}, {@code linux-aarch64}).
 *
 * <p>Retains the shared JNI symbol FQN so verified three-platform binaries (including
 * GLIBC 2.17 {@code linux-aarch64}) bind directly without recompilation, while isolating
 * extracted temp libraries per load via unique UUID paths to prevent re-attach collisions.
 */
public final class JvmtiNativeBridge {
    public static final String RADAR_PROBE_LIB_PROPERTY = "javashellradar.jvmti.probe.lib";
    public static final String PROBE_LIB_PROPERTY = "javashellkiller.jvmti.probe.lib";
    private static final int MAX_SAFE_INSTANCE_LIMIT = 256;

    private static final Object INIT_LOCK = new Object();
    private static final Object INSTANCE_WALK_LOCK = new Object();

    private static volatile boolean initialized;
    private static volatile boolean bytecodeProbeReady;
    private static volatile boolean instanceProbeReady;
    private static volatile String platformTag = detectPlatformTag();
    private static volatile String statusDetail = "uninitialized";
    private static volatile long lastInstanceWalkMillis = -1L;

    private JvmtiNativeBridge() { }

    public static boolean isBytecodeProbeAvailable() {
        ensureLoaded();
        return bytecodeProbeReady;
    }

    public static boolean isInstanceProbeAvailable() {
        ensureLoaded();
        return instanceProbeReady;
    }

    public static String getPlatformTag() {
        return platformTag;
    }

    public static String getStatusDetail() {
        ensureLoaded();
        return statusDetail;
    }

    public static long getLastInstanceWalkMillis() {
        return lastInstanceWalkMillis;
    }

    public static LiveClassSnapshot inspectClass(Class<?> targetClass) {
        if (targetClass == null) {
            throw new IllegalArgumentException("targetClass is required");
        }
        ensureLoaded();
        if (!bytecodeProbeReady) {
            return null;
        }
        Object[] cpRaw = readConstantPool0(targetClass);
        Object[] methodsRaw = readClassMethods0(targetClass);
        if (cpRaw == null || cpRaw.length < 2 || methodsRaw == null) {
            return null;
        }
        int cpCount = ((Integer) cpRaw[0]).intValue();
        byte[] cpBytes = (byte[]) cpRaw[1];
        LiveConstantPool constantPool = LiveConstantPool.parse(cpCount, cpBytes);

        List<LiveMethod> methods = new ArrayList<LiveMethod>(methodsRaw.length / 4);
        for (int i = 0; i + 3 < methodsRaw.length; i += 4) {
            String name = (String) methodsRaw[i];
            String desc = (String) methodsRaw[i + 1];
            int modifiers = methodsRaw[i + 2] == null ? 0 : ((Integer) methodsRaw[i + 2]).intValue();
            byte[] code = (byte[]) methodsRaw[i + 3];
            if (name != null && desc != null) {
                methods.add(new LiveMethod(name, desc, modifiers, code));
            }
        }
        return new LiveClassSnapshot(targetClass, constantPool, Collections.unmodifiableList(methods));
    }

    /**
     * Bounded, synchronized, tag-clean heap instance query.
     * Reserved strictly for low-frequency on-demand agent audits (e.g. finding InstrumentationImpl).
     */
    public static Object[] getInstancesSafe(Class<?> targetClass, int limit) {
        if (targetClass == null) {
            throw new IllegalArgumentException("targetClass is required");
        }
        ensureLoaded();
        if (!instanceProbeReady) {
            return null;
        }
        int bounded = Math.max(1, Math.min(limit, MAX_SAFE_INSTANCE_LIMIT));
        synchronized (INSTANCE_WALK_LOCK) {
            long started = System.currentTimeMillis();
            Object[] found = getInstancesSafe0(targetClass, bounded);
            lastInstanceWalkMillis = System.currentTimeMillis() - started;
            return found;
        }
    }

    /**
     * Read-only object field read that works across JDK 8~25+ (including JPMS-encapsulated
     * {@code sun.instrument.*} and {@code java.lang.Thread} fields) via JNI when available,
     * falling back to reflection.
     */
    public static Object readObjectField(Object target, String fieldName, String fieldSig) {
        if (target == null || fieldName == null || fieldSig == null) {
            return null;
        }
        ensureLoaded();
        if (bytecodeProbeReady || instanceProbeReady) {
            try {
                return getObjectField0(target, fieldName, fieldSig);
            } catch (Throwable ignored) {
                // Fall through to reflection fallback
            }
        }
        return readObjectFieldReflective(target, fieldName);
    }

    private static Object readObjectFieldReflective(Object target, String fieldName) {
        for (Class<?> c = target.getClass(); c != null && c != Object.class; c = c.getSuperclass()) {
            try {
                Field f = c.getDeclaredField(fieldName);
                f.setAccessible(true);
                return f.get(target);
            } catch (NoSuchFieldException ignored) {
                // Walk superclass
            } catch (Throwable ignored) {
                return null;
            }
        }
        return null;
    }

    private static void ensureLoaded() {
        if (initialized) {
            return;
        }
        synchronized (INIT_LOCK) {
            if (initialized) {
                return;
            }
            try {
                String explicit = System.getProperty(RADAR_PROBE_LIB_PROPERTY);
                if (explicit == null || explicit.trim().length() == 0) {
                    explicit = System.getProperty(PROBE_LIB_PROPERTY);
                }
                if (explicit != null && explicit.trim().length() > 0) {
                    File libFile = new File(explicit.trim());
                    if (!libFile.isFile()) {
                        statusDetail = "unavailable: configured library not found at " + libFile.getAbsolutePath();
                        initialized = true;
                        return;
                    }
                    File isolatedCopy = copyToIsolatedTemp(libFile);
                    loadIsolatedLibrary(isolatedCopy);
                    return;
                }

                String resourcePath = bundledResourcePath(platformTag);
                if (resourcePath == null) {
                    statusDetail = "unavailable: unsupported platform " + platformTag;
                    initialized = true;
                    return;
                }
                InputStream stream = JvmtiNativeBridge.class.getResourceAsStream(resourcePath);
                if (stream == null) {
                    statusDetail = "unavailable: bundled native probe missing for " + platformTag
                            + " (" + resourcePath + ")";
                    initialized = true;
                    return;
                }
                File extracted = extractResourceToTemp(stream, resourcePath);
                loadIsolatedLibrary(extracted);
            } catch (Throwable error) {
                bytecodeProbeReady = false;
                instanceProbeReady = false;
                statusDetail = "unavailable: " + error.getClass().getSimpleName()
                        + (error.getMessage() == null ? "" : ": " + error.getMessage());
                initialized = true;
            }
        }
    }

    private static void loadIsolatedLibrary(File libFile) {
        try {
            System.load(libFile.getAbsolutePath());
            bytecodeProbeReady = isBytecodeProbeReady0();
            instanceProbeReady = isInstanceProbeReady0();
            if (bytecodeProbeReady) {
                statusDetail = "jvmti-readonly (" + platformTag + ", instanceProbe=" + instanceProbeReady + ")";
            } else {
                statusDetail = "unavailable: JVMTI GetBytecodes capability not granted (" + platformTag + ")";
            }
        } finally {
            if (isUnixPlatform()) {
                libFile.delete();
            } else {
                libFile.deleteOnExit();
            }
            initialized = true;
        }
    }

    private static File extractResourceToTemp(InputStream input, String resourcePath) throws Exception {
        String ext = extensionOf(resourcePath);
        File temp = File.createTempFile("jsr-jvmti-probe-" + UUID.randomUUID().toString().substring(0, 8) + "-", ext);
        try {
            FileOutputStream output = new FileOutputStream(temp);
            try {
                byte[] buffer = new byte[8192];
                int read;
                while ((read = input.read(buffer)) >= 0) {
                    output.write(buffer, 0, read);
                }
            } finally {
                output.close();
            }
        } finally {
            input.close();
        }
        return temp;
    }

    private static File copyToIsolatedTemp(File source) throws Exception {
        String ext = extensionOf(source.getName());
        File temp = File.createTempFile("jsr-jvmti-probe-" + UUID.randomUUID().toString().substring(0, 8) + "-", ext);
        InputStream input = new FileInputStream(source);
        try {
            FileOutputStream output = new FileOutputStream(temp);
            try {
                byte[] buffer = new byte[8192];
                int read;
                while ((read = input.read(buffer)) >= 0) {
                    output.write(buffer, 0, read);
                }
            } finally {
                output.close();
            }
        } finally {
            input.close();
        }
        return temp;
    }

    private static String extensionOf(String name) {
        int dot = name.lastIndexOf('.');
        return dot >= 0 ? name.substring(dot) : ".bin";
    }

    private static String bundledResourcePath(String tag) {
        if ("windows-x86_64".equals(tag)) {
            return "/native/windows-x86_64/jsk_jvmti_probe.dll";
        }
        if ("linux-x86_64".equals(tag)) {
            return "/native/linux-x86_64/libjsk_jvmti_probe.so";
        }
        if ("linux-aarch64".equals(tag)) {
            return "/native/linux-aarch64/libjsk_jvmti_probe.so";
        }
        if ("darwin-aarch64".equals(tag)) {
            return "/native/darwin-aarch64/libjsk_jvmti_probe.dylib";
        }
        return null;
    }

    private static boolean isUnixPlatform() {
        return !platformTag.startsWith("windows-");
    }

    private static String detectPlatformTag() {
        String os = System.getProperty("os.name", "").toLowerCase(Locale.ROOT);
        String arch = System.getProperty("os.arch", "").toLowerCase(Locale.ROOT);
        String normOs;
        if (os.indexOf("win") >= 0) {
            normOs = "windows";
        } else if (os.indexOf("linux") >= 0) {
            normOs = "linux";
        } else if (os.indexOf("mac") >= 0 || os.indexOf("darwin") >= 0) {
            normOs = "darwin";
        } else {
            normOs = os.replace(' ', '_');
        }
        String normArch;
        if ("amd64".equals(arch) || "x86_64".equals(arch)) {
            normArch = "x86_64";
        } else if ("aarch64".equals(arch) || "arm64".equals(arch)) {
            normArch = "aarch64";
        } else {
            normArch = arch;
        }
        return normOs + "-" + normArch;
    }

    private static native boolean isBytecodeProbeReady0();
    private static native boolean isInstanceProbeReady0();
    private static native Object[] readClassMethods0(Class<?> targetClass);
    private static native Object[] readConstantPool0(Class<?> targetClass);
    private static native Object[] getInstancesSafe0(Class<?> targetClass, int limit);
    private static native Object getObjectField0(Object target, String fieldName, String fieldSig);

    public static final class LiveMethod {
        private final String name;
        private final String descriptor;
        private final int modifiers;
        private final byte[] bytecodes;

        public LiveMethod(String name, String descriptor, int modifiers, byte[] bytecodes) {
            this.name = name;
            this.descriptor = descriptor;
            this.modifiers = modifiers;
            this.bytecodes = bytecodes;
        }

        public String getName() { return name; }
        public String getDescriptor() { return descriptor; }
        public int getModifiers() { return modifiers; }
        public byte[] getBytecodes() { return bytecodes; }
        public String getKey() { return name + descriptor; }
    }

    public static final class LiveClassSnapshot {
        private final Class<?> targetClass;
        private final LiveConstantPool constantPool;
        private final List<LiveMethod> methods;

        public LiveClassSnapshot(Class<?> targetClass, LiveConstantPool constantPool, List<LiveMethod> methods) {
            this.targetClass = targetClass;
            this.constantPool = constantPool;
            this.methods = methods;
        }

        public Class<?> getTargetClass() { return targetClass; }
        public LiveConstantPool getConstantPool() { return constantPool; }
        public List<LiveMethod> getMethods() { return methods; }
    }
}
