package com.rynez.javashellradar.agent.common;

import com.rynez.javashellradar.agent.utils.LogUtils;
import com.rynez.javashellradar.agent.utils.PathUtils;

import java.io.File;
import java.lang.instrument.ClassFileTransformer;
import java.lang.instrument.IllegalClassFormatException;
import java.security.ProtectionDomain;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.regex.Pattern;

/**
 * referer https://github.com/alibaba/arthas/blob/master/core/src/main/java/com/taobao/arthas/core/command/klass100/ClassDumpTransformer.java
 */
public class ClassDumpTransformer implements ClassFileTransformer {
    private Set<Class<?>> classesToEnhance;
    private Map<Class<?>, File> dumpResult;
    private File directory;

    public ClassDumpTransformer(Set<Class<?>> classesToEnhance) {
        this(classesToEnhance, null);
    }

    public ClassDumpTransformer(Set<Class<?>> classesToEnhance, File directory) {
        this.classesToEnhance = classesToEnhance;
        this.dumpResult = new ConcurrentHashMap<Class<?>, File>();
        this.directory = directory;
    }

    @Override
    public byte[] transform(ClassLoader loader, String className, Class<?> classBeingRedefined,
                            ProtectionDomain protectionDomain, byte[] classfileBuffer)
            throws IllegalClassFormatException {
        try {
            if (classBeingRedefined != null && classfileBuffer != null && classesToEnhance.contains(classBeingRedefined)) {
                dumpClassIfNecessary(classBeingRedefined, classfileBuffer);
            }
        } catch (Throwable ignored) {
        }
        return null;
    }

    public Map<Class<?>, File> getDumpResult() {
        return dumpResult;
    }

    private void dumpClassIfNecessary(Class<?> clazz, byte[] data) {
        File dumpClassFile = PathUtils.getStorePath(clazz, true);
        PathUtils.writeByteArrayToFile(dumpClassFile, data);
        dumpResult.put(clazz, dumpClassFile);
    }

    public void dumpJavaIfNecessary(Class<?> clazz, Map<Class<?>, File> classFiles) {
        File dumpJavaFile = PathUtils.getStorePath(clazz, false);
        String source;
        try {
            File classFile = classFiles.get(clazz);
            source = Decompiler.decompile(classFile.getAbsolutePath(), null, false);
            Pattern pattern = Pattern.compile("(?m)^/\\*\\s*\\*/\\s*$" + System.getProperty("line.separator"));
            if (source != null) {
                source = pattern.matcher(source).replaceAll("");
            } else {
                source = "unknown";
            }
        } catch (Throwable e) {
            source = "decompile failed: " + e.getClass().getName() + ": " + e.getMessage();
        }

        PathUtils.writeByteArrayToFile(dumpJavaFile, source.getBytes());
        LogUtils.logit("Store java: " + clazz.getName() + " to " + dumpJavaFile.getAbsolutePath());
    }
}
