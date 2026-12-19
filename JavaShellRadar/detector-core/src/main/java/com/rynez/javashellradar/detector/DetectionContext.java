package com.rynez.javashellradar.detector;

import java.net.URL;
import java.security.CodeSource;
import java.security.ProtectionDomain;

/**
 * Carries the class metadata available to detectors in the current scan.
 */
public class DetectionContext {
    private Class targetClass;
    private String className;
    private String classLoaderName;
    private String classLoaderHash;
    private String location;
    private byte[] bytecode;
    private String decompiledText;
    private boolean suppressTrustedCodeSourceDiscount;
    private boolean codeSourceBytecodeCompared;
    private boolean codeSourceBytecodeMatch;
    private Boolean modifiableClass;

    public static DetectionContext fromClass(Class targetClass) {
        DetectionContext context = new DetectionContext();
        context.setTargetClass(targetClass);
        if (targetClass != null) {
            context.setClassName(targetClass.getName());
            ClassLoader classLoader = targetClass.getClassLoader();
            if (classLoader != null) {
                context.setClassLoaderName(classLoader.getClass().getName());
                context.setClassLoaderHash(Integer.toHexString(System.identityHashCode(classLoader)));
            } else {
                context.setClassLoaderName("bootstrap");
                context.setClassLoaderHash("bootstrap");
            }
            context.setLocation(resolveLocation(targetClass));
        }
        return context;
    }

    private static String resolveLocation(Class targetClass) {
        try {
            ProtectionDomain protectionDomain = targetClass.getProtectionDomain();
            if (protectionDomain == null) {
                return null;
            }
            CodeSource codeSource = protectionDomain.getCodeSource();
            if (codeSource == null) {
                return null;
            }
            URL location = codeSource.getLocation();
            return location == null ? null : location.toString();
        } catch (Throwable ignored) {
            return null;
        }
    }

    public Class getTargetClass() {
        return targetClass;
    }

    public void setTargetClass(Class targetClass) {
        this.targetClass = targetClass;
    }

    public String getClassName() {
        return className;
    }

    public void setClassName(String className) {
        this.className = className;
    }

    public String getClassLoaderName() {
        return classLoaderName;
    }

    public void setClassLoaderName(String classLoaderName) {
        this.classLoaderName = classLoaderName;
    }

    public String getClassLoaderHash() {
        return classLoaderHash;
    }

    public void setClassLoaderHash(String classLoaderHash) {
        this.classLoaderHash = classLoaderHash;
    }

    public String getLocation() {
        return location;
    }

    public void setLocation(String location) {
        this.location = location;
    }

    public byte[] getBytecode() {
        return bytecode;
    }

    public void setBytecode(byte[] bytecode) {
        this.bytecode = bytecode;
    }

    public String getDecompiledText() {
        return decompiledText;
    }

    public void setDecompiledText(String decompiledText) {
        this.decompiledText = decompiledText;
    }

    public boolean isSuppressTrustedCodeSourceDiscount() {
        return suppressTrustedCodeSourceDiscount;
    }

    public void setSuppressTrustedCodeSourceDiscount(boolean suppressTrustedCodeSourceDiscount) {
        this.suppressTrustedCodeSourceDiscount = suppressTrustedCodeSourceDiscount;
    }

    public boolean isCodeSourceBytecodeCompared() {
        return codeSourceBytecodeCompared;
    }

    public void setCodeSourceBytecodeCompared(boolean codeSourceBytecodeCompared) {
        this.codeSourceBytecodeCompared = codeSourceBytecodeCompared;
    }

    public boolean isCodeSourceBytecodeMatch() {
        return codeSourceBytecodeMatch;
    }

    public void setCodeSourceBytecodeMatch(boolean codeSourceBytecodeMatch) {
        this.codeSourceBytecodeMatch = codeSourceBytecodeMatch;
    }

    public Boolean getModifiableClass() {
        return modifiableClass;
    }

    public void setModifiableClass(Boolean modifiableClass) {
        this.modifiableClass = modifiableClass;
    }
}
