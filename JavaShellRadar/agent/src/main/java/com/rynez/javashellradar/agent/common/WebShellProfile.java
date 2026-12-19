package com.rynez.javashellradar.agent.common;

import com.rynez.javashellradar.agent.utils.PathUtils;
import com.rynez.javashellradar.detector.DetectionResult;

import java.io.File;
import java.util.List;

/**
 * Agent-side facade over {@link com.rynez.javashellradar.detector.profile.WebShellProfile}.
 *
 * <p>Uses bytecode/evidence-first profiling so obfuscated or un-decompilable classes still receive
 * accurate family/entry/crypto profiles, while feeding valid decompiled Java source for deeper
 * signature refinement when available.
 */
public class WebShellProfile {
    private final com.rynez.javashellradar.detector.profile.WebShellProfile delegate;

    private WebShellProfile(com.rynez.javashellradar.detector.profile.WebShellProfile delegate) {
        this.delegate = delegate;
    }

    public static WebShellProfile analyze(Class<?> clazz, DetectionResult result, File sourceFile) {
        String source = readValidDecompiledSource(sourceFile);
        return new WebShellProfile(
                com.rynez.javashellradar.detector.profile.WebShellProfile.analyze(clazz, result, source));
    }

    public static WebShellProfile analyze(Class<?> clazz, DetectionResult result, String source) {
        return new WebShellProfile(
                com.rynez.javashellradar.detector.profile.WebShellProfile.analyze(clazz, result, sanitizeSource(source)));
    }

    public String getPossibleType() { return delegate.getPossibleType(); }
    public String getConfidence() { return delegate.getConfidence(); }
    public String getEntry() { return delegate.getEntry(); }
    public String getLoader() { return delegate.getLoader(); }
    public String getCrypto() { return delegate.getCrypto(); }
    public String getProtocol() { return delegate.getProtocol(); }
    public String getContext() { return delegate.getContext(); }
    public List<String> getReasons() { return delegate.getReasons(); }

    public String reasonText() {
        return delegate.reasonText();
    }

    private static String readValidDecompiledSource(File sourceFile) {
        if (sourceFile == null || !sourceFile.isFile() || sourceFile.length() <= 0) {
            return "";
        }
        try {
            return sanitizeSource(PathUtils.getFileContent(sourceFile));
        } catch (Throwable ignored) {
            return "";
        }
    }

    private static String sanitizeSource(String raw) {
        if (raw == null) {
            return "";
        }
        String trimmed = raw.trim();
        if (trimmed.length() == 0
                || "unknown".equals(trimmed)
                || trimmed.startsWith("decompile failed:")) {
            return "";
        }
        return raw;
    }
}
