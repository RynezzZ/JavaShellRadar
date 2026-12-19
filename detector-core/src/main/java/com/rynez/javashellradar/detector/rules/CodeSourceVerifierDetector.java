package com.rynez.javashellradar.detector.rules;

import com.rynez.javashellradar.detector.DetectionContext;
import com.rynez.javashellradar.detector.DetectionResult;
import com.rynez.javashellradar.detector.Detector;
import com.rynez.javashellradar.detector.Evidence;

import java.io.File;
import java.io.InputStream;
import java.net.URI;
import java.net.URL;
import java.util.Enumeration;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Map;
import java.util.Set;
import java.util.jar.JarEntry;
import java.util.jar.JarFile;
import java.util.zip.ZipEntry;
import java.util.zip.ZipInputStream;

public class CodeSourceVerifierDetector implements Detector {
    private static final int TRUSTED_DISCOUNT = -35;
    private static final int TRUSTED_WEAK_DISCOUNT = -10;
    private static final int TRUSTED_FRAMEWORK_INFRASTRUCTURE_DISCOUNT = -50;
    private static final int PLAIN_GENERATED_JSP_DISCOUNT = -40;
    private static final int MISSING_CLASS_SCORE = 20;
    private static final int MAX_CACHED_ARCHIVES = 256;

    // Per-scan entry-name cache so fat JARs and nested Spring Boot JARs are indexed at most once.
    private final Map<String, Set<String>> archiveClassEntryCache = new HashMap<String, Set<String>>();

    public String getName() {
        return "code-source";
    }

    public void detect(DetectionContext context, DetectionResult result) {
        if (context == null || result == null) {
            return;
        }
        String location = context.getLocation();
        String className = context.getClassName();
        if (location == null || location.length() == 0 || className == null || className.length() == 0) {
            return;
        }
        if (isPlainGeneratedJsp(context, result)) {
            result.addEvidence(new Evidence(getName(), "plain-generated-jsp",
                    "Generated JSP structure without independent suspicious behavior is not treated as risk evidence",
                    PLAIN_GENERATED_JSP_DISCOUNT, "codesource.generated-jsp"));
            return;
        }
        boolean bytecodeMismatch = context.isCodeSourceBytecodeCompared()
                && !context.isCodeSourceBytecodeMatch();
        Verification verification;
        if (context.isCodeSourceBytecodeCompared() && !bytecodeMismatch && isLocalArchiveLocation(location)) {
            verification = Verification.matchedArchive(location + "!/" + className.replace('.', '/') + ".class");
        } else {
            verification = verify(location, className);
        }
        if (context.isCodeSourceBytecodeCompared()) {
            result.addEvidence(new Evidence(getName(),
                    bytecodeMismatch ? "memory-disk-bytecode-mismatch" : "memory-disk-bytecode-match",
                    bytecodeMismatch
                            ? "Captured bytecode differs semantically from the matching CodeSource class"
                            : "Captured bytecode is semantically equivalent to the matching CodeSource class",
                    0, bytecodeMismatch ? "codesource.modified" : "codesource.memory-match"));
        }
        if (verification.status == VerificationStatus.MATCHED_ARCHIVE) {
            if (isGeneratedJspClass(className)) {
                return;
            }
            int discount = (bytecodeMismatch || context.isSuppressTrustedCodeSourceDiscount()) ? 0
                    : (hasStrongRuntimeEvidence(result) ? TRUSTED_WEAK_DISCOUNT : TRUSTED_DISCOUNT);
            result.addEvidence(new Evidence(getName(), "local-class-verified",
                    "CodeSource contains matching class entry: " + verification.detail,
                    discount, "codesource.trusted"));
            if (!bytecodeMismatch && !context.isSuppressTrustedCodeSourceDiscount()
                    && isTrustedFrameworkInfrastructure(className, result, verification.detail)) {
                result.addEvidence(new Evidence(getName(), "verified-framework-infrastructure",
                        "Verified framework infrastructure class is de-prioritized: " + className,
                        TRUSTED_FRAMEWORK_INFRASTRUCTURE_DISCOUNT, "codesource.framework"));
            }
            return;
        }
        if (verification.status == VerificationStatus.MATCHED_DIRECTORY && isGeneratedJspClass(className)) {
            return;
        }
        if (verification.status == VerificationStatus.MISSING && !context.isCodeSourceBytecodeCompared()) {
            if (isTrustedGeneratedFrameworkClass(className, context.getTargetClass()) && !hasStrongRuntimeEvidence(result)) {
                return;
            }
            if (isRuntimeGeneratedClassName(className, context.getTargetClass()) && !hasRiskyRuntimeShape(result)) {
                return;
            }
            if (!hasStrongRuntimeEvidence(result) && hasVerifiedGeneratedHostClass(location, className, context.getTargetClass())) {
                return;
            }
            result.addEvidence(new Evidence(getName(), "local-class-missing",
                    "CodeSource is local but does not contain matching class entry: " + verification.detail,
                    MISSING_CLASS_SCORE, "codesource.missing"));
        }
    }

    private static boolean isPlainGeneratedJsp(DetectionContext context, DetectionResult result) {
        if (context == null || result == null || !isGeneratedJspClass(context.getClassName())) {
            return false;
        }
        String location = context.getLocation();
        if (location == null || !location.toLowerCase().startsWith("file:")) {
            return false;
        }
        String classLoaderName = context.getClassLoaderName();
        if (!isGeneratedJspClassLoader(classLoaderName)) {
            return false;
        }
        for (int i = 0; i < result.getEvidenceList().size(); i++) {
            Evidence evidence = result.getEvidenceList().get(i);
            if (evidence.getScore() > 0 && !isJspStructuralEvidence(evidence)) {
                return false;
            }
        }
        return true;
    }

    private static boolean isGeneratedJspClassLoader(String classLoaderName) {
        return classLoaderName != null && (classLoaderName.indexOf("JasperLoader") >= 0
                || "weblogic.servlet.jsp.JspClassLoader".equals(classLoaderName));
    }

    private static boolean isJspStructuralEvidence(Evidence evidence) {
        if (evidence == null) {
            return false;
        }
        String detector = evidence.getDetectorName();
        return "class-name".equals(detector)
                || "class-loader".equals(detector)
                || "interface".equals(detector)
                || "super-class".equals(detector);
    }

    private Verification verify(String location, String className) {
        SourceLocation source = parseSourceLocation(location);
        if (source == null || source.file == null || !source.file.exists()) {
            return Verification.unknown(location);
        }
        String classEntry = className.replace('.', '/') + ".class";
        if (source.file.isDirectory()) {
            File classFile = new File(source.file, classEntry.replace('/', File.separatorChar));
            if (classFile.isFile()) {
                return Verification.matchedDirectory(classFile.getAbsolutePath());
            }
            return Verification.missing(classFile.getAbsolutePath());
        }
        String lowerName = source.file.getName().toLowerCase();
        if (lowerName.endsWith(".jar") || lowerName.endsWith(".zip") || lowerName.endsWith(".war")) {
            return verifyJar(source.file, source.nestedArchiveEntry, source.entryPrefix, classEntry);
        }
        if (source.file.isFile() && source.file.getName().equals(className.substring(className.lastIndexOf('.') + 1) + ".class")) {
            return Verification.matchedDirectory(source.file.getAbsolutePath());
        }
        return Verification.unknown(source.file.getAbsolutePath());
    }

    private Verification verifyJar(File jarFile, String nestedArchiveEntry, String entryPrefix, String classEntry) {
        String entryName = normalizeEntry(entryPrefix, classEntry);
        boolean nested = nestedArchiveEntry != null && nestedArchiveEntry.length() > 0;
        String archiveKey = nested
                ? jarFile.getAbsolutePath() + "!/" + nestedArchiveEntry
                : jarFile.getAbsolutePath();
        String detail = archiveKey + "!/" + entryName;

        Set<String> cached = archiveClassEntryCache.get(archiveKey);
        if (cached != null) {
            return cached.contains(entryName)
                    ? Verification.matchedArchive(detail)
                    : Verification.missing(detail);
        }

        JarFile jar = null;
        try {
            jar = new JarFile(jarFile);
            if (nested) {
                JarEntry nestedEntry = jar.getJarEntry(nestedArchiveEntry);
                if (nestedEntry == null) {
                    return Verification.missing(detail);
                }
                Set<String> entries = readZipClassEntries(jar.getInputStream(nestedEntry));
                rememberArchiveEntries(archiveKey, entries);
                return entries.contains(entryName)
                        ? Verification.matchedArchive(detail)
                        : Verification.missing(detail);
            }
            if (archiveClassEntryCache.size() < MAX_CACHED_ARCHIVES) {
                Set<String> entries = readJarClassEntries(jar);
                rememberArchiveEntries(archiveKey, entries);
                return entries.contains(entryName)
                        ? Verification.matchedArchive(detail)
                        : Verification.missing(detail);
            }
            JarEntry entry = jar.getJarEntry(entryName);
            if (entry != null) {
                return Verification.matchedArchive(detail);
            }
            return Verification.missing(detail);
        } catch (Throwable ignored) {
            return Verification.unknown(jarFile.getAbsolutePath());
        } finally {
            if (jar != null) {
                try {
                    jar.close();
                } catch (Throwable ignored) {
                }
            }
        }
    }

    private void rememberArchiveEntries(String key, Set<String> entries) {
        if (archiveClassEntryCache.size() < MAX_CACHED_ARCHIVES) {
            archiveClassEntryCache.put(key, entries);
        }
    }

    private static Set<String> readJarClassEntries(JarFile jar) {
        Set<String> entries = new HashSet<String>();
        Enumeration<JarEntry> enumeration = jar.entries();
        while (enumeration.hasMoreElements()) {
            JarEntry entry = enumeration.nextElement();
            if (!entry.isDirectory()) {
                addClassEntry(entries, entry.getName());
            }
        }
        return entries;
    }

    private static Set<String> readZipClassEntries(InputStream input) throws Exception {
        Set<String> entries = new HashSet<String>();
        ZipInputStream zip = new ZipInputStream(input);
        try {
            ZipEntry entry;
            while ((entry = zip.getNextEntry()) != null) {
                if (!entry.isDirectory()) {
                    addClassEntry(entries, entry.getName());
                }
            }
            return entries;
        } finally {
            try {
                zip.close();
            } catch (Throwable ignored) {
            }
        }
    }

    private static void addClassEntry(Set<String> entries, String name) {
        if (name == null || !name.endsWith(".class")) {
            return;
        }
        entries.add(name);
        if (name.startsWith("META-INF/versions/")) {
            int slash = name.indexOf('/', "META-INF/versions/".length());
            if (slash > 0 && slash + 1 < name.length()) {
                entries.add(name.substring(slash + 1));
            }
        }
    }

    private static boolean isLocalArchiveLocation(String location) {
        if (location == null || location.length() == 0) {
            return false;
        }
        String lower = location.toLowerCase();
        if (lower.startsWith("jar:file:") || lower.startsWith("jar:nested:") || lower.startsWith("nested:")) {
            return true;
        }
        return lower.startsWith("file:")
                && (lower.endsWith(".jar") || lower.endsWith(".zip") || lower.endsWith(".war"));
    }

    private static SourceLocation parseSourceLocation(String location) {
        String raw = location;
        if (raw.startsWith("jar:")) {
            raw = raw.substring("jar:".length());
        }
        String nestedPart = "";
        int bang = raw.indexOf('!');
        if (bang >= 0) {
            nestedPart = raw.substring(bang + 1);
            raw = raw.substring(0, bang);
        }
        try {
            File file;
            if (raw.startsWith("nested:")) {
                file = parseNestedPath(raw.substring("nested:".length()));
                if (file == null) {
                    return null;
                }
            } else {
                URL url = new URL(raw);
                if (!"file".equalsIgnoreCase(url.getProtocol())) {
                    return null;
                }
                file = new File(url.toURI());
            }
            return buildSourceLocation(file, nestedPart);
        } catch (Throwable ignored) {
            return null;
        }
    }

    private static File parseNestedPath(String nestedPath) {
        if (nestedPath == null || nestedPath.length() == 0) {
            return null;
        }
        String path = nestedPath;
        while (path.length() > 1 && path.endsWith("/")) {
            path = path.substring(0, path.length() - 1);
        }
        try {
            URI uri = new URL("file:" + path).toURI();
            return new File(uri);
        } catch (Throwable ignored) {
            return new File(path);
        }
    }

    private static SourceLocation buildSourceLocation(File file, String suffix) {
        if (suffix == null || suffix.length() == 0) {
            return new SourceLocation(file, "", "");
        }
        String value = suffix;
        while (value.startsWith("/")) {
            value = value.substring(1);
        }
        String first = value;
        String rest = "";
        int nestedBang = value.indexOf('!');
        if (nestedBang >= 0) {
            first = value.substring(0, nestedBang);
            rest = value.substring(nestedBang + 1);
        }
        String lowerFirst = first.toLowerCase();
        if (lowerFirst.endsWith(".jar") || lowerFirst.endsWith(".zip") || lowerFirst.endsWith(".war")) {
            return new SourceLocation(file, first, parseEntryPrefix(rest));
        }
        return new SourceLocation(file, "", parseEntryPrefix(first));
    }

    private static String parseEntryPrefix(String suffix) {
        if (suffix == null || suffix.length() == 0) {
            return "";
        }
        String value = suffix;
        if (value.startsWith("/")) {
            value = value.substring(1);
        }
        int nestedBang = value.indexOf('!');
        if (nestedBang >= 0) {
            value = value.substring(0, nestedBang);
        }
        if (value.length() == 0 || value.endsWith(".jar") || value.endsWith(".zip")) {
            return "";
        }
        if (!value.endsWith("/")) {
            value += "/";
        }
        return value;
    }

    private static String normalizeEntry(String entryPrefix, String classEntry) {
        if (entryPrefix == null || entryPrefix.length() == 0) {
            return classEntry;
        }
        return entryPrefix + classEntry;
    }

    private static boolean hasStrongRuntimeEvidence(DetectionResult result) {
        Set<String> tags = result.getTags();
        return tags.contains("payload")
                || tags.contains("bcel")
                || tags.contains("defineClass")
                || tags.contains("command")
                || tags.contains("script")
                || tags.contains("tunnel")
                || tags.contains("behavior.tunnel")
                || tags.contains("behavior.proxy")
                || tags.contains("behavior.exec")
                || tags.contains("behavior.reflect")
                || tags.contains("behavior.unsafe")
                || tags.contains("agent")
                || tags.contains("agent.hook")
                || tags.contains("agent.injector")
                || tags.contains("class-name.spoof")
                || tags.contains("obfuscation")
                || tags.contains("obfuscation.indy")
                || tags.contains("tomcat.api")
                || tags.contains("tongweb.api")
                || tags.contains("weblogic.api")
                || tags.contains("jsp.api");
    }

    private static boolean isTrustedFrameworkInfrastructure(String className, DetectionResult result, String detail) {
        if (className == null || result == null) {
            return false;
        }
        if (!isTrustedInfrastructureClass(className, detail)) {
            return false;
        }
        Set<String> tags = result.getTags();
        return !tags.contains("payload")
                && !tags.contains("defineClass")
                && !tags.contains("command")
                && !tags.contains("script")
                && !tags.contains("tunnel")
                && !tags.contains("behavior.tunnel")
                && !tags.contains("behavior.proxy")
                && !tags.contains("behavior.exec")
                && !tags.contains("agent")
                && !tags.contains("agent.hook")
                && !tags.contains("agent.injector")
                && !tags.contains("transformer")
                && !tags.contains("class-name.spoof")
                && !tags.contains("obfuscation")
                && !tags.contains("obfuscation.indy")
                && !tags.contains("runtime.component.no-location")
                && !tags.contains("bcel")
                && !tags.contains("deserialize");
    }

    private static boolean isTrustedInfrastructureClass(String className, String detail) {
        if (className.startsWith("io.netty.") || className.startsWith("reactor.netty.")) {
            return true;
        }
        boolean springWeb = className.startsWith("org.springframework.web.")
                || className.startsWith("org.springframework.http.")
                || className.startsWith("org.springframework.boot.web.")
                || className.startsWith("org.springframework.boot.webflux.")
                || className.startsWith("org.springframework.boot.autoconfigure.web.")
                || className.startsWith("org.springframework.security.web.");
        if (!springWeb) {
            return false;
        }
        String normalized = detail == null ? "" : detail.replace('\\', '/').toLowerCase();
        return normalized.indexOf("/org/springframework/") >= 0
                || normalized.indexOf("/spring-web/") >= 0
                || normalized.indexOf("/spring-webflux/") >= 0
                || normalized.indexOf("spring-web-") >= 0
                || normalized.indexOf("spring-webflux-") >= 0
                || normalized.indexOf("spring-boot-") >= 0
                || normalized.indexOf("spring-security-") >= 0;
    }

    private boolean hasVerifiedGeneratedHostClass(String location, String className, Class targetClass) {
        String hostClassName = extractGeneratedHostClassName(className, targetClass);
        if (hostClassName == null || hostClassName.length() == 0) {
            return false;
        }
        Verification hostVerification = verify(location, hostClassName);
        return hostVerification.status == VerificationStatus.MATCHED_ARCHIVE
                || hostVerification.status == VerificationStatus.MATCHED_DIRECTORY;
    }

    private static String extractGeneratedHostClassName(String className, Class targetClass) {
        if (className == null) {
            return null;
        }
        int slash = className.indexOf('/');
        if (slash > 0) {
            // Genuine JVM VM-anonymous (JDK 8-14) or hidden (JDK 15+) lambda class:
            // ClassLoader.defineClass rejects '/' in binary names, so spoofed $$Lambda$1 classes never match here.
            int lambdaIdx = className.indexOf("$$Lambda");
            if (lambdaIdx > 0 && lambdaIdx < slash) {
                if (targetClass == null || ClassNameDetector.isHiddenClass(targetClass) || slash > lambdaIdx) {
                    return className.substring(0, lambdaIdx);
                }
            }
            return null;
        }
        int cglibIdx = className.indexOf("$$SpringCGLIB$$");
        if (cglibIdx > 0) {
            return className.substring(0, cglibIdx);
        }
        int enhancerIdx = className.indexOf("$$EnhancerBy");
        if (enhancerIdx > 0) {
            return className.substring(0, enhancerIdx);
        }
        return null;
    }

    private static boolean isTrustedGeneratedFrameworkClass(String className, Class targetClass) {
        if (className == null || !isRuntimeGeneratedClassName(className, targetClass)) {
            return false;
        }
        return className.startsWith("org.springframework.")
                || className.startsWith("reactor.netty.")
                || className.startsWith("io.netty.");
    }

    private static boolean hasRiskyRuntimeShape(DetectionResult result) {
        if (hasStrongRuntimeEvidence(result)) {
            return true;
        }
        Set<String> tags = result.getTags();
        return tags.contains("interface")
                || tags.contains("super-class")
                || tags.contains("transformer");
    }

    private static boolean isRuntimeGeneratedClassName(String className, Class targetClass) {
        if (className == null) {
            return false;
        }
        if (className.indexOf('/') >= 0) {
            return true;
        }
        if (className.indexOf("$$Lambda$") >= 0) {
            return targetClass != null && ClassNameDetector.isHiddenClass(targetClass);
        }
        return className.indexOf("$$EnhancerBy") >= 0
                || className.indexOf("$$FastClassBy") >= 0
                || className.indexOf("$$SpringCGLIB$$") >= 0
                || className.indexOf("$ByteBuddy$") >= 0
                || className.indexOf("$HibernateProxy$") >= 0
                || (looksLikeJdkProxy(className)
                        && (targetClass == null || java.lang.reflect.Proxy.isProxyClass(targetClass)));
    }

    private static boolean looksLikeJdkProxy(String className) {
        int index = className.lastIndexOf("$Proxy");
        if (index < 0) {
            return false;
        }
        int numberStart = index + "$Proxy".length();
        if (numberStart >= className.length()) {
            return false;
        }
        for (int i = numberStart; i < className.length(); i++) {
            char c = className.charAt(i);
            if (c < '0' || c > '9') {
                return false;
            }
        }
        return true;
    }

    private static boolean isGeneratedJspClass(String className) {
        String lower = className.toLowerCase();
        return lower.startsWith("org.apache.jsp.")
                || lower.startsWith("jsp_servlet.")
                || lower.startsWith("com.tongweb.jsp.")
                || lower.endsWith("_jsp")
                || lower.indexOf("_jsp$") >= 0;
    }

    private static final class SourceLocation {
        private final File file;
        private final String nestedArchiveEntry;
        private final String entryPrefix;

        private SourceLocation(File file, String nestedArchiveEntry, String entryPrefix) {
            this.file = file;
            this.nestedArchiveEntry = nestedArchiveEntry;
            this.entryPrefix = entryPrefix;
        }
    }

    private static final class Verification {
        private final VerificationStatus status;
        private final String detail;

        private Verification(VerificationStatus status, String detail) {
            this.status = status;
            this.detail = detail;
        }

        private static Verification matchedArchive(String detail) {
            return new Verification(VerificationStatus.MATCHED_ARCHIVE, detail);
        }

        private static Verification matchedDirectory(String detail) {
            return new Verification(VerificationStatus.MATCHED_DIRECTORY, detail);
        }

        private static Verification missing(String detail) {
            return new Verification(VerificationStatus.MISSING, detail);
        }

        private static Verification unknown(String detail) {
            return new Verification(VerificationStatus.UNKNOWN, detail);
        }
    }

    private static final class VerificationStatus {
        private static final VerificationStatus MATCHED_ARCHIVE = new VerificationStatus();
        private static final VerificationStatus MATCHED_DIRECTORY = new VerificationStatus();
        private static final VerificationStatus MISSING = new VerificationStatus();
        private static final VerificationStatus UNKNOWN = new VerificationStatus();

        private VerificationStatus() {
        }
    }
}
