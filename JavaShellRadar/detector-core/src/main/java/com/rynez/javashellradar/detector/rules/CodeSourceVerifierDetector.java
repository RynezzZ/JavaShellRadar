package com.rynez.javashellradar.detector.rules;

import com.rynez.javashellradar.detector.DetectionContext;
import com.rynez.javashellradar.detector.DetectionResult;
import com.rynez.javashellradar.detector.Detector;
import com.rynez.javashellradar.detector.Evidence;

import java.io.File;
import java.net.URL;
import java.util.Set;
import java.util.jar.JarEntry;
import java.util.jar.JarFile;

public class CodeSourceVerifierDetector implements Detector {
    private static final int TRUSTED_DISCOUNT = -35;
    private static final int TRUSTED_WEAK_DISCOUNT = -10;
    private static final int TRUSTED_FRAMEWORK_INFRASTRUCTURE_DISCOUNT = -50;
    private static final int PLAIN_GENERATED_JSP_DISCOUNT = -40;
    private static final int MISSING_CLASS_SCORE = 20;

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
        Verification verification = verify(location, className);
        boolean matchedLocalClass = verification.status == VerificationStatus.MATCHED_ARCHIVE
                || verification.status == VerificationStatus.MATCHED_DIRECTORY;
        boolean bytecodeMismatch = matchedLocalClass && context.isCodeSourceBytecodeCompared()
                && !context.isCodeSourceBytecodeMatch();
        if (matchedLocalClass && context.isCodeSourceBytecodeCompared()) {
            if (bytecodeMismatch) {
                result.addEvidence(new Evidence(getName(), "memory-disk-bytecode-mismatch",
                        "Captured bytecode differs from the matching CodeSource class entry",
                        0, "codesource.modified"));
            } else {
                result.addEvidence(new Evidence(getName(), "memory-disk-bytecode-match",
                        "Captured bytecode is semantically equivalent to the matching CodeSource class entry",
                        0, "codesource.memory-match"));
            }
        }
        if (verification.status == VerificationStatus.MATCHED_ARCHIVE) {
            if (isGeneratedJspClass(className)) {
                return;
            }
            boolean suppressDiscount = context.isSuppressTrustedCodeSourceDiscount() && !context.isCodeSourceBytecodeMatch();
            int discount = suppressDiscount ? 0
                    : (hasStrongRuntimeEvidence(result) ? TRUSTED_WEAK_DISCOUNT : TRUSTED_DISCOUNT);
            result.addEvidence(new Evidence(getName(), "local-class-verified",
                    "CodeSource contains matching class entry: " + verification.detail,
                    discount, "codesource.trusted"));
            if (!bytecodeMismatch && !suppressDiscount
                    && isTrustedFrameworkInfrastructure(context, className, result, verification.detail)) {
                result.addEvidence(new Evidence(getName(), "verified-framework-infrastructure",
                        "Verified framework infrastructure class is de-prioritized: " + className,
                        TRUSTED_FRAMEWORK_INFRASTRUCTURE_DISCOUNT, "codesource.framework"));
            }
            return;
        }
        if (verification.status == VerificationStatus.MATCHED_DIRECTORY && isGeneratedJspClass(className)) {
            return;
        }
        if (verification.status == VerificationStatus.MISSING) {
            if (isTrustedGeneratedFrameworkClass(className) && !hasStrongRuntimeEvidence(result)) {
                return;
            }
            if (isRuntimeGeneratedClassName(className) && !hasRiskyRuntimeShape(result)) {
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

    private static Verification verify(String location, String className) {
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
        if (lowerName.endsWith(".jar") || lowerName.endsWith(".zip")) {
            return verifyJar(source.file, source.entryPrefix, classEntry);
        }
        if (source.file.isFile() && source.file.getName().equals(className.substring(className.lastIndexOf('.') + 1) + ".class")) {
            return Verification.matchedDirectory(source.file.getAbsolutePath());
        }
        return Verification.unknown(source.file.getAbsolutePath());
    }

    private static Verification verifyJar(File jarFile, String entryPrefix, String classEntry) {
        JarFile jar = null;
        try {
            jar = new JarFile(jarFile);
            String entryName = normalizeEntry(entryPrefix, classEntry);
            JarEntry entry = jar.getJarEntry(entryName);
            if (entry != null) {
                return Verification.matchedArchive(jarFile.getAbsolutePath() + "!/" + entryName);
            }
            return Verification.missing(jarFile.getAbsolutePath() + "!/" + entryName);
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

    private static SourceLocation parseSourceLocation(String location) {
        String raw = location;
        if (raw.startsWith("jar:")) {
            raw = raw.substring("jar:".length());
        }
        String entryPrefix = "";
        int bang = raw.indexOf('!');
        if (bang >= 0) {
            entryPrefix = parseEntryPrefix(raw.substring(bang + 1));
            raw = raw.substring(0, bang);
        }
        try {
            URL url = new URL(raw);
            if (!"file".equalsIgnoreCase(url.getProtocol())) {
                return null;
            }
            return new SourceLocation(new File(url.toURI()), entryPrefix);
        } catch (Throwable ignored) {
            return null;
        }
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
                || tags.contains("agent")
                || tags.contains("agent.hook")
                || tags.contains("agent.injector")
                || tags.contains("tomcat.api")
                || tags.contains("source");
    }

    private static boolean isTrustedFrameworkInfrastructure(DetectionContext context, String className,
                                                              DetectionResult result, String detail) {
        if (className == null || result == null) {
            return false;
        }
        if (!isTrustedInfrastructureClass(context, className, detail)) {
            return false;
        }
        Set<String> tags = result.getTags();
        return !tags.contains("payload")
                && !tags.contains("defineClass")
                && !tags.contains("command")
                && !tags.contains("agent")
                && !tags.contains("agent.hook")
                && !tags.contains("agent.injector")
                && !tags.contains("transformer")
                && !tags.contains("runtime.component.no-location")
                && !tags.contains("bcel")
                && !tags.contains("deserialize");
    }

    private static boolean isTrustedInfrastructureClass(DetectionContext context, String className, String detail) {
        String normalized = detail == null ? "" : detail.replace('\\', '/').toLowerCase();
        if ("org.apache.jasper.servlet.JspServlet".equals(className)) {
            return context != null && context.isCodeSourceBytecodeCompared() && context.isCodeSourceBytecodeMatch()
                    && (normalized.indexOf("tomcat-embed-jasper") >= 0
                    || normalized.indexOf("/org/apache/jasper/") >= 0);
        }
        if (className.startsWith("io.netty.") || className.startsWith("reactor.netty.")) {
            return true;
        }
        if (!className.startsWith("org.springframework.web.") && !className.startsWith("org.springframework.http.")) {
            return false;
        }
        return normalized.indexOf("/org/springframework/") >= 0
                || normalized.indexOf("/spring-web/") >= 0
                || normalized.indexOf("/spring-webflux/") >= 0
                || normalized.indexOf("spring-web-") >= 0
                || normalized.indexOf("spring-webflux-") >= 0;
    }

    private static boolean isTrustedGeneratedFrameworkClass(String className) {
        if (className == null || !isRuntimeGeneratedClassName(className)) {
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

    private static boolean isRuntimeGeneratedClassName(String className) {
        if (className == null) {
            return false;
        }
        return className.indexOf('/') >= 0
                || className.indexOf("$$Lambda$") >= 0
                || className.indexOf("$$EnhancerBy") >= 0
                || className.indexOf("$$FastClassBy") >= 0
                || className.indexOf("$$SpringCGLIB$$") >= 0
                || className.indexOf("$ByteBuddy$") >= 0
                || className.indexOf("$HibernateProxy$") >= 0
                || looksLikeJdkProxy(className);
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
        private final String entryPrefix;

        private SourceLocation(File file, String entryPrefix) {
            this.file = file;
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
