package com.rynez.javashellradar.agent.common;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.Closeable;
import java.io.File;
import java.io.FileInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.net.URL;
import java.security.CodeSource;
import java.security.ProtectionDomain;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.jar.JarEntry;
import java.util.jar.JarFile;
import java.util.jar.JarInputStream;
import java.util.jar.Manifest;

/**
 * Reads the on-disk class file addressed by a class's {@link ProtectionDomain} {@link CodeSource}
 * without delegating to the target {@link ClassLoader}. Supports plain directories, JAR/WAR/ZIP
 * archives, Spring Boot 2.x {@code jar:file:...!/BOOT-INF/lib/*.jar!/}, Spring Boot 3.2+/4.x
 * {@code jar:nested:...}, Multi-Release JARs ({@code META-INF/versions/<ver>/}), and bounded LRU
 * nested-archive indexing.
 */
public class DiskClassBytecodeProvider implements Closeable {
    public enum DiskEntryPresence {
        NO_CODE_SOURCE,
        FOUND,
        MISSING,
        UNAVAILABLE
    }

    private static final int MAX_CLASS_BYTES = 20 * 1024 * 1024;
    private static final int MAX_NESTED_ARCHIVE_BYTES = 64 * 1024 * 1024;
    private static final int MAX_NESTED_INDEX_BYTES = 16 * 1024 * 1024;
    private static final int MAX_OPEN_ARCHIVES = 64;
    private static final int MAX_NESTED_INDEXES = 8;

    private final LinkedHashMap<String, JarFile> archives = new LinkedHashMap<String, JarFile>(16, 0.75f, true);
    private final LinkedHashMap<String, NestedArchiveIndex> nestedIndexes =
            new LinkedHashMap<String, NestedArchiveIndex>(8, 0.75f, true);

    public Result read(Class<?> clazz) {
        if (clazz == null || clazz.getName() == null || clazz.getName().indexOf('/') >= 0) {
            return Result.unavailable("class is null or hidden");
        }
        String location = location(clazz);
        if (location == null || location.length() == 0) {
            return Result.unavailable("CodeSource is unavailable");
        }
        String classEntry = clazz.getName().replace('.', '/') + ".class";
        try {
            return readLocation(location, classEntry);
        } catch (Throwable error) {
            return Result.unavailable(error.getClass().getSimpleName() + ": " + safe(error.getMessage()));
        }
    }

    public Result readLocation(String location, String classEntry) throws Exception {
        if (location == null || location.length() == 0 || classEntry == null || classEntry.length() == 0) {
            return Result.unavailable("location or classEntry is empty");
        }
        ParsedLocation parsed = parseLocation(location);
        if (parsed == null) {
            return Result.unavailable("unsupported CodeSource location: " + location);
        }
        File source = parsed.source;
        String suffix = parsed.suffix;
        if (source.isDirectory()) {
            File classFile = suffix.length() == 0
                    ? new File(source, classEntry.replace('/', File.separatorChar))
                    : new File(new File(source, stripBangSuffix(suffix)),
                    classEntry.replace('/', File.separatorChar));
            return readFile(classFile, classEntry);
        }
        if (!source.isFile() || !isArchive(source.getName())) {
            return Result.unavailable("CodeSource is not a class directory or archive: " + source);
        }

        String normalizedSuffix = stripBangSuffix(suffix);
        if (normalizedSuffix.length() > 0 && isArchive(normalizedSuffix)) {
            String nestedKey = source.getCanonicalPath() + "!/" + trimSlashes(normalizedSuffix);
            NestedArchiveIndex cached = nestedIndexes.get(nestedKey);
            if (cached != null) {
                return resolveFromNestedIndex(cached, source, trimSlashes(normalizedSuffix), classEntry);
            }
            JarFile outer = archive(source);
            String nestedEntryName = trimSlashes(normalizedSuffix);
            JarEntry nested = outer.getJarEntry(nestedEntryName);
            if (nested == null) {
                return Result.missing(source, nestedEntryName, source + "!/" + nestedEntryName);
            }
            byte[] nestedBytes = readLimited(outer.getInputStream(nested), MAX_NESTED_ARCHIVE_BYTES);
            return readNested(nestedBytes, source, nestedEntryName, nestedKey, classEntry);
        }

        JarFile outer = archive(source);
        String prefix = normalizedSuffix.length() == 0 ? "" : trimSlashes(normalizedSuffix) + "/";
        String[] candidates = prefix.length() == 0
                ? new String[] { classEntry, "BOOT-INF/classes/" + classEntry, "WEB-INF/classes/" + classEntry }
                : new String[] { prefix + classEntry };
        for (int i = 0; i < candidates.length; i++) {
            JarEntry entry = selectEntry(outer, candidates[i]);
            if (entry != null && !entry.isDirectory()) {
                return Result.found(readLimited(outer.getInputStream(entry), MAX_CLASS_BYTES),
                        source, entry.getName(), true, source + "!/" + entry.getName());
            }
        }
        return Result.missing(source, candidates[0], source + "!/" + candidates[0]);
    }

    public static boolean equivalent(byte[] left, byte[] right) {
        return SemanticBytecodeComparator.equivalent(left, right);
    }

    public static DiskEntryPresence checkDiskEntryPresence(Class<?> type) {
        if (type == null || type.getName() == null || type.getName().indexOf('/') >= 0) {
            return DiskEntryPresence.NO_CODE_SOURCE;
        }
        String location = location(type);
        if (location == null || location.length() == 0) {
            return DiskEntryPresence.NO_CODE_SOURCE;
        }
        String classEntry = type.getName().replace('.', '/') + ".class";
        try {
            return checkLocationPresence(location, classEntry);
        } catch (Throwable ignored) {
            return DiskEntryPresence.UNAVAILABLE;
        }
    }

    static DiskEntryPresence checkLocationPresence(String location, String classEntry) throws Exception {
        ParsedLocation parsed = parseLocation(location);
        if (parsed == null) {
            return DiskEntryPresence.UNAVAILABLE;
        }
        File source = parsed.source;
        String suffix = parsed.suffix;
        if (source.isDirectory()) {
            File classFile = suffix.length() == 0
                    ? new File(source, classEntry.replace('/', File.separatorChar))
                    : new File(new File(source, stripBangSuffix(suffix)),
                    classEntry.replace('/', File.separatorChar));
            return classFile.isFile() ? DiskEntryPresence.FOUND : DiskEntryPresence.MISSING;
        }
        if (!source.isFile() || !isArchive(source.getName())) {
            return DiskEntryPresence.UNAVAILABLE;
        }
        JarFile outer = new JarFile(source);
        try {
            String normalizedSuffix = stripBangSuffix(suffix);
            if (normalizedSuffix.length() > 0 && isArchive(normalizedSuffix)) {
                JarEntry nested = outer.getJarEntry(trimSlashes(normalizedSuffix));
                if (nested == null) {
                    return DiskEntryPresence.MISSING;
                }
                return nestedArchiveContainsClass(outer.getInputStream(nested), classEntry)
                        ? DiskEntryPresence.FOUND : DiskEntryPresence.MISSING;
            }
            String prefix = normalizedSuffix.length() == 0 ? "" : trimSlashes(normalizedSuffix) + "/";
            String[] candidates = prefix.length() == 0
                    ? new String[] { classEntry, "BOOT-INF/classes/" + classEntry, "WEB-INF/classes/" + classEntry }
                    : new String[] { prefix + classEntry };
            for (int i = 0; i < candidates.length; i++) {
                JarEntry entry = selectEntry(outer, candidates[i]);
                if (entry != null && !entry.isDirectory()) {
                    return DiskEntryPresence.FOUND;
                }
            }
            return DiskEntryPresence.MISSING;
        } finally {
            try {
                outer.close();
            } catch (Throwable ignored) {
            }
        }
    }

    private static boolean nestedArchiveContainsClass(InputStream nestedStream, String classEntry) throws IOException {
        JarInputStream input = new JarInputStream(nestedStream);
        try {
            boolean multiRelease = isMultiRelease(input.getManifest());
            int runtimeVersion = runtimeFeatureVersion();
            JarEntry entry;
            while ((entry = input.getNextJarEntry()) != null) {
                if (entry.isDirectory()) {
                    continue;
                }
                String name = entry.getName();
                if (classEntry.equals(name)) {
                    return true;
                }
                if (multiRelease && name.startsWith("META-INF/versions/")) {
                    int versionSlash = name.indexOf('/', "META-INF/versions/".length());
                    if (versionSlash < 0) {
                        continue;
                    }
                    try {
                        int version = Integer.parseInt(
                                name.substring("META-INF/versions/".length(), versionSlash));
                        if (version <= runtimeVersion && classEntry.equals(name.substring(versionSlash + 1))) {
                            return true;
                        }
                    } catch (NumberFormatException ignored) {
                    }
                }
            }
            return false;
        } finally {
            input.close();
        }
    }

    private static ParsedLocation parseLocation(String location) throws Exception {
        String raw = location.startsWith("jar:") ? location.substring(4) : location;
        if (raw.startsWith("nested:")) {
            String body = raw.substring("nested:".length());
            int sep = body.indexOf("/!");
            int sepLen = 2;
            if (sep < 0) {
                sep = body.indexOf('!');
                sepLen = 1;
            }
            String outerPath = sep < 0 ? body : body.substring(0, sep);
            String suffix = sep < 0 ? "" : body.substring(sep + sepLen);
            File file = toFileFromPath(outerPath);
            return file == null ? null : new ParsedLocation(file, suffix);
        }
        int bang = raw.indexOf("!/");
        String base = bang < 0 ? raw : raw.substring(0, bang);
        String suffix = bang < 0 ? "" : raw.substring(bang + 2);
        URL baseUrl = new URL(base);
        if (!"file".equalsIgnoreCase(baseUrl.getProtocol())) {
            return null;
        }
        return new ParsedLocation(new File(baseUrl.toURI()), suffix);
    }

    private static File toFileFromPath(String path) {
        if (path == null || path.length() == 0) {
            return null;
        }
        String normalized = path;
        while (normalized.length() > 1 && normalized.endsWith("/")) {
            normalized = normalized.substring(0, normalized.length() - 1);
        }
        try {
            URL fileUrl = new URL("file:" + normalized);
            return new File(fileUrl.toURI());
        } catch (Throwable ignored) {
            return new File(normalized);
        }
    }

    private Result readNested(byte[] archiveBytes, File outerFile, String nestedEntryName,
                              String cacheKey, String classEntry) throws IOException {
        NestedArchiveIndex cached = nestedIndexes.get(cacheKey);
        if (cached == null) {
            cached = indexNested(archiveBytes, outerFile + "!/" + nestedEntryName);
            nestedIndexes.put(cacheKey, cached);
            if (nestedIndexes.size() > MAX_NESTED_INDEXES) {
                nestedIndexes.remove(nestedIndexes.entrySet().iterator().next().getKey());
            }
        }
        return resolveFromNestedIndex(cached, outerFile, nestedEntryName, classEntry);
    }

    private static Result resolveFromNestedIndex(NestedArchiveIndex cached, File outerFile,
                                                 String nestedEntryName, String classEntry) {
        if (cached.unavailableReason != null) {
            return Result.unavailable(cached.unavailableReason);
        }
        NestedClassEntry selected = cached.classes.get(classEntry);
        String detailPrefix = outerFile + "!/" + nestedEntryName;
        if (selected == null) {
            return Result.missing(outerFile, nestedEntryName + "!/" + classEntry,
                    detailPrefix + "!/" + classEntry);
        }
        return Result.found(selected.bytecode, outerFile, nestedEntryName + "!/" + selected.actualName,
                true, detailPrefix + "!/" + selected.actualName);
    }

    private NestedArchiveIndex indexNested(byte[] archiveBytes, String detail) throws IOException {
        JarInputStream input = new JarInputStream(new ByteArrayInputStream(archiveBytes));
        try {
            boolean multiRelease = isMultiRelease(input.getManifest());
            int runtimeVersion = runtimeFeatureVersion();
            int indexedBytes = 0;
            Map<String, NestedClassEntry> classes = new HashMap<String, NestedClassEntry>();
            JarEntry entry;
            while ((entry = input.getNextJarEntry()) != null) {
                if (entry.isDirectory() || !entry.getName().endsWith(".class")) {
                    continue;
                }
                String logicalName = entry.getName();
                int version = 0;
                if (logicalName.startsWith("META-INF/versions/")) {
                    if (!multiRelease) {
                        continue;
                    }
                    int versionSlash = logicalName.indexOf('/', "META-INF/versions/".length());
                    if (versionSlash < 0) {
                        continue;
                    }
                    try {
                        version = Integer.parseInt(logicalName.substring(
                                "META-INF/versions/".length(), versionSlash));
                    } catch (NumberFormatException ignored) {
                        continue;
                    }
                    if (version > runtimeVersion) {
                        continue;
                    }
                    logicalName = logicalName.substring(versionSlash + 1);
                }
                NestedClassEntry existing = classes.get(logicalName);
                if (existing != null && existing.version >= version) {
                    continue;
                }
                byte[] bytecode = readCurrentEntryLimited(input, MAX_CLASS_BYTES);
                indexedBytes += bytecode.length;
                if (indexedBytes > MAX_NESTED_INDEX_BYTES) {
                    return NestedArchiveIndex.unavailable("nested archive index exceeds byte limit: " + detail);
                }
                classes.put(logicalName, new NestedClassEntry(version, entry.getName(), bytecode));
            }
            return NestedArchiveIndex.available(classes);
        } finally {
            input.close();
        }
    }

    private Result readFile(File file, String classEntry) throws IOException {
        if (!file.isFile()) {
            return Result.missing(file, classEntry, file.getAbsolutePath());
        }
        return Result.found(readLimited(new FileInputStream(file), MAX_CLASS_BYTES),
                file, classEntry, false, file.getAbsolutePath());
    }

    private JarFile archive(File file) throws IOException {
        String key = file.getCanonicalPath();
        JarFile existing = archives.get(key);
        if (existing != null) {
            return existing;
        }
        JarFile opened = new JarFile(file);
        archives.put(key, opened);
        if (archives.size() > MAX_OPEN_ARCHIVES) {
            Map.Entry<String, JarFile> eldest = archives.entrySet().iterator().next();
            archives.remove(eldest.getKey());
            try {
                eldest.getValue().close();
            } catch (IOException ignored) {
            }
        }
        return opened;
    }

    private static byte[] readLimited(InputStream input, int maximum) throws IOException {
        try {
            ByteArrayOutputStream output = new ByteArrayOutputStream();
            byte[] buffer = new byte[8192];
            int total = 0;
            int read;
            while ((read = input.read(buffer)) >= 0) {
                if (read == 0) {
                    continue;
                }
                total += read;
                if (total > maximum) {
                    throw new IOException("entry exceeds byte limit " + maximum);
                }
                output.write(buffer, 0, read);
            }
            return output.toByteArray();
        } finally {
            try {
                input.close();
            } catch (IOException ignored) {
            }
        }
    }

    private static byte[] readCurrentEntryLimited(InputStream input, int maximum) throws IOException {
        ByteArrayOutputStream output = new ByteArrayOutputStream();
        byte[] buffer = new byte[8192];
        int total = 0;
        int read;
        while ((read = input.read(buffer)) >= 0) {
            if (read == 0) {
                continue;
            }
            total += read;
            if (total > maximum) {
                throw new IOException("entry exceeds byte limit " + maximum);
            }
            output.write(buffer, 0, read);
        }
        return output.toByteArray();
    }

    private static JarEntry selectEntry(JarFile archive, String baseEntry) throws IOException {
        JarEntry selected = archive.getJarEntry(baseEntry);
        if (!isMultiRelease(archive.getManifest())) {
            return selected;
        }
        int runtimeVersion = runtimeFeatureVersion();
        for (int version = 9; version <= runtimeVersion; version++) {
            String versionedName = versionedEntryName(baseEntry, version);
            JarEntry candidate = archive.getJarEntry(versionedName);
            if (candidate != null && !candidate.isDirectory()) {
                selected = candidate;
            }
        }
        return selected;
    }

    private static String versionedEntryName(String baseEntry, int version) {
        String[] classRoots = new String[] { "BOOT-INF/classes/", "WEB-INF/classes/" };
        for (int i = 0; i < classRoots.length; i++) {
            if (baseEntry.startsWith(classRoots[i])) {
                return classRoots[i] + "META-INF/versions/" + version + "/"
                        + baseEntry.substring(classRoots[i].length());
            }
        }
        return "META-INF/versions/" + version + "/" + baseEntry;
    }

    private static boolean isMultiRelease(Manifest manifest) {
        if (manifest == null) {
            return false;
        }
        String value = manifest.getMainAttributes().getValue("Multi-Release");
        return value != null && "true".equalsIgnoreCase(value.trim());
    }

    static int runtimeFeatureVersion() {
        String value = System.getProperty("java.specification.version", "8");
        try {
            if (value.startsWith("1.")) {
                return Integer.parseInt(value.substring(2));
            }
            int dot = value.indexOf('.');
            return Integer.parseInt(dot < 0 ? value : value.substring(0, dot));
        } catch (Throwable ignored) {
            return 8;
        }
    }

    private static String location(Class<?> type) {
        try {
            ProtectionDomain domain = type.getProtectionDomain();
            CodeSource source = domain == null ? null : domain.getCodeSource();
            URL value = source == null ? null : source.getLocation();
            return value == null ? null : value.toString();
        } catch (Throwable ignored) {
            return null;
        }
    }

    private static String stripBangSuffix(String value) {
        String result = value == null ? "" : value;
        int next = result.indexOf("!/");
        if (next >= 0) {
            result = result.substring(0, next);
        }
        return trimSlashes(result);
    }

    private static String trimSlashes(String value) {
        String result = value == null ? "" : value.replace('\\', '/');
        while (result.startsWith("/")) {
            result = result.substring(1);
        }
        while (result.endsWith("/")) {
            result = result.substring(0, result.length() - 1);
        }
        return result;
    }

    private static boolean isArchive(String name) {
        String lower = name == null ? "" : name.toLowerCase();
        return lower.endsWith(".jar") || lower.endsWith(".zip") || lower.endsWith(".war");
    }

    private static String safe(String value) {
        return value == null ? "" : value;
    }

    public void close() {
        for (JarFile archive : archives.values()) {
            try {
                archive.close();
            } catch (Throwable ignored) {
            }
        }
        archives.clear();
        nestedIndexes.clear();
    }

    private static final class ParsedLocation {
        private final File source;
        private final String suffix;

        private ParsedLocation(File source, String suffix) {
            this.source = source;
            this.suffix = suffix;
        }
    }

    public static final class Result {
        public enum Status { FOUND, MISSING, UNAVAILABLE }

        private final Status status;
        private final byte[] bytecode;
        private final File sourceFile;
        private final String entryName;
        private final boolean archive;
        private final String detail;

        private Result(Status status, byte[] bytecode, File sourceFile, String entryName,
                       boolean archive, String detail) {
            this.status = status;
            this.bytecode = bytecode;
            this.sourceFile = sourceFile;
            this.entryName = entryName == null ? "" : entryName;
            this.archive = archive;
            this.detail = detail == null ? "" : detail;
        }

        static Result found(byte[] bytecode, File sourceFile, String entryName, boolean archive, String detail) {
            return new Result(Status.FOUND, bytecode, sourceFile, entryName, archive, detail);
        }

        static Result missing(File sourceFile, String entryName, String detail) {
            return new Result(Status.MISSING, null, sourceFile, entryName, false, detail);
        }

        static Result unavailable(String detail) {
            return new Result(Status.UNAVAILABLE, null, null, "", false, detail);
        }

        public boolean isFound() {
            return status == Status.FOUND && bytecode != null && bytecode.length > 0;
        }

        public boolean isMissing() {
            return status == Status.MISSING;
        }

        public Status getStatus() {
            return status;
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

        public String getDetail() {
            return detail;
        }

        public String getDescription() {
            if (detail.length() > 0) {
                return detail;
            }
            return (sourceFile == null ? "" : sourceFile.getAbsolutePath()) + "!/" + entryName;
        }
    }

    private static final class NestedArchiveIndex {
        private final Map<String, NestedClassEntry> classes;
        private final String unavailableReason;

        private NestedArchiveIndex(Map<String, NestedClassEntry> classes, String unavailableReason) {
            this.classes = classes;
            this.unavailableReason = unavailableReason;
        }

        static NestedArchiveIndex available(Map<String, NestedClassEntry> classes) {
            return new NestedArchiveIndex(classes, null);
        }

        static NestedArchiveIndex unavailable(String reason) {
            return new NestedArchiveIndex(new HashMap<String, NestedClassEntry>(), reason);
        }
    }

    private static final class NestedClassEntry {
        private final int version;
        private final String actualName;
        private final byte[] bytecode;

        private NestedClassEntry(int version, String actualName, byte[] bytecode) {
            this.version = version;
            this.actualName = actualName;
            this.bytecode = bytecode;
        }
    }
}
