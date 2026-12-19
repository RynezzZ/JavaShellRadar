package com.rynez.javashellradar.agent.common;

import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.util.Map;
import java.util.Properties;

public final class ScanStatusWriter {
    public static final String FILE_NAME = "scan-status.properties";

    private ScanStatusWriter() {
    }

    public static void write(File outputDirectory, String state, long startedAt, long finishedAt,
                             boolean partial, String message) {
        write(outputDirectory, state, startedAt, finishedAt, partial, message, null);
    }

    public static void write(File outputDirectory, String state, long startedAt, long finishedAt,
                             boolean partial, String message, Map<String, String> extraProperties) {
        if (outputDirectory == null) {
            return;
        }
        if (!outputDirectory.exists()) {
            outputDirectory.mkdirs();
        }
        File target = new File(outputDirectory, FILE_NAME);
        File temporary = new File(outputDirectory, FILE_NAME + ".tmp");
        Properties properties = new Properties();
        properties.setProperty("state", safe(state));
        properties.setProperty("startedAt", String.valueOf(startedAt));
        properties.setProperty("finishedAt", String.valueOf(finishedAt));
        properties.setProperty("partial", String.valueOf(partial));
        properties.setProperty("message", safe(message));
        if (extraProperties != null) {
            for (Map.Entry<String, String> entry : extraProperties.entrySet()) {
                if (entry.getKey() != null) {
                    properties.setProperty(entry.getKey(), safe(entry.getValue()));
                }
            }
        }

        if (!store(temporary, properties)) {
            store(target, properties);
            return;
        }
        if (target.exists() && !target.delete()) {
            store(target, properties);
            temporary.delete();
            return;
        }
        if (!temporary.renameTo(target)) {
            store(target, properties);
            temporary.delete();
        }
    }

    private static boolean store(File file, Properties properties) {
        FileOutputStream output = null;
        try {
            output = new FileOutputStream(file, false);
            properties.store(output, "JavaShellRadar scan status");
            output.flush();
            return true;
        } catch (IOException ignored) {
            return false;
        } finally {
            if (output != null) {
                try {
                    output.close();
                } catch (IOException ignored) {
                }
            }
        }
    }

    private static String safe(String value) {
        if (value == null) {
            return "";
        }
        return value.replace('\n', ' ').replace('\r', ' ');
    }
}
