package com.rynez.javashellradar.cli;

import com.rynez.javashellradar.cli.utils.ProcessUtils;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;

import static org.junit.jupiter.api.Assertions.*;

class CliSafetyAndOptionsTest {

    @Test
    void buildAgentArgsEncodesNoAgentWalkFlag() {
        String argsWithWalk = JavaShellRadar.buildAgentArgs(
                "[unknown]", "30", "10", "64", "50", 300000L, "priority", "true",
                false, "/tmp/out", "standard", false, "512", false);
        assertTrue(argsWithWalk.contains("|noAgentWalk=false"));

        String argsNoWalk = JavaShellRadar.buildAgentArgs(
                "[unknown]", "30", "10", "64", "50", 300000L, "priority", "true",
                false, "/tmp/out", "standard", false, "512", true);
        assertTrue(argsNoWalk.contains("|noAgentWalk=true"));
    }

    @Test
    void findJavaHomeSucceedsOnJdk8AndJdk9Plus() {
        String javaHome = ProcessUtils.findJavaHome();
        assertNotNull(javaHome);
        assertFalse(javaHome.isEmpty());
    }

    @Test
    void progressMonitorReadsUtf8AndNeutralizesAnsiInjection(@TempDir Path tempDir) throws Exception {
        File progress = tempDir.resolve("progress.log").toFile();
        String content = "[12:00:00] 扫描完成: C:\\中文目录\\result.md\n"
                + "[12:00:01] FOUND class=evil.\u001b[31mRedTerm\u0000\n";
        Files.write(progress.toPath(), content.getBytes(StandardCharsets.UTF_8));

        PrintStream originalOut = System.out;
        ByteArrayOutputStream capture = new ByteArrayOutputStream();
        try {
            System.setOut(new PrintStream(capture, true, "UTF-8"));
            long pos = JavaShellRadar.readUtf8ProgressLines(progress, 0L, false);
            assertEquals(progress.length(), pos);
        } finally {
            System.setOut(originalOut);
        }

        String printed = new String(capture.toByteArray(), StandardCharsets.UTF_8);
        assertTrue(printed.contains("扫描完成: C:\\中文目录\\result.md"), "UTF-8 Chinese characters must not be corrupted");
        assertFalse(printed.contains("\u001b"), "ANSI ESC sequence must be escaped before printing");
        assertFalse(printed.contains("\u0000"), "NUL control char must be escaped before printing");
        assertTrue(printed.contains("\\u001b[31m"));
        assertTrue(printed.contains("\\u0000"));
    }
}
