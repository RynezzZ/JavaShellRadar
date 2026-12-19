package com.rynez.javashellradar.agent;

import com.rynez.javashellradar.agent.common.FindingClassification;
import com.rynez.javashellradar.agent.common.RuntimeComponentScanner;
import com.rynez.javashellradar.agent.common.WebShellProfile;
import com.rynez.javashellradar.agent.utils.PathUtils;
import com.rynez.javashellradar.agent.utils.TerminalTextEscaper;
import com.rynez.javashellradar.detector.DetectionContext;
import com.rynez.javashellradar.detector.DetectionResult;
import com.rynez.javashellradar.detector.Evidence;
import com.rynez.javashellradar.detector.score.RiskScore;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.File;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Collections;

import static org.junit.jupiter.api.Assertions.*;

class FindingClassificationAndOutputSafetyTest {

    @Test
    void modeDDiskPoisonedAgentHookMustRemainPrimaryAndUncapped() {
        DetectionContext ctx = new DetectionContext();
        ctx.setClassName("org.apache.catalina.core.ApplicationFilterChain");
        ctx.setLocation("file:/opt/tomcat/lib/catalina.jar");
        DetectionResult result = new DetectionResult(ctx);
        // Simulate Mode D: live matches poisoned disk JAR (codesource.memory-match) + disk hook detected
        result.addEvidence(new Evidence("code-source", "memory-disk-bytecode-match",
                "Captured bytecode matches on-disk class", 0, "codesource.memory-match"));
        result.addEvidence(new Evidence("agent-hook", "agent-hook-disk-tampered",
                "On-disk archive class is ALSO poisoned with an agent hook (Mode D)",
                RiskScore.HIGH, "agent.hook"));

        FindingClassification cls = FindingClassification.classify(result, Collections.<RuntimeComponentScanner.ComponentDescriptor>emptyList());
        assertEquals("disk-poisoned-agent-hook", cls.getCategory());
        assertEquals("high", cls.getFindingConfidence());
        assertEquals("high", cls.getMemoryConfidence());
        assertTrue(cls.isPrimaryFinding(), "Mode D MUST be in primary findings, never demoted to disk-backed-risk");
        assertEquals(RiskScore.HIGH, cls.getMemoryScore(), "Mode D memoryScore must NOT be capped at 20");
    }

    @Test
    void highPriorityMemoryThreatsAndSpoofedNamesStayPrimary() {
        String[] rules = {
                "jvmti-live-method-tampered",
                "obfuscation.custom-indy",
                "spoofed-lambda-class-name",
                "spoofed-proxy-class-name"
        };
        for (String rule : rules) {
            DetectionContext ctx = new DetectionContext();
            ctx.setClassName("com.example.Fake$1");
            ctx.setLocation("file:/opt/app/app.jar");
            DetectionResult result = new DetectionResult(ctx);
            result.addEvidence(new Evidence("code-source", "memory-disk-bytecode-match", "", 0, "codesource.memory-match"));
            result.addEvidence(new Evidence("test", rule, "detected", RiskScore.HIGH, "test"));
            FindingClassification cls = FindingClassification.classify(result, null);
            assertEquals("memory-threat", cls.getCategory(), "Rule " + rule + " should classify as memory-threat");
            assertTrue(cls.isPrimaryFinding(), "Rule " + rule + " must be a primary finding");
        }
    }

    @Test
    void jsonEscapeMustBeStrictlyRfc8259Compliant() {
        String hostile = "evil\u0000\u0001\u0007\b\f\n\r\t\u001b[31m\"quoted\\slash\"中文";
        String escaped = Agent.jsonEscape(hostile);

        // No raw control character (< 0x20) may remain unescaped in RFC 8259 JSON strings
        for (int i = 0; i < escaped.length(); i++) {
            char c = escaped.charAt(i);
            assertTrue(c >= 0x20, "Raw control char U+" + Integer.toHexString(c) + " leaked into JSON");
        }
        assertTrue(escaped.contains("\\u0000"));
        assertTrue(escaped.contains("\\u001b"));
        assertTrue(escaped.contains("\\b"));
        assertTrue(escaped.contains("\\f"));
        assertTrue(escaped.contains("\\n"));
        assertTrue(escaped.contains("\\r"));
        assertTrue(escaped.contains("\\t"));
        assertTrue(escaped.contains("\\\""));
        assertTrue(escaped.contains("\\\\"));
        assertTrue(escaped.contains("中文"));

        // Verify strict JSON string decoder round-trips exact original string
        String roundTripped = parseJsonStringLiteral("\"" + escaped + "\"");
        assertEquals(hostile, roundTripped);
    }

    @Test
    void terminalAndMarkdownEscapersNeutralizeAnsiAndTableBreakingChars() {
        String hostile = "com.evil.\u001b[31mRedShell\u001b[0m|`bad`\u0000\r\nnext";
        String term = TerminalTextEscaper.escape(hostile);
        assertFalse(term.contains("\u001b"));
        assertFalse(term.contains("\u0000"));
        assertFalse(term.contains("\n"));
        assertTrue(term.contains("\\u001b[31m"));
        assertTrue(term.contains("\\u0000"));

        String md = Agent.markdownEscape(hostile);
        assertFalse(md.contains("\u001b"));
        assertFalse(md.contains("\u0000"));
        assertTrue(md.contains("\\|"));
        assertTrue(md.contains("\\`bad\\`"));
        assertTrue(md.contains("<br>"));
        assertTrue(md.contains("\\u001b"));
    }

    @Test
    void decompileStatusAndUtf8PathUtilsHandleFailuresAndChinese(@TempDir Path tempDir) throws Exception {
        PathUtils.setCurrentDirectory(tempDir.toAbsolutePath().toString());
        File missing = tempDir.resolve("missing.java").toFile();
        assertEquals("failed", Agent.decompileStatus(missing));

        File empty = tempDir.resolve("empty.java").toFile();
        Files.write(empty.toPath(), new byte[0]);
        assertEquals("failed", Agent.decompileStatus(empty));

        File unknown = tempDir.resolve("unknown.java").toFile();
        PathUtils.writeTextToFile(unknown, "unknown");
        assertEquals("failed", Agent.decompileStatus(unknown));

        File failed = tempDir.resolve("failed.java").toFile();
        PathUtils.writeTextToFile(failed, "decompile failed: java.lang.IllegalStateException: boom");
        assertEquals("failed", Agent.decompileStatus(failed));

        File valid = tempDir.resolve("ValidUtf8.java").toFile();
        String chineseSource = "public class 中文测试 { String s = \"内存马检测\"; }";
        PathUtils.writeTextToFile(valid, chineseSource);
        assertEquals("success", Agent.decompileStatus(valid));
        String readBack = PathUtils.getFileContent(valid);
        assertTrue(readBack.contains("中文测试"));
        assertTrue(readBack.contains("内存马检测"));

        // Verify WebShellProfile falls back to bytecode/evidence when source file is a failed decompile
        DetectionContext ctx = new DetectionContext();
        ctx.setClassName("org.apache.catalina.core.ApplicationFilterChain");
        DetectionResult res = new DetectionResult(ctx);
        res.addEvidence(new Evidence("agent-hook", "agent-hook-disk-tampered", "Mode D", RiskScore.HIGH, "agent.hook"));
        WebShellProfile profile = WebShellProfile.analyze(null, res, failed);
        assertEquals("disk-poisoned agent-hook memory shell", profile.getPossibleType());
        assertEquals("high", profile.getConfidence());
    }

    @Test
    void identityHashIgnoresOverriddenHashCode(@TempDir Path tempDir) {
        PathUtils.setCurrentDirectory(tempDir.toAbsolutePath().toString());
        ClassLoader hostileLoader = new ClassLoader(getClass().getClassLoader()) {
            @Override
            public int hashCode() {
                throw new AssertionError("hashCode() must never be invoked; use System.identityHashCode()");
            }
        };
        String expectedHex = Integer.toHexString(System.identityHashCode(hostileLoader));
        assertEquals(expectedHex, Agent.safeIdentityHash(hostileLoader));

        // Verify raw bytes of UTF-8 write do not depend on Windows GBK platform charset
        File utf8File = tempDir.resolve("utf8-check.txt").toFile();
        PathUtils.writeTextToFile(utf8File, "中文路径测试");
        try {
            byte[] raw = Files.readAllBytes(utf8File.toPath());
            String decoded = new String(raw, StandardCharsets.UTF_8);
            assertTrue(decoded.contains("中文路径测试"));
        } catch (Exception e) {
            fail(e);
        }
    }

    private static String parseJsonStringLiteral(String json) {
        assertTrue(json.startsWith("\"") && json.endsWith("\""));
        StringBuilder out = new StringBuilder();
        for (int i = 1; i < json.length() - 1; i++) {
            char c = json.charAt(i);
            assertTrue(c >= 0x20, "Unescaped control character in JSON literal");
            if (c == '\\') {
                i++;
                char esc = json.charAt(i);
                switch (esc) {
                    case '"': out.append('"'); break;
                    case '\\': out.append('\\'); break;
                    case '/': out.append('/'); break;
                    case 'b': out.append('\b'); break;
                    case 'f': out.append('\f'); break;
                    case 'n': out.append('\n'); break;
                    case 'r': out.append('\r'); break;
                    case 't': out.append('\t'); break;
                    case 'u':
                        String hex = json.substring(i + 1, i + 5);
                        out.append((char) Integer.parseInt(hex, 16));
                        i += 4;
                        break;
                    default:
                        fail("Invalid JSON escape: \\" + esc);
                }
            } else {
                out.append(c);
            }
        }
        return out.toString();
    }
}
