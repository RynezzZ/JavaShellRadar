package com.rynez.javashellradar.cli;

import com.sun.tools.attach.VirtualMachine;
import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.api.io.TempDir;
import org.objectweb.asm.ClassWriter;
import org.objectweb.asm.Label;
import org.objectweb.asm.MethodVisitor;
import org.objectweb.asm.Opcodes;

import java.io.BufferedReader;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.InputStreamReader;
import java.io.OutputStreamWriter;
import java.io.PrintWriter;
import java.lang.instrument.ClassFileTransformer;
import java.lang.instrument.Instrumentation;
import java.lang.management.ManagementFactory;
import java.net.URL;
import java.net.URLClassLoader;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.security.ProtectionDomain;
import java.util.ArrayList;
import java.util.List;
import java.util.Properties;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.jar.Attributes;
import java.util.jar.JarEntry;
import java.util.jar.JarOutputStream;
import java.util.jar.Manifest;

import static org.junit.jupiter.api.Assertions.*;

/**
 * Real JVM Attach end-to-end verification across Clean baseline, Mode A (resident transformer + Pass-2 helper),
 * Mode B (transient removed transformer proving zero retransform side-effect / no hook revert),
 * Mode D (poisoned on-disk JAR staying primary & uncapped), and benign on-disk APM coexistence (0 FP).
 *
 * <p>Runs with ZERO {@code --add-opens} on both JDK 8 and JDK 17+.
 */
public class LiveAgentModesAttachTest {
    private static final String HOST_CLASS = "org.apache.catalina.core.ApplicationFilterChain";
    private static final String HOST_INTERNAL = HOST_CLASS.replace('.', '/');

    @Test
    @Timeout(value = 2, unit = TimeUnit.MINUTES, threadMode = Timeout.ThreadMode.SEPARATE_THREAD)
    void verifyCleanModeAModeBModeDAndBenignApmCoexistence(@TempDir Path tempDir) throws Exception {
        File agentJar = resolveAgentJar();
        Assumptions.assumeTrue(agentJar.isFile(),
                "Shaded agent.jar not built yet (run mvn package): " + agentJar.getAbsolutePath());

        Path injectorJar = buildTestInjectorAgentJar(tempDir);
        Path cleanHostJar = buildHostJar(tempDir.resolve("clean-catalina.jar"), emitCleanHostBytes());
        Path poisonedHostJar = buildHostJar(tempDir.resolve("poisoned-catalina.jar"),
                emitHookedHostBytes("evil/ModeDHelper"));
        Path apmJar = buildBenignApmJar(tempDir.resolve("fake-skywalking-apm.jar"));

        verifyScenario("CLEAN", agentJar, injectorJar, cleanHostJar, apmJar, tempDir.resolve("run-clean"));
        verifyScenario("MODE_A", agentJar, injectorJar, cleanHostJar, apmJar, tempDir.resolve("run-mode-a"));
        verifyScenario("MODE_B", agentJar, injectorJar, cleanHostJar, apmJar, tempDir.resolve("run-mode-b"));
        verifyScenario("MODE_D", agentJar, injectorJar, poisonedHostJar, apmJar, tempDir.resolve("run-mode-d"));
        verifyScenario("BENIGN_APM", agentJar, injectorJar, cleanHostJar, apmJar, tempDir.resolve("run-benign-apm"));
    }

    private void verifyScenario(String mode, File agentJar, Path injectorJar, Path hostJar, Path apmJar,
                                Path outDir) throws Exception {
        Files.createDirectories(outDir);
        String javaBin = Paths.get(System.getProperty("java.home"), "bin",
                isWindows() ? "java.exe" : "java").toString();
        String testCp = System.getProperty("java.class.path");

        List<String> cmd = new ArrayList<String>();
        cmd.add(javaBin);
        if ("MODE_A".equals(mode) || "MODE_B".equals(mode)) {
            cmd.add("-javaagent:" + injectorJar.toAbsolutePath() + "=" + mode);
        } else if ("BENIGN_APM".equals(mode)) {
            cmd.add("-javaagent:" + apmJar.toAbsolutePath() + "=" + hostJar.toAbsolutePath());
        }
        cmd.add("-cp");
        cmd.add(testCp + ("BENIGN_APM".equals(mode) ? File.pathSeparator + apmJar.toAbsolutePath() : ""));
        cmd.add(TargetJvmMain.class.getName());
        cmd.add(mode);
        cmd.add(hostJar.toAbsolutePath().toString());

        ProcessBuilder pb = new ProcessBuilder(cmd);
        pb.redirectErrorStream(true);
        System.out.println("[LiveAttachTest] Starting target JVM for mode=" + mode);
        Process target = pb.start();
        final BlockingQueue<String> lines = new LinkedBlockingQueue<String>();
        final StringBuilder fullLog = new StringBuilder();
        Thread drainer = new Thread(new Runnable() {
            @Override
            public void run() {
                try (BufferedReader reader = new BufferedReader(
                        new InputStreamReader(target.getInputStream(), StandardCharsets.UTF_8))) {
                    String l;
                    while ((l = reader.readLine()) != null) {
                        synchronized (fullLog) {
                            fullLog.append(l).append('\n');
                        }
                        lines.offer(l);
                    }
                } catch (Throwable ignored) {
                } finally {
                    lines.offer("__EOF__");
                }
            }
        }, "target-stdout-drainer-" + mode);
        drainer.setDaemon(true);
        drainer.start();
        try {
            PrintWriter writer = new PrintWriter(
                    new OutputStreamWriter(target.getOutputStream(), StandardCharsets.UTF_8), true);

            String pid = null;
            String preCall = null;
            String preCount = null;
            long readyDeadline = System.currentTimeMillis() + 15000L;
            while (System.currentTimeMillis() < readyDeadline) {
                String line = lines.poll(200L, TimeUnit.MILLISECONDS);
                if (line == null) {
                    continue;
                }
                if ("__EOF__".equals(line)) {
                    break;
                }
                if (line.startsWith("READY ")) {
                    String[] parts = line.split(" ");
                    pid = parts[1];
                    preCall = parts[2];
                    preCount = parts[3];
                    break;
                }
            }
            assertNotNull(pid, "Target JVM failed to report READY for " + mode + ":\n" + fullLog);
            System.out.println("[LiveAttachTest] mode=" + mode + " READY pid=" + pid + " preCall=" + preCall + " preCount=" + preCount);

            // Attach JavaShellRadar shaded agent.jar
            String agentArgs = JavaShellRadar.buildAgentArgs(
                    "[unknown]", "30", "10", "64", "50", 60000L, "priority", "true",
                    false, outDir.toAbsolutePath().toString(), "standard", false, "512", false);
            VirtualMachine vm = VirtualMachine.attach(pid);
            try {
                vm.loadAgent(agentJar.getAbsolutePath(), agentArgs);
            } finally {
                vm.detach();
            }
            System.out.println("[LiveAttachTest] mode=" + mode + " loadAgent returned; waiting for scan completion");

            Properties status = waitForTerminalStatus(outDir.toFile(), 45000L);
            assertEquals("completed", status.getProperty("state"),
                    "Scan failed in " + mode + ": " + status + "\nTarget log:\n" + fullLog);

            // Ask target JVM to re-check live behavior & transform count AFTER our read-only scan
            writer.println("CHECK");
            String postCall = null;
            String postCount = null;
            long postDeadline = System.currentTimeMillis() + 15000L;
            while (System.currentTimeMillis() < postDeadline) {
                String line = lines.poll(200L, TimeUnit.MILLISECONDS);
                if (line == null) {
                    continue;
                }
                if ("__EOF__".equals(line)) {
                    break;
                }
                if (line.startsWith("POST ")) {
                    String[] parts = line.split(" ");
                    postCall = parts[1];
                    postCount = parts[2];
                    break;
                }
            }
            assertNotNull(postCall, "Target JVM did not reply POST for " + mode + ":\n" + fullLog);
            writer.println("EXIT");
            System.out.println("[LiveAttachTest] mode=" + mode + " POST postCall=" + postCall + " postCount=" + postCount);

            String json = new String(Files.readAllBytes(outDir.resolve("result.json")), StandardCharsets.UTF_8);
            String md = new String(Files.readAllBytes(outDir.resolve("result.md")), StandardCharsets.UTF_8);

            // Strict RFC 8259 JSON validity check on every scenario's output
            StrictJsonValidator.validate(json);

            assertTrue(json.contains("\"protocolVersion\": 2"), mode + " missing protocolVersion=2");
            assertTrue(json.contains("\"bytecodeCaptureMethod\": \"jvmti-readonly\""),
                    mode + " should use jvmti-readonly capture:\n" + json);
            assertTrue(json.contains("\"jvmtiBytecodeReady\": true"), mode + " JVMTI probe must be active");
            assertTrue(md.contains("## Agent 与 Transformer 审计摘要"), mode + " markdown missing Agent audit section");

            if ("CLEAN".equals(mode)) {
                assertEquals("NORMAL_APP", preCall);
                assertEquals("NORMAL_APP", postCall);
                assertEquals("0", status.getProperty("primaryFindingCount"),
                        "Clean baseline must have 0 primary findings:\n" + json);
                assertEquals("0", status.getProperty("tamperedHostCount"));
                assertTrue(json.contains("\"mode\":\"CLEAN\""));
            } else if ("MODE_A".equals(mode)) {
                assertEquals("AGENT_HOOK_MODE_A", preCall);
                assertEquals("1", preCount);
                assertEquals("1", postCount,
                        "Mode A evil transformer MUST NOT be re-triggered by zero-retransform JVMTI scan!");
                assertEquals("AGENT_HOOK_MODE_A", postCall);
                assertTrue(Integer.parseInt(status.getProperty("primaryFindingCount", "0")) >= 2,
                        "Mode A should report both tampered host and Pass-2 external helper:\n" + json);
                assertTrue(json.contains(HOST_CLASS), "Mode A missing host class in JSON");
                assertTrue(json.contains("evil.ModeAHelper"), "Mode A missing Pass-2 external helper in JSON:\n" + json);
                assertTrue(json.contains("\"mode\":\"MODE_A_RESIDENT_TRANSFORMER\""), json);
                assertTrue(json.contains("\"trustCategory\":\"SUSPICIOUS_NO_DISK\""), json);
                assertTrue(json.contains("\"fullJvmInventoryAvailable\": true"), json);
            } else if ("MODE_B".equals(mode)) {
                assertEquals("AGENT_HOOK_MODE_B", preCall);
                assertEquals("AGENT_HOOK_MODE_B", postCall,
                        "CRITICAL: Mode B live hook MUST NOT be reverted by read-only scan!");
                assertTrue(Integer.parseInt(status.getProperty("primaryFindingCount", "0")) >= 2,
                        "Mode B should detect both tampered host and Pass-2 helper:\n" + json);
                assertTrue(json.contains(HOST_CLASS), json);
                assertTrue(json.contains("evil.ModeBHelper"), json);
                assertTrue(json.contains("\"mode\":\"MODE_B_OR_C_NO_RESIDENT_TRANSFORMER\""), json);
                assertTrue(json.contains("\"decompile\": \"not-applicable-jvmti-readonly\""), json);
            } else if ("MODE_D".equals(mode)) {
                assertEquals("AGENT_HOOK_MODE_D", preCall);
                assertEquals("AGENT_HOOK_MODE_D", postCall);
                assertTrue(Integer.parseInt(status.getProperty("primaryFindingCount", "0")) >= 1,
                        "Mode D must appear in primary findings:\n" + json);
                assertTrue(json.contains("\"category\": \"disk-poisoned-agent-hook\""), json);
                assertTrue(json.contains("\"primaryFinding\": true"), json);
                assertTrue(json.contains("\"mode\":\"MODE_D_DISK_POISONED\""), json);
                assertTrue(json.contains("\"diskHasAgentHook\":true"), json);
                assertTrue(md.contains("磁盘 JAR 已被投毒，不可信本地归档"), md);
            } else if ("BENIGN_APM".equals(mode)) {
                assertEquals("NORMAL_APP", preCall);
                assertEquals("NORMAL_APP", postCall);
                assertEquals("0", status.getProperty("primaryFindingCount"),
                        "Benign on-disk APM host MUST have 0 primary findings (0 FP):\n" + json);
                assertEquals("0", status.getProperty("tamperedHostCount"), json);
                assertEquals("1", status.getProperty("benignApmHostCount"), json);
                assertTrue(json.contains("\"trustCategory\":\"KNOWN_BENIGN_APM\""), json);
                assertTrue(json.contains("\"mode\":\"BENIGN_APM_INSTRUMENTED\""), json);
            }
        } finally {
            target.destroyForcibly();
            target.waitFor(5, TimeUnit.SECONDS);
        }
    }

    private static Properties waitForTerminalStatus(File outDir, long timeoutMs) throws Exception {
        long deadline = System.currentTimeMillis() + timeoutMs;
        File statusFile = new File(outDir, "scan-status.properties");
        while (System.currentTimeMillis() < deadline) {
            if (statusFile.isFile()) {
                Properties props = new Properties();
                try (FileInputStream in = new FileInputStream(statusFile)) {
                    props.load(in);
                }
                String state = props.getProperty("state", "");
                if ("completed".equals(state) || "failed".equals(state)
                        || "timed_out".equals(state) || "cancelled".equals(state)) {
                    return props;
                }
            }
            Thread.sleep(150L);
        }
        fail("Timed out waiting for scan-status.properties in " + outDir);
        return new Properties();
    }

    private static File resolveAgentJar() {
        File fromCli = new File("..", "agent/target/agent.jar");
        if (fromCli.isFile()) {
            return fromCli;
        }
        return new File("agent/target/agent.jar");
    }

    private static boolean isWindows() {
        return System.getProperty("os.name", "").toLowerCase().contains("win");
    }

    // ---- Target JVM entrypoint ----
    public static final class TargetJvmMain {
        private static URLClassLoader keepHostLoaderAlive;
        private static MemClassLoader keepMemLoaderAlive;

        public static void main(String[] args) throws Exception {
            String mode = args[0];
            String hostJarPath = args[1];

            keepMemLoaderAlive = new MemClassLoader(TargetJvmMain.class.getClassLoader());
            if ("MODE_A".equals(mode)) {
                keepMemLoaderAlive.define("evil.ModeAHelper", emitHelperBytes("evil/ModeAHelper", "AGENT_HOOK_MODE_A"));
            } else if ("MODE_B".equals(mode)) {
                keepMemLoaderAlive.define("evil.ModeBHelper", emitHelperBytes("evil/ModeBHelper", "AGENT_HOOK_MODE_B"));
            } else if ("MODE_D".equals(mode)) {
                keepMemLoaderAlive.define("evil.ModeDHelper", emitHelperBytes("evil/ModeDHelper", "AGENT_HOOK_MODE_D"));
            }

            keepHostLoaderAlive = new URLClassLoader(
                    new URL[]{new File(hostJarPath).toURI().toURL()}, keepMemLoaderAlive);
            Class<?> hostClass = Class.forName(HOST_CLASS, true, keepHostLoaderAlive);
            if ("MODE_A".equals(mode) || "MODE_B".equals(mode)) {
                TestInjectorAgent.activate(mode, hostClass, keepMemLoaderAlive);
            }

            Object host = hostClass.getDeclaredConstructor().newInstance();
            String preCall = invokeDoFilter(host);
            int preCount = TestInjectorAgent.TRANSFORM_COUNT.get();
            String pid = ManagementFactory.getRuntimeMXBean().getName().split("@")[0];
            System.out.println("READY " + pid + " " + preCall + " " + preCount);
            System.out.flush();

            BufferedReader in = new BufferedReader(new InputStreamReader(System.in, StandardCharsets.UTF_8));
            String cmd;
            while ((cmd = in.readLine()) != null) {
                if ("CHECK".equals(cmd)) {
                    String postCall = invokeDoFilter(host);
                    int postCount = TestInjectorAgent.TRANSFORM_COUNT.get();
                    System.out.println("POST " + postCall + " " + postCount);
                    System.out.flush();
                } else if ("EXIT".equals(cmd)) {
                    break;
                }
            }
        }

        private static String invokeDoFilter(Object host) throws Exception {
            String[] out = new String[]{"NORMAL_APP"};
            host.getClass().getMethod("doFilter", Object.class, Object.class).invoke(host, "/trigger", out);
            return out[0];
        }
    }

    // ---- Test Injector Premain Agent (Mode A & Mode B) ----
    public static final class TestInjectorAgent {
        public static final AtomicInteger TRANSFORM_COUNT = new AtomicInteger(0);
        private static volatile Instrumentation INST;

        public static void premain(String args, Instrumentation inst) {
            INST = inst;
        }

        public static void activate(String mode, Class<?> hostClass, MemClassLoader memLoader) throws Exception {
            final String helperInternal = "MODE_A".equals(mode) ? "evil/ModeAHelper" : "evil/ModeBHelper";
            final byte[] hookedHost = emitHookedHostBytes(helperInternal);

            byte[] transformerBytes = emitMemoryTransformerBytes(
                    "evil/MemoryOnlyTransformer", HOST_INTERNAL, hookedHost);
            Class<?> transformerClass = memLoader.define("evil.MemoryOnlyTransformer", transformerBytes);
            ClassFileTransformer transformer = (ClassFileTransformer) transformerClass
                    .getDeclaredConstructor(byte[].class, AtomicInteger.class)
                    .newInstance(hookedHost, TRANSFORM_COUNT);

            INST.addTransformer(transformer, true);
            INST.retransformClasses(hostClass);
            if ("MODE_B".equals(mode)) {
                INST.removeTransformer(transformer);
            }
        }
    }

    private static final class MemClassLoader extends ClassLoader {
        MemClassLoader(ClassLoader parent) {
            super(parent);
        }

        Class<?> define(String name, byte[] bytes) {
            return defineClass(name, bytes, 0, bytes.length);
        }
    }

    // ---- Bytecode emitters ----
    static byte[] emitCleanHostBytes() {
        ClassWriter cw = new ClassWriter(ClassWriter.COMPUTE_FRAMES);
        cw.visit(Opcodes.V1_8, Opcodes.ACC_PUBLIC, HOST_INTERNAL, null, "java/lang/Object", null);
        emitDefaultCtor(cw);
        MethodVisitor mv = cw.visitMethod(Opcodes.ACC_PUBLIC, "doFilter",
                "(Ljava/lang/Object;Ljava/lang/Object;)V", null, null);
        mv.visitCode();
        mv.visitVarInsn(Opcodes.ALOAD, 2);
        mv.visitTypeInsn(Opcodes.CHECKCAST, "[Ljava/lang/String;");
        mv.visitInsn(Opcodes.ICONST_0);
        mv.visitLdcInsn("NORMAL_APP");
        mv.visitInsn(Opcodes.AASTORE);
        mv.visitInsn(Opcodes.RETURN);
        mv.visitMaxs(3, 3);
        mv.visitEnd();
        cw.visitEnd();
        return cw.toByteArray();
    }

    static byte[] emitHookedHostBytes(String helperInternal) {
        ClassWriter cw = new ClassWriter(ClassWriter.COMPUTE_FRAMES);
        cw.visit(Opcodes.V1_8, Opcodes.ACC_PUBLIC, HOST_INTERNAL, null, "java/lang/Object", null);
        emitDefaultCtor(cw);
        MethodVisitor mv = cw.visitMethod(Opcodes.ACC_PUBLIC, "doFilter",
                "(Ljava/lang/Object;Ljava/lang/Object;)V", null, null);
        mv.visitCode();
        Label normal = new Label();
        mv.visitTypeInsn(Opcodes.NEW, helperInternal);
        mv.visitInsn(Opcodes.DUP);
        mv.visitMethodInsn(Opcodes.INVOKESPECIAL, helperInternal, "<init>", "()V", false);
        mv.visitInsn(Opcodes.ICONST_2);
        mv.visitTypeInsn(Opcodes.ANEWARRAY, "java/lang/Object");
        mv.visitInsn(Opcodes.DUP);
        mv.visitInsn(Opcodes.ICONST_0);
        mv.visitVarInsn(Opcodes.ALOAD, 1);
        mv.visitInsn(Opcodes.AASTORE);
        mv.visitInsn(Opcodes.DUP);
        mv.visitInsn(Opcodes.ICONST_1);
        mv.visitVarInsn(Opcodes.ALOAD, 2);
        mv.visitInsn(Opcodes.AASTORE);
        mv.visitMethodInsn(Opcodes.INVOKEVIRTUAL, "java/lang/Object", "equals", "(Ljava/lang/Object;)Z", false);
        mv.visitJumpInsn(Opcodes.IFEQ, normal);
        mv.visitInsn(Opcodes.RETURN);
        mv.visitLabel(normal);
        mv.visitVarInsn(Opcodes.ALOAD, 2);
        mv.visitTypeInsn(Opcodes.CHECKCAST, "[Ljava/lang/String;");
        mv.visitInsn(Opcodes.ICONST_0);
        mv.visitLdcInsn("NORMAL_APP");
        mv.visitInsn(Opcodes.AASTORE);
        mv.visitInsn(Opcodes.RETURN);
        mv.visitMaxs(5, 3);
        mv.visitEnd();
        cw.visitEnd();
        return cw.toByteArray();
    }

    static byte[] emitApmInstrumentedHostBytes() {
        ClassWriter cw = new ClassWriter(ClassWriter.COMPUTE_FRAMES);
        cw.visit(Opcodes.V1_8, Opcodes.ACC_PUBLIC, HOST_INTERNAL, null, "java/lang/Object", null);
        emitDefaultCtor(cw);
        MethodVisitor mv = cw.visitMethod(Opcodes.ACC_PUBLIC, "doFilter",
                "(Ljava/lang/Object;Ljava/lang/Object;)V", null, null);
        mv.visitCode();
        mv.visitMethodInsn(Opcodes.INVOKESTATIC, "org/apache/skywalking/apm/TestTracer", "trace", "()V", false);
        mv.visitVarInsn(Opcodes.ALOAD, 2);
        mv.visitTypeInsn(Opcodes.CHECKCAST, "[Ljava/lang/String;");
        mv.visitInsn(Opcodes.ICONST_0);
        mv.visitLdcInsn("NORMAL_APP");
        mv.visitInsn(Opcodes.AASTORE);
        mv.visitInsn(Opcodes.RETURN);
        mv.visitMaxs(3, 3);
        mv.visitEnd();
        cw.visitEnd();
        return cw.toByteArray();
    }

    static byte[] emitHelperBytes(String internalName, String marker) {
        ClassWriter cw = new ClassWriter(ClassWriter.COMPUTE_FRAMES);
        cw.visit(Opcodes.V1_8, Opcodes.ACC_PUBLIC, internalName, null, "java/lang/Object", null);
        emitDefaultCtor(cw);
        // equals(Object arg): sets ((String[])((Object[])arg)[1])[0] = marker; returns true
        MethodVisitor mv = cw.visitMethod(Opcodes.ACC_PUBLIC, "equals", "(Ljava/lang/Object;)Z", null, null);
        mv.visitCode();
        mv.visitVarInsn(Opcodes.ALOAD, 1);
        mv.visitTypeInsn(Opcodes.CHECKCAST, "[Ljava/lang/Object;");
        mv.visitInsn(Opcodes.ICONST_1);
        mv.visitInsn(Opcodes.AALOAD);
        mv.visitTypeInsn(Opcodes.CHECKCAST, "[Ljava/lang/String;");
        mv.visitInsn(Opcodes.ICONST_0);
        mv.visitLdcInsn(marker);
        mv.visitInsn(Opcodes.AASTORE);
        mv.visitInsn(Opcodes.ICONST_1);
        mv.visitInsn(Opcodes.IRETURN);
        mv.visitMaxs(4, 2);
        mv.visitEnd();

        // Add unreachable high-risk method so Pass-2 bytecode detection scores this POJO helper >= HIGH
        MethodVisitor exec = cw.visitMethod(Opcodes.ACC_PRIVATE, "runCmd", "(Ljava/lang/String;)V", null, new String[]{"java/lang/Exception"});
        exec.visitCode();
        exec.visitMethodInsn(Opcodes.INVOKESTATIC, "java/lang/Runtime", "getRuntime", "()Ljava/lang/Runtime;", false);
        exec.visitVarInsn(Opcodes.ALOAD, 1);
        exec.visitMethodInsn(Opcodes.INVOKEVIRTUAL, "java/lang/Runtime", "exec", "(Ljava/lang/String;)Ljava/lang/Process;", false);
        exec.visitInsn(Opcodes.POP);
        exec.visitInsn(Opcodes.RETURN);
        exec.visitMaxs(2, 2);
        exec.visitEnd();
        cw.visitEnd();
        return cw.toByteArray();
    }

    static byte[] emitMemoryTransformerBytes(String internalName, String targetInternal, byte[] replacement) {
        // Class with constructor(byte[], AtomicInteger) implementing ClassFileTransformer
        ClassWriter cw = new ClassWriter(ClassWriter.COMPUTE_FRAMES);
        cw.visit(Opcodes.V1_8, Opcodes.ACC_PUBLIC, internalName, null, "java/lang/Object",
                new String[]{"java/lang/instrument/ClassFileTransformer"});
        cw.visitField(Opcodes.ACC_PRIVATE | Opcodes.ACC_FINAL, "bytes", "[B", null, null).visitEnd();
        cw.visitField(Opcodes.ACC_PRIVATE | Opcodes.ACC_FINAL, "counter",
                "Ljava/util/concurrent/atomic/AtomicInteger;", null, null).visitEnd();

        MethodVisitor init = cw.visitMethod(Opcodes.ACC_PUBLIC, "<init>",
                "([BLjava/util/concurrent/atomic/AtomicInteger;)V", null, null);
        init.visitCode();
        init.visitVarInsn(Opcodes.ALOAD, 0);
        init.visitMethodInsn(Opcodes.INVOKESPECIAL, "java/lang/Object", "<init>", "()V", false);
        init.visitVarInsn(Opcodes.ALOAD, 0);
        init.visitVarInsn(Opcodes.ALOAD, 1);
        init.visitFieldInsn(Opcodes.PUTFIELD, internalName, "bytes", "[B");
        init.visitVarInsn(Opcodes.ALOAD, 0);
        init.visitVarInsn(Opcodes.ALOAD, 2);
        init.visitFieldInsn(Opcodes.PUTFIELD, internalName, "counter", "Ljava/util/concurrent/atomic/AtomicInteger;");
        init.visitInsn(Opcodes.RETURN);
        init.visitMaxs(2, 3);
        init.visitEnd();

        MethodVisitor tf = cw.visitMethod(Opcodes.ACC_PUBLIC, "transform",
                "(Ljava/lang/ClassLoader;Ljava/lang/String;Ljava/lang/Class;Ljava/security/ProtectionDomain;[B)[B",
                null, null);
        tf.visitCode();
        Label skip = new Label();
        tf.visitLdcInsn(targetInternal);
        tf.visitVarInsn(Opcodes.ALOAD, 2);
        tf.visitMethodInsn(Opcodes.INVOKEVIRTUAL, "java/lang/String", "equals", "(Ljava/lang/Object;)Z", false);
        tf.visitJumpInsn(Opcodes.IFEQ, skip);
        tf.visitVarInsn(Opcodes.ALOAD, 0);
        tf.visitFieldInsn(Opcodes.GETFIELD, internalName, "counter", "Ljava/util/concurrent/atomic/AtomicInteger;");
        tf.visitMethodInsn(Opcodes.INVOKEVIRTUAL, "java/util/concurrent/atomic/AtomicInteger", "incrementAndGet", "()I", false);
        tf.visitInsn(Opcodes.POP);
        tf.visitVarInsn(Opcodes.ALOAD, 0);
        tf.visitFieldInsn(Opcodes.GETFIELD, internalName, "bytes", "[B");
        tf.visitInsn(Opcodes.ARETURN);
        tf.visitLabel(skip);
        tf.visitInsn(Opcodes.ACONST_NULL);
        tf.visitInsn(Opcodes.ARETURN);
        tf.visitMaxs(2, 6);
        tf.visitEnd();
        cw.visitEnd();
        return cw.toByteArray();
    }

    private static void emitDefaultCtor(ClassWriter cw) {
        MethodVisitor ctor = cw.visitMethod(Opcodes.ACC_PUBLIC, "<init>", "()V", null, null);
        ctor.visitCode();
        ctor.visitVarInsn(Opcodes.ALOAD, 0);
        ctor.visitMethodInsn(Opcodes.INVOKESPECIAL, "java/lang/Object", "<init>", "()V", false);
        ctor.visitInsn(Opcodes.RETURN);
        ctor.visitMaxs(1, 1);
        ctor.visitEnd();
    }

    private static Path buildHostJar(Path jarPath, byte[] hostClassBytes) throws Exception {
        try (JarOutputStream jos = new JarOutputStream(new FileOutputStream(jarPath.toFile()))) {
            jos.putNextEntry(new JarEntry(HOST_INTERNAL + ".class"));
            jos.write(hostClassBytes);
            jos.closeEntry();
        }
        return jarPath;
    }

    private static Path buildTestInjectorAgentJar(Path dir) throws Exception {
        Path jar = dir.resolve("test-injector-agent.jar");
        Manifest mf = new Manifest();
        mf.getMainAttributes().put(Attributes.Name.MANIFEST_VERSION, "1.0");
        mf.getMainAttributes().putValue("Premain-Class", TestInjectorAgent.class.getName());
        mf.getMainAttributes().putValue("Can-Retransform-Classes", "true");
        mf.getMainAttributes().putValue("Can-Redefine-Classes", "true");
        try (JarOutputStream jos = new JarOutputStream(new FileOutputStream(jar.toFile()), mf)) {
            // Class is loaded from test classpath; empty agent jar with manifest suffices
        }
        return jar;
    }

    private static Path buildBenignApmJar(Path jarPath) throws Exception {
        byte[] tracerBytes = emitBenignTracerBytes();
        byte[] apmTransformerBytes = emitBenignApmTransformerBytes(emitApmInstrumentedHostBytes());
        byte[] apmPremainBytes = emitBenignApmPremainBytes();

        Manifest mf = new Manifest();
        mf.getMainAttributes().put(Attributes.Name.MANIFEST_VERSION, "1.0");
        mf.getMainAttributes().putValue("Premain-Class", "org.apache.skywalking.apm.TestApmAgent");
        mf.getMainAttributes().putValue("Can-Retransform-Classes", "true");
        try (JarOutputStream jos = new JarOutputStream(new FileOutputStream(jarPath.toFile()), mf)) {
            jos.putNextEntry(new JarEntry("org/apache/skywalking/apm/TestTracer.class"));
            jos.write(tracerBytes);
            jos.closeEntry();
            jos.putNextEntry(new JarEntry("org/apache/skywalking/apm/TestApmTransformer.class"));
            jos.write(apmTransformerBytes);
            jos.closeEntry();
            jos.putNextEntry(new JarEntry("org/apache/skywalking/apm/TestApmAgent.class"));
            jos.write(apmPremainBytes);
            jos.closeEntry();
            jos.putNextEntry(new JarEntry("org/apache/skywalking/apm/instrumented-host.bin"));
            jos.write(emitApmInstrumentedHostBytes());
            jos.closeEntry();
        }
        return jarPath;
    }

    private static byte[] emitBenignTracerBytes() {
        ClassWriter cw = new ClassWriter(ClassWriter.COMPUTE_FRAMES);
        cw.visit(Opcodes.V1_8, Opcodes.ACC_PUBLIC, "org/apache/skywalking/apm/TestTracer", null, "java/lang/Object", null);
        emitDefaultCtor(cw);
        MethodVisitor mv = cw.visitMethod(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC, "trace", "()V", null, null);
        mv.visitCode();
        mv.visitInsn(Opcodes.RETURN);
        mv.visitMaxs(0, 0);
        mv.visitEnd();
        cw.visitEnd();
        return cw.toByteArray();
    }

    private static byte[] emitBenignApmTransformerBytes(byte[] replacement) {
        ClassWriter cw = new ClassWriter(ClassWriter.COMPUTE_FRAMES);
        cw.visit(Opcodes.V1_8, Opcodes.ACC_PUBLIC, "org/apache/skywalking/apm/TestApmTransformer",
                null, "java/lang/Object", new String[]{"java/lang/instrument/ClassFileTransformer"});
        cw.visitField(Opcodes.ACC_PRIVATE | Opcodes.ACC_FINAL, "bytes", "[B", null, null).visitEnd();

        MethodVisitor init = cw.visitMethod(Opcodes.ACC_PUBLIC, "<init>", "([B)V", null, null);
        init.visitCode();
        init.visitVarInsn(Opcodes.ALOAD, 0);
        init.visitMethodInsn(Opcodes.INVOKESPECIAL, "java/lang/Object", "<init>", "()V", false);
        init.visitVarInsn(Opcodes.ALOAD, 0);
        init.visitVarInsn(Opcodes.ALOAD, 1);
        init.visitFieldInsn(Opcodes.PUTFIELD, "org/apache/skywalking/apm/TestApmTransformer", "bytes", "[B");
        init.visitInsn(Opcodes.RETURN);
        init.visitMaxs(2, 2);
        init.visitEnd();

        MethodVisitor tf = cw.visitMethod(Opcodes.ACC_PUBLIC, "transform",
                "(Ljava/lang/ClassLoader;Ljava/lang/String;Ljava/lang/Class;Ljava/security/ProtectionDomain;[B)[B",
                null, null);
        tf.visitCode();
        Label skip = new Label();
        tf.visitLdcInsn(HOST_INTERNAL);
        tf.visitVarInsn(Opcodes.ALOAD, 2);
        tf.visitMethodInsn(Opcodes.INVOKEVIRTUAL, "java/lang/String", "equals", "(Ljava/lang/Object;)Z", false);
        tf.visitJumpInsn(Opcodes.IFEQ, skip);
        tf.visitVarInsn(Opcodes.ALOAD, 0);
        tf.visitFieldInsn(Opcodes.GETFIELD, "org/apache/skywalking/apm/TestApmTransformer", "bytes", "[B");
        tf.visitInsn(Opcodes.ARETURN);
        tf.visitLabel(skip);
        tf.visitInsn(Opcodes.ACONST_NULL);
        tf.visitInsn(Opcodes.ARETURN);
        tf.visitMaxs(2, 6);
        tf.visitEnd();
        cw.visitEnd();
        return cw.toByteArray();
    }

    private static byte[] emitBenignApmPremainBytes() {
        // Loads instrumented-host.bin from its own JAR, creates TestApmTransformer, registers with inst,
        // and saves inst in TestApmAgentHolder.INST via reflection-free field set? Simpler: store inst in
        // a public static field on TestApmAgent itself!
        ClassWriter cw = new ClassWriter(ClassWriter.COMPUTE_FRAMES);
        cw.visit(Opcodes.V1_8, Opcodes.ACC_PUBLIC, "org/apache/skywalking/apm/TestApmAgent",
                null, "java/lang/Object", null);
        cw.visitField(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC, "INST",
                "Ljava/lang/instrument/Instrumentation;", null, null).visitEnd();
        emitDefaultCtor(cw);

        MethodVisitor pm = cw.visitMethod(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC, "premain",
                "(Ljava/lang/String;Ljava/lang/instrument/Instrumentation;)V", null, new String[]{"java/lang/Exception"});
        pm.visitCode();
        pm.visitVarInsn(Opcodes.ALOAD, 1);
        pm.visitFieldInsn(Opcodes.PUTSTATIC, "org/apache/skywalking/apm/TestApmAgent",
                "INST", "Ljava/lang/instrument/Instrumentation;");
        // InputStream in = TestApmAgent.class.getResourceAsStream("/org/apache/skywalking/apm/instrumented-host.bin");
        pm.visitLdcInsn(org.objectweb.asm.Type.getObjectType("org/apache/skywalking/apm/TestApmAgent"));
        pm.visitLdcInsn("/org/apache/skywalking/apm/instrumented-host.bin");
        pm.visitMethodInsn(Opcodes.INVOKEVIRTUAL, "java/lang/Class", "getResourceAsStream",
                "(Ljava/lang/String;)Ljava/io/InputStream;", false);
        pm.visitVarInsn(Opcodes.ASTORE, 2);
        pm.visitTypeInsn(Opcodes.NEW, "java/io/ByteArrayOutputStream");
        pm.visitInsn(Opcodes.DUP);
        pm.visitMethodInsn(Opcodes.INVOKESPECIAL, "java/io/ByteArrayOutputStream", "<init>", "()V", false);
        pm.visitVarInsn(Opcodes.ASTORE, 3);
        Label loop = new Label();
        Label done = new Label();
        pm.visitLabel(loop);
        pm.visitVarInsn(Opcodes.ALOAD, 2);
        pm.visitMethodInsn(Opcodes.INVOKEVIRTUAL, "java/io/InputStream", "read", "()I", false);
        pm.visitInsn(Opcodes.DUP);
        pm.visitVarInsn(Opcodes.ISTORE, 4);
        pm.visitJumpInsn(Opcodes.IFLT, done);
        pm.visitVarInsn(Opcodes.ALOAD, 3);
        pm.visitVarInsn(Opcodes.ILOAD, 4);
        pm.visitMethodInsn(Opcodes.INVOKEVIRTUAL, "java/io/ByteArrayOutputStream", "write", "(I)V", false);
        pm.visitJumpInsn(Opcodes.GOTO, loop);
        pm.visitLabel(done);
        pm.visitVarInsn(Opcodes.ALOAD, 2);
        pm.visitMethodInsn(Opcodes.INVOKEVIRTUAL, "java/io/InputStream", "close", "()V", false);

        // inst.addTransformer(new TestApmTransformer(baos.toByteArray()), true);
        pm.visitVarInsn(Opcodes.ALOAD, 1);
        pm.visitTypeInsn(Opcodes.NEW, "org/apache/skywalking/apm/TestApmTransformer");
        pm.visitInsn(Opcodes.DUP);
        pm.visitVarInsn(Opcodes.ALOAD, 3);
        pm.visitMethodInsn(Opcodes.INVOKEVIRTUAL, "java/io/ByteArrayOutputStream", "toByteArray", "()[B", false);
        pm.visitMethodInsn(Opcodes.INVOKESPECIAL, "org/apache/skywalking/apm/TestApmTransformer", "<init>", "([B)V", false);
        pm.visitInsn(Opcodes.ICONST_1);
        pm.visitMethodInsn(Opcodes.INVOKEINTERFACE, "java/lang/instrument/Instrumentation",
                "addTransformer", "(Ljava/lang/instrument/ClassFileTransformer;Z)V", true);
        pm.visitInsn(Opcodes.RETURN);
        pm.visitMaxs(4, 5);
        pm.visitEnd();
        cw.visitEnd();
        return cw.toByteArray();
    }

    /** Minimal strict RFC 8259 JSON syntax validator (rejects trailing commas, unescaped control chars, etc.). */
    static final class StrictJsonValidator {
        private final String s;
        private int pos;

        private StrictJsonValidator(String s) {
            this.s = s;
        }

        static void validate(String json) {
            StrictJsonValidator v = new StrictJsonValidator(json);
            v.skipWs();
            v.parseValue();
            v.skipWs();
            assertEquals(v.s.length(), v.pos, "Trailing garbage in JSON at pos " + v.pos);
        }

        private void parseValue() {
            skipWs();
            assertTrue(pos < s.length(), "Unexpected EOF in JSON");
            char c = s.charAt(pos);
            if (c == '{') { parseObject(); }
            else if (c == '[') { parseArray(); }
            else if (c == '"') { parseString(); }
            else if (c == 't') { expectLiteral("true"); }
            else if (c == 'f') { expectLiteral("false"); }
            else if (c == 'n') { expectLiteral("null"); }
            else if (c == '-' || (c >= '0' && c <= '9')) { parseNumber(); }
            else { fail("Unexpected JSON char '" + c + "' at pos " + pos); }
        }

        private void parseObject() {
            pos++; // '{'
            skipWs();
            if (pos < s.length() && s.charAt(pos) == '}') { pos++; return; }
            while (true) {
                skipWs();
                assertTrue(pos < s.length() && s.charAt(pos) == '"', "Expected object key at pos " + pos);
                parseString();
                skipWs();
                assertTrue(pos < s.length() && s.charAt(pos) == ':', "Expected ':' at pos " + pos);
                pos++;
                parseValue();
                skipWs();
                assertTrue(pos < s.length(), "Unterminated object");
                char c = s.charAt(pos++);
                if (c == '}') { return; }
                assertEquals(',', c, "Expected ',' or '}' at pos " + (pos - 1));
            }
        }

        private void parseArray() {
            pos++; // '['
            skipWs();
            if (pos < s.length() && s.charAt(pos) == ']') { pos++; return; }
            while (true) {
                parseValue();
                skipWs();
                assertTrue(pos < s.length(), "Unterminated array");
                char c = s.charAt(pos++);
                if (c == ']') { return; }
                assertEquals(',', c, "Expected ',' or ']' at pos " + (pos - 1));
            }
        }

        private void parseString() {
            pos++; // '"'
            while (pos < s.length()) {
                char c = s.charAt(pos++);
                assertTrue(c >= 0x20, "Illegal unescaped control char U+" + Integer.toHexString(c) + " at pos " + (pos - 1));
                if (c == '"') { return; }
                if (c == '\\') {
                    assertTrue(pos < s.length(), "Unterminated escape");
                    char esc = s.charAt(pos++);
                    if (esc == 'u') {
                        assertTrue(pos + 4 <= s.length(), "Short unicode escape");
                        for (int i = 0; i < 4; i++) {
                            char h = s.charAt(pos++);
                            assertTrue((h >= '0' && h <= '9') || (h >= 'a' && h <= 'f') || (h >= 'A' && h <= 'F'),
                                    "Invalid hex digit in \\u escape");
                        }
                    } else {
                        assertTrue(esc == '"' || esc == '\\' || esc == '/' || esc == 'b'
                                || esc == 'f' || esc == 'n' || esc == 'r' || esc == 't',
                                "Invalid escape \\" + esc);
                    }
                }
            }
            fail("Unterminated JSON string");
        }

        private void parseNumber() {
            if (s.charAt(pos) == '-') { pos++; }
            assertTrue(pos < s.length() && Character.isDigit(s.charAt(pos)), "Invalid number at pos " + pos);
            while (pos < s.length() && Character.isDigit(s.charAt(pos))) { pos++; }
            if (pos < s.length() && s.charAt(pos) == '.') {
                pos++;
                assertTrue(pos < s.length() && Character.isDigit(s.charAt(pos)), "Invalid fraction");
                while (pos < s.length() && Character.isDigit(s.charAt(pos))) { pos++; }
            }
        }

        private void expectLiteral(String lit) {
            assertTrue(s.startsWith(lit, pos), "Expected " + lit + " at pos " + pos);
            pos += lit.length();
        }

        private void skipWs() {
            while (pos < s.length()) {
                char c = s.charAt(pos);
                if (c == ' ' || c == '\t' || c == '\n' || c == '\r') { pos++; }
                else { break; }
            }
        }
    }
}
