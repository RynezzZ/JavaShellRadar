package com.rynez.javashellradar.agent.jvmti;

import com.rynez.javashellkiller.arthas.agent.JvmtiNativeBridge;
import com.rynez.javashellkiller.arthas.agent.LiveConstantPool;
import com.rynez.javashellradar.agent.common.DiskClassBytecodeProvider;
import org.junit.jupiter.api.Test;

import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.util.Arrays;
import java.util.Collections;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

public class JvmtiNativeBridgeAndApmTest {
    private static final String HOST_CLASS = "org.apache.catalina.core.ApplicationFilterChain";

    @Test
    public void nativeProbeShouldLoadAndMatchOnDiskBytecodeAcrossComplexClasses() throws Exception {
        assertTrue(JvmtiNativeBridge.isBytecodeProbeAvailable(),
                "JVMTI bytecode probe status: " + JvmtiNativeBridge.getStatusDetail());
        assertTrue(JvmtiNativeBridge.isInstanceProbeAvailable());

        assertTrue(new ComplexOpcodeFixture().compute(1, 2.0d, Collections.singletonList("abc")) != 0L);
        assertNotNull(new DiskClassBytecodeProvider().toString());

        Class<?>[] targets = new Class<?>[] {
                LiveBytecodeAnalyzer.class,
                LiveConstantPool.class,
                DiskClassBytecodeProvider.class,
                ComplexOpcodeFixture.class
        };
        for (int i = 0; i < targets.length; i++) {
            Class<?> target = targets[i];
            byte[] diskBytes = readClassBytes(target);
            assertNotNull(diskBytes, "disk bytes for " + target.getName());

            LiveBytecodeAnalyzer.ProbeReport report = LiveBytecodeAnalyzer.inspect(target, diskBytes);
            assertNotNull(report, "probe report for " + target.getName());
            assertTrue(report.isDiskCompared());
            assertTrue(report.getModifiedMethods().isEmpty(),
                    "Unmodified class " + target.getName() + " should match JVMTI live bytecode 100%: "
                            + report.getModifiedMethods());
            assertFalse(report.isLiveDiffersFromDisk());
            assertFalse(report.isTampered());
            assertEquals(64, report.getLiveMethodDigest().length());
        }
    }

    @Test
    public void nativeInstanceProbeAndReadOnlyFieldAccessShouldWorkCleanly() {
        assertTrue(JvmtiNativeBridge.isInstanceProbeAvailable());
        UniqueMarkerInstance marker = new UniqueMarkerInstance("secret-payload-value");
        Object[] found = JvmtiNativeBridge.getInstancesSafe(UniqueMarkerInstance.class, 8);
        assertNotNull(found);
        boolean containsMarker = false;
        for (int i = 0; i < found.length; i++) {
            if (found[i] == marker) {
                containsMarker = true;
            }
        }
        assertTrue(containsMarker);
        assertTrue(JvmtiNativeBridge.getLastInstanceWalkMillis() >= 0L);

        Object secret = JvmtiNativeBridge.readObjectField(marker, "privateField", "Ljava/lang/String;");
        assertEquals("secret-payload-value", secret);

        Object missing = JvmtiNativeBridge.readObjectField(marker, "doesNotExist", "Ljava/lang/String;");
        assertNull(missing);
    }

    @Test
    public void benignApmRegistryAndProbeReportShouldRecognizeVerifiedApmAndRejectSpoofing() {
        assertTrue(BenignAgentRegistry.isKnownBenignPrefix("com.baidu.openrasp.Engine"));
        assertTrue(BenignAgentRegistry.isKnownBenignPrefix("com.jrasp.agent.Transformer"));
        assertTrue(BenignAgentRegistry.isKnownBenignPrefix("io.dongtai.iast.Transformer"));
        assertTrue(BenignAgentRegistry.isKnownBenignPrefix("com.alibaba.arms.Agent"));
        assertTrue(BenignAgentRegistry.isKnownBenignPrefix("org.apache.skywalking.apm.Agent"));
        assertFalse(BenignAgentRegistry.isKnownBenignPrefix("evil.agent.ShellTransformer"));

        Set<String> verifiedOtel = new LinkedHashSet<String>(Collections.singletonList("io.opentelemetry."));

        LiveBytecodeAnalyzer.ProbeReport benignReport = new LiveBytecodeAnalyzer.ProbeReport(
                HOST_CLASS, "doFilter", "digest", true, true, true, false, false,
                Collections.singletonList("doFilter()V"),
                Collections.<String>emptyList(),
                Collections.<String>emptyList(),
                Arrays.asList("io.opentelemetry.javaagent.Bridge.enter", "java.lang.System.nanoTime"));
        assertTrue(benignReport.isBenignApmOnly(verifiedOtel));
        assertFalse(benignReport.isBenignApmOnly(Collections.<String>emptySet()));

        LiveBytecodeAnalyzer.ProbeReport piggybackReport = new LiveBytecodeAnalyzer.ProbeReport(
                HOST_CLASS, "doFilter", "digest", true, true, true, false, false,
                Collections.singletonList("doFilter()V"),
                Collections.<String>emptyList(),
                Collections.<String>emptyList(),
                Arrays.asList("io.opentelemetry.javaagent.Bridge.enter", "evil.Backdoor.exec"));
        assertFalse(piggybackReport.isBenignApmOnly(verifiedOtel));

        LiveBytecodeAnalyzer.ProbeReport modeDReport = new LiveBytecodeAnalyzer.ProbeReport(
                HOST_CLASS, "doFilter", "digest", true, true, true, false, true,
                Collections.singletonList("doFilter()V"),
                Collections.<String>emptyList(),
                Collections.<String>emptyList(),
                Collections.singletonList("io.opentelemetry.javaagent.Bridge.enter"));
        assertFalse(modeDReport.isBenignApmOnly(verifiedOtel));
    }

    private static byte[] readClassBytes(Class<?> clazz) throws Exception {
        String resource = "/" + clazz.getName().replace('.', '/') + ".class";
        InputStream in = clazz.getResourceAsStream(resource);
        if (in == null) { return null; }
        try {
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            byte[] buf = new byte[4096];
            int n;
            while ((n = in.read(buf)) >= 0) {
                out.write(buf, 0, n);
            }
            return out.toByteArray();
        } finally {
            in.close();
        }
    }

    static final class UniqueMarkerInstance {
        private final String privateField;
        UniqueMarkerInstance(String value) { this.privateField = value; }
    }

    static final class ComplexOpcodeFixture {
        long compute(int x, double d, List<String> items) {
            long acc = 0x123456789ABCDEF0L;
            double f = d * 3.141592653589793d + 2.5f;
            int[][] grid = new int[2][3];
            grid[0][1] = x;
            switch (x) {
                case 0: acc += 1; break;
                case 1: acc += 2; break;
                case 2: acc += 3; break;
                default: acc += (long) f; break;
            }
            switch (x) {
                case 10: acc ^= 100L; break;
                case 1000: acc ^= 200L; break;
                case 99999: acc ^= 300L; break;
                default: break;
            }
            try {
                if (items != null) {
                    items.forEach(s -> grid[1][0] += s.length());
                }
            } catch (RuntimeException e) {
                acc -= 1L;
            }
            return acc + grid[0][1] + grid[1][0];
        }
    }
}
