package com.rynez.javashellradar.agent.jvmti;

import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Registry of well-known legitimate APM, RASP, coverage, and diagnostic agent package prefixes
 * and load-time schema-extension markers.
 *
 * <p>Package prefixes are NEVER trusted on their own: callers must also verify that the
 * registered {@code ClassFileTransformer} has a valid on-disk {@code CodeSource} entry
 * ({@code DiskEntryPresence.FOUND}) before treating any bytecode diff as benign APM/RASP activity.
 */
public final class BenignAgentRegistry {
    private static final String[] KNOWN_BENIGN_APM_RASP_PREFIXES = {
            // International APM / tracing / coverage / dev tools
            "org.apache.skywalking.",
            "com.navercorp.pinpoint.",
            "io.opentelemetry.",
            "org.jacoco.",
            "com.datadog.",
            "datadog.",
            "co.elastic.apm.",
            "com.newrelic.",
            "com.dynatrace.",
            "com.appdynamics.",
            "com.instana.",
            "org.springframework.instrument.",
            "com.intellij.rt.",
            "org.jetbrains.",
            "net.bytebuddy.agent.",
            "org.mockito.",
            // Domestic APM / RASP / IAST / diagnostic agents
            "com.baidu.openrasp.",
            "com.jrasp.",
            "io.dongtai.",
            "com.alibaba.arms.",
            "com.taobao.eagleeye.",
            "com.tingyun.",
            "com.oneapm.",
            "com.chaitin.rasp.",
            "com.alibaba.jvm.sandbox.",
            "com.taobao.arthas.",
            "com.alibaba.arthas.",
            "com.alibaba.bytekit."
    };

    private static final String[] SAFE_JDK_UTILITY_PREFIXES = {
            "java.lang.Object.",
            "java.lang.String.",
            "java.lang.StringBuilder.",
            "java.lang.StringBuffer.",
            "java.lang.CharSequence.",
            "java.lang.Boolean.",
            "java.lang.Integer.",
            "java.lang.Long.",
            "java.lang.Double.",
            "java.lang.Float.",
            "java.lang.Number.",
            "java.lang.Throwable.",
            "java.lang.Exception.",
            "java.lang.RuntimeException.",
            "java.lang.Error.",
            "java.lang.Thread.currentThread",
            "java.lang.ThreadLocal.",
            "java.lang.System.nanoTime",
            "java.lang.System.currentTimeMillis",
            "java.lang.System.identityHashCode",
            "java.util.Objects.",
            "java.util.Map.",
            "java.util.HashMap.",
            "java.util.List.",
            "java.util.ArrayList.",
            "java.util.Collections.",
            "java.util.Optional.",
            "java.util.concurrent.atomic.",
            "javax.servlet.",
            "jakarta.servlet."
    };

    private static final Map<String, String> SCHEMA_EXTENSION_MARKERS;
    static {
        Map<String, String> m = new LinkedHashMap<String, String>();
        m.put("_$EnhancedClassField_ws", "Apache SkyWalking");
        m.put("getSkyWalkingDynamicField", "Apache SkyWalking");
        m.put("setSkyWalkingDynamicField", "Apache SkyWalking");
        m.put("org.apache.skywalking.", "Apache SkyWalking");
        m.put("_$PINPOINT$_", "Naver Pinpoint");
        m.put("com.navercorp.pinpoint.", "Naver Pinpoint");
        m.put("$jacocoData", "JaCoCo");
        m.put("$jacocoInit", "JaCoCo");
        m.put("$__otel", "OpenTelemetry");
        m.put("_otel_", "OpenTelemetry");
        m.put("io.opentelemetry.", "OpenTelemetry");
        m.put("datadog$", "Datadog APM");
        m.put("$$_dd_", "Datadog APM");
        m.put("openrasp$", "OpenRASP");
        m.put("com.baidu.openrasp.", "OpenRASP");
        m.put("jrasp$", "JRASP");
        m.put("com.jrasp.", "JRASP");
        m.put("io.dongtai.", "DongTai IAST");
        m.put("com.alibaba.arms.", "Alibaba ARMS");
        SCHEMA_EXTENSION_MARKERS = Collections.unmodifiableMap(m);
    }

    private BenignAgentRegistry() { }

    public static boolean isKnownBenignPrefix(String className) {
        return matchBenignPrefix(className) != null;
    }

    public static String matchBenignPrefix(String className) {
        if (className == null || className.length() == 0) {
            return null;
        }
        String normalized = className.replace('/', '.');
        for (int i = 0; i < KNOWN_BENIGN_APM_RASP_PREFIXES.length; i++) {
            String prefix = KNOWN_BENIGN_APM_RASP_PREFIXES[i];
            if (normalized.startsWith(prefix)) {
                return prefix;
            }
        }
        return null;
    }

    public static String attributeSchemaExtension(String memberOrTypeName) {
        if (memberOrTypeName == null || memberOrTypeName.length() == 0) {
            return null;
        }
        String normalized = memberOrTypeName.replace('/', '.');
        for (Map.Entry<String, String> entry : SCHEMA_EXTENSION_MARKERS.entrySet()) {
            if (normalized.indexOf(entry.getKey()) >= 0) {
                return entry.getValue();
            }
        }
        return null;
    }

    public static boolean matchesAnyPrefix(String targetDotName, Set<String> prefixes) {
        if (targetDotName == null || prefixes == null || prefixes.isEmpty()) {
            return false;
        }
        for (String prefix : prefixes) {
            if (prefix != null && prefix.length() > 0 && targetDotName.startsWith(prefix)) {
                return true;
            }
        }
        return false;
    }

    public static boolean isHarmlessUtilityCall(String targetDotName, String hostClassName) {
        if (targetDotName == null || targetDotName.length() == 0) {
            return false;
        }
        if (hostClassName != null && targetDotName.startsWith(hostClassName + ".")) {
            return true;
        }
        for (int i = 0; i < SAFE_JDK_UTILITY_PREFIXES.length; i++) {
            if (targetDotName.startsWith(SAFE_JDK_UTILITY_PREFIXES[i])) {
                return true;
            }
        }
        return false;
    }

    /**
     * Collects verified on-disk benign APM/RASP package prefixes from an agent audit report.
     * Only transformers with {@code TrustCategory.KNOWN_BENIGN_APM} (which requires
     * {@code DiskEntryPresence.FOUND}) contribute prefixes.
     */
    public static Set<String> collectVerifiedBenignPrefixes(
            List<AgentInventoryService.TransformerRecord> transformers,
            boolean retransformableOnly) {
        Set<String> prefixes = new LinkedHashSet<String>();
        if (transformers == null) {
            return prefixes;
        }
        for (int i = 0; i < transformers.size(); i++) {
            AgentInventoryService.TransformerRecord rec = transformers.get(i);
            if (rec == null || rec.getTrustCategory() != AgentInventoryService.TrustCategory.KNOWN_BENIGN_APM) {
                continue;
            }
            if (retransformableOnly && !rec.isRetransformable()) {
                continue;
            }
            String prefix = matchBenignPrefix(rec.getClassName());
            if (prefix != null) {
                prefixes.add(prefix);
            }
        }
        return prefixes;
    }
}
