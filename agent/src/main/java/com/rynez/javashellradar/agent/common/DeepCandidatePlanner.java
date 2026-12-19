package com.rynez.javashellradar.agent.common;

import com.rynez.javashellradar.detector.DetectionContext;
import com.rynez.javashellradar.detector.DetectionResult;
import com.rynez.javashellradar.detector.DetectorChain;
import com.rynez.javashellradar.detector.agent.AgentHookTargets;

import java.lang.management.ManagementFactory;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

public final class DeepCandidatePlanner {
    private static final long ARTIFACT_TIME_TOLERANCE_MS = 5000L;

    private DeepCandidatePlanner() {
    }

    public static Plan plan(Class<?>[] loadedClasses, List<Class<?>> standardTargets,
                            Map<Class<?>, List<RuntimeComponentScanner.ComponentDescriptor>> runtimeComponents,
                            DetectorChain bytecodeChain) {
        LinkedHashSet<Class<?>> targets = new LinkedHashSet<Class<?>>();
        if (standardTargets != null) {
            targets.addAll(standardTargets);
        }
        Plan plan = new Plan(targets, targets.size());
        long processStartTime = jvmStartTime();
        if (loadedClasses != null) {
            for (int i = 0; i < loadedClasses.length; i++) {
                ScanControl.checkpoint();
                Class<?> clazz = loadedClasses[i];
                if (clazz != null && AgentHookTargets.isProtectedTarget(clazz) && targets.add(clazz)) {
                    plan.protectedHookAdded += 1;
                }
            }
        }

        DiskClassBytecodeProvider diskProvider = new DiskClassBytecodeProvider();
        try {
            if (runtimeComponents != null) {
                for (Map.Entry<Class<?>, List<RuntimeComponentScanner.ComponentDescriptor>> entry : runtimeComponents.entrySet()) {
                    ScanControl.checkpoint();
                    Class<?> clazz = entry.getKey();
                    if (clazz == null || targets.contains(clazz)) {
                        continue;
                    }
                    List<RuntimeComponentScanner.ComponentDescriptor> descriptors = entry.getValue();
                    if (isHighValueRuntimeComponent(descriptors)) {
                        targets.add(clazz);
                        plan.highValueRuntimeAdded += 1;
                        continue;
                    }
                    plan.diskPrefilterClasses += 1;
                    DiskClassBytecodeProvider.Result diskResult = diskProvider.read(clazz);
                    if (!diskResult.isFound()) {
                        targets.add(clazz);
                        plan.diskUnavailableAdded += 1;
                        continue;
                    }
                    if (!isExpectedApplicationLoader(clazz.getClassLoader())) {
                        targets.add(clazz);
                        plan.loaderAnomalyAdded += 1;
                        continue;
                    }
                    long lastModified = diskResult.getLastModified();
                    if (diskResult.isArchive() && processStartTime > 0L && lastModified > 0L
                            && lastModified > processStartTime + ARTIFACT_TIME_TOLERANCE_MS) {
                        targets.add(clazz);
                        plan.modifiedArtifactAdded += 1;
                        continue;
                    }
                    DetectionContext diskContext = DetectionContext.fromClass(clazz);
                    diskContext.setBytecode(diskResult.getBytecode());
                    DetectionResult diskDetection = bytecodeChain.detect(diskContext);
                    if (hasDeepRisk(diskDetection)) {
                        targets.add(clazz);
                        plan.diskRiskAdded += 1;
                    } else {
                        plan.trustedRuntimeSkipped += 1;
                    }
                }
            }
        } finally {
            diskProvider.close();
        }
        plan.targets = new ArrayList<Class<?>>(targets);
        plan.totalCandidates = targets.size();
        plan.additionalCandidates = Math.max(0, plan.totalCandidates - plan.standardCandidates);
        return plan;
    }

    private static boolean isHighValueRuntimeComponent(List<RuntimeComponentScanner.ComponentDescriptor> descriptors) {
        if (descriptors == null || descriptors.isEmpty()) {
            return false;
        }
        for (int i = 0; i < descriptors.size(); i++) {
            RuntimeComponentScanner.ComponentDescriptor descriptor = descriptors.get(i);
            if (descriptor == null) {
                continue;
            }
            String type = descriptor.getType();
            String normalized = type == null ? "" : type.toLowerCase();
            if (normalized.indexOf("filter") >= 0
                    || normalized.indexOf("listener") >= 0
                    || normalized.indexOf("valve") >= 0
                    || normalized.indexOf("interceptor") >= 0
                    || normalized.indexOf("websocket") >= 0
                    || normalized.indexOf("channelhandler") >= 0
                    || normalized.indexOf("pipelineconfigurer") >= 0
                    || normalized.indexOf("customizer") >= 0
                    || normalized.indexOf("upgradeprotocol") >= 0
                    || normalized.indexOf("handlerfunction") >= 0
                    || normalized.indexOf("handlerfilterfunction") >= 0
                    || normalized.indexOf("webexceptionhandler") >= 0
                    || normalized.indexOf("action") >= 0
                    || "handler".equals(normalized)
                    || "httphandler".equals(normalized)) {
                return true;
            }
        }
        return false;
    }

    private static boolean isExpectedApplicationLoader(ClassLoader loader) {
        if (loader == null) {
            return false;
        }
        Class<?> type = loader.getClass();
        while (type != null && type != Object.class) {
            if (isKnownApplicationLoaderClass(type.getName())) {
                return true;
            }
            type = type.getSuperclass();
        }
        return false;
    }

    private static boolean isKnownApplicationLoaderClass(String name) {
        return "sun.misc.Launcher$AppClassLoader".equals(name)
                || "jdk.internal.loader.ClassLoaders$AppClassLoader".equals(name)
                || "org.springframework.boot.loader.LaunchedURLClassLoader".equals(name)
                || "org.springframework.boot.loader.launch.LaunchedClassLoader".equals(name)
                || "org.springframework.boot.devtools.restart.classloader.RestartClassLoader".equals(name)
                || "org.apache.catalina.loader.WebappClassLoader".equals(name)
                || "org.apache.catalina.loader.WebappClassLoaderBase".equals(name)
                || "org.apache.catalina.loader.ParallelWebappClassLoader".equals(name)
                || "org.eclipse.jetty.webapp.WebAppClassLoader".equals(name)
                || "org.eclipse.jetty.ee8.webapp.WebAppClassLoader".equals(name)
                || "org.eclipse.jetty.ee9.webapp.WebAppClassLoader".equals(name)
                || "org.eclipse.jetty.ee10.webapp.WebAppClassLoader".equals(name)
                || "org.eclipse.jetty.ee11.webapp.WebAppClassLoader".equals(name)
                || "weblogic.utils.classloaders.GenericClassLoader".equals(name)
                || "weblogic.utils.classloaders.ChangeAwareClassLoader".equals(name)
                || "org.jboss.modules.ModuleClassLoader".equals(name)
                || "org.jboss.as.server.deployment.module.VFSResourceLoader".equals(name)
                || (name.startsWith("com.tongweb.") && name.endsWith("ClassLoader"))
                || (name.startsWith("com.bes.") && name.endsWith("ClassLoader"))
                || (name.startsWith("org.glassfish.") && name.endsWith("ClassLoader"))
                || (name.startsWith("com.caucho.") && name.endsWith("ClassLoader"))
                || (name.startsWith("com.apusic.") && name.endsWith("ClassLoader"))
                || (name.startsWith("com.ibm.ws.") && name.endsWith("ClassLoader"));
    }

    private static boolean hasDeepRisk(DetectionResult result) {
        if (result == null) {
            return false;
        }
        Set<String> tags = result.getTags();
        return tags.contains("payload")
                || tags.contains("bcel")
                || tags.contains("defineClass")
                || tags.contains("command")
                || tags.contains("agent")
                || tags.contains("agent.hook")
                || tags.contains("agent.injector")
                || tags.contains("tomcat.api")
                || tags.contains("tongweb.api")
                || tags.contains("weblogic.api")
                || tags.contains("tunnel")
                || tags.contains("behavior.tunnel")
                || tags.contains("obfuscation")
                || tags.contains("obfuscation.indy")
                || tags.contains("deserialize")
                || tags.contains("unsafe")
                || tags.contains("script")
                || tags.contains("load")
                || tags.contains("source");
    }

    private static long jvmStartTime() {
        try {
            return ManagementFactory.getRuntimeMXBean().getStartTime();
        } catch (Throwable ignored) {
            return 0L;
        }
    }

    public static final class Plan {
        private List<Class<?>> targets;
        private final int standardCandidates;
        private int totalCandidates;
        private int additionalCandidates;
        private int protectedHookAdded;
        private int highValueRuntimeAdded;
        private int diskPrefilterClasses;
        private int diskUnavailableAdded;
        private int loaderAnomalyAdded;
        private int modifiedArtifactAdded;
        private int diskRiskAdded;
        private int trustedRuntimeSkipped;

        private Plan(LinkedHashSet<Class<?>> targets, int standardCandidates) {
            this.targets = new ArrayList<Class<?>>(targets);
            this.standardCandidates = standardCandidates;
        }

        public List<Class<?>> getTargets() {
            return targets;
        }

        public int getStandardCandidates() {
            return standardCandidates;
        }

        public int getTotalCandidates() {
            return totalCandidates;
        }

        public int getAdditionalCandidates() {
            return additionalCandidates;
        }

        public String summary() {
            return "standard=" + standardCandidates
                    + ", total=" + totalCandidates
                    + ", additional=" + additionalCandidates
                    + ", protectedHooks=" + protectedHookAdded
                    + ", highValueRuntime=" + highValueRuntimeAdded
                    + ", diskPrefilter=" + diskPrefilterClasses
                    + ", diskUnavailable=" + diskUnavailableAdded
                    + ", loaderAnomaly=" + loaderAnomalyAdded
                    + ", modifiedArtifact=" + modifiedArtifactAdded
                    + ", diskRisk=" + diskRiskAdded
                    + ", trustedSkipped=" + trustedRuntimeSkipped;
        }
    }
}
