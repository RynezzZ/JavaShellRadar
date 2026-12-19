package com.rynez.javashellradar.agent.jvmti;

import com.rynez.javashellkiller.arthas.agent.JvmtiNativeBridge;
import com.rynez.javashellradar.agent.common.DiskClassBytecodeProvider;
import com.rynez.javashellradar.detector.agent.AgentHookTargets;

import java.lang.instrument.ClassFileTransformer;
import java.lang.instrument.Instrumentation;
import java.lang.reflect.Array;
import java.security.CodeSource;
import java.security.ProtectionDomain;
import java.util.ArrayList;
import java.util.Collections;
import java.util.IdentityHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Full-JVM read-only inventory of {@code sun.instrument.InstrumentationImpl} instances,
 * registered {@link ClassFileTransformer} chains, and zero-retransform live verification
 * of all loaded {@link AgentHookTargets}.
 */
public final class AgentInventoryService {
    private static final int MAX_INSTRUMENTATION_INSTANCES = 32;
    private static final String[] RADAR_SELF_PREFIXES = {
            "com.rynez.javashellradar.",
            "com.rynez.javashellkiller.arthas.agent."
    };

    private AgentInventoryService() { }

    public static AgentAuditReport audit(Instrumentation currentInstrumentation, boolean includeInstanceWalk) {
        return audit(currentInstrumentation, null, includeInstanceWalk);
    }

    public static AgentAuditReport audit(Instrumentation currentInstrumentation, Class<?>[] loadedClasses,
                                         boolean includeInstanceWalk) {
        if (currentInstrumentation == null) {
            throw new IllegalArgumentException("currentInstrumentation is required");
        }
        boolean jvmtiBytecodeReady = JvmtiNativeBridge.isBytecodeProbeAvailable();
        boolean jvmtiInstanceReady = JvmtiNativeBridge.isInstanceProbeAvailable();
        boolean fullJvmInventory = false;
        long instanceWalkMillis = -1L;

        List<Instrumentation> instList = new ArrayList<Instrumentation>();
        Map<Instrumentation, Boolean> seenInst = new IdentityHashMap<Instrumentation, Boolean>();
        if (includeInstanceWalk && jvmtiInstanceReady) {
            try {
                Class<?> implClass = Class.forName("sun.instrument.InstrumentationImpl");
                Object[] found = JvmtiNativeBridge.getInstancesSafe(implClass, MAX_INSTRUMENTATION_INSTANCES);
                instanceWalkMillis = JvmtiNativeBridge.getLastInstanceWalkMillis();
                if (found != null) {
                    fullJvmInventory = true;
                    for (int i = 0; i < found.length; i++) {
                        Object obj = found[i];
                        if (obj instanceof Instrumentation) {
                            Instrumentation inst = (Instrumentation) obj;
                            if (seenInst.put(inst, Boolean.TRUE) == null) {
                                instList.add(inst);
                            }
                        }
                    }
                }
            } catch (Throwable ignored) {
                fullJvmInventory = false;
            }
        }
        if (seenInst.put(currentInstrumentation, Boolean.TRUE) == null) {
            instList.add(currentInstrumentation);
        }

        List<TransformerRecord> transformers = new ArrayList<TransformerRecord>();
        for (int i = 0; i < instList.size(); i++) {
            Instrumentation inst = instList.get(i);
            boolean isCurrent = (inst == currentInstrumentation);
            String instHash = identityHash(inst);
            collectManagerTransformers(inst, instHash, isCurrent, "mTransformerManager", false, transformers);
            // OpenJDK historically spells this field "mRetransfomableTransformerManager" (missing 'r').
            if (!collectManagerTransformers(inst, instHash, isCurrent,
                    "mRetransfomableTransformerManager", true, transformers)) {
                collectManagerTransformers(inst, instHash, isCurrent,
                        "mRetransformableTransformerManager", true, transformers);
            }
        }

        boolean hasSuspiciousRetransformable = false;
        boolean hasSuspiciousNonRetransformable = false;
        for (int i = 0; i < transformers.size(); i++) {
            TransformerRecord rec = transformers.get(i);
            if (rec.isSuspiciousCandidate()) {
                if (rec.isRetransformable()) {
                    hasSuspiciousRetransformable = true;
                } else {
                    hasSuspiciousNonRetransformable = true;
                }
            }
        }
        Set<String> verifiedBenignPrefixes =
                BenignAgentRegistry.collectVerifiedBenignPrefixes(transformers, false);

        List<HostHookAudit> hostHooks = new ArrayList<HostHookAudit>();
        Class<?>[] loaded = loadedClasses != null ? loadedClasses : currentInstrumentation.getAllLoadedClasses();
        DiskClassBytecodeProvider diskSource = new DiskClassBytecodeProvider();
        try {
            if (loaded != null) {
                for (int i = 0; i < loaded.length; i++) {
                    Class<?> clazz = loaded[i];
                    if (clazz == null || !AgentHookTargets.isProtectedTarget(clazz)) {
                        continue;
                    }
                    DiskClassBytecodeProvider.Result disk = diskSource.read(clazz);
                    byte[] diskBytes = disk.isFound() ? disk.getBytecode() : null;
                    LiveBytecodeAnalyzer.ProbeReport probe = jvmtiBytecodeReady
                            ? LiveBytecodeAnalyzer.inspect(clazz, diskBytes)
                            : null;
                    if (probe == null) {
                        continue;
                    }
                    AgentInjectionMode mode = classifyMode(probe, hasSuspiciousRetransformable,
                            hasSuspiciousNonRetransformable, verifiedBenignPrefixes);
                    hostHooks.add(new HostHookAudit(
                            clazz,
                            clazz.getName(),
                            identityHash(clazz.getClassLoader()),
                            probe,
                            mode,
                            disk.isFound(),
                            disk.getDetail()));
                }
            }
        } finally {
            diskSource.close();
        }

        return new AgentAuditReport(
                jvmtiBytecodeReady,
                jvmtiInstanceReady,
                JvmtiNativeBridge.getStatusDetail(),
                fullJvmInventory,
                instanceWalkMillis,
                instList.size(),
                Collections.unmodifiableList(transformers),
                Collections.unmodifiableList(hostHooks),
                Collections.unmodifiableSet(verifiedBenignPrefixes));
    }

    private static boolean collectManagerTransformers(Instrumentation inst, String instHash,
                                                      boolean isCurrentRadar, String fieldName,
                                                      boolean retransformable,
                                                      List<TransformerRecord> out) {
        Object manager = JvmtiNativeBridge.readObjectField(inst, fieldName, "Lsun/instrument/TransformerManager;");
        if (manager == null) {
            return false;
        }
        Object listObj = JvmtiNativeBridge.readObjectField(manager, "mTransformerList",
                "[Lsun/instrument/TransformerManager$TransformerInfo;");
        if (listObj == null || !listObj.getClass().isArray()) {
            return true;
        }
        int len = Array.getLength(listObj);
        for (int i = 0; i < len; i++) {
            Object info = Array.get(listObj, i);
            if (info == null) {
                continue;
            }
            Object rawTransformer = JvmtiNativeBridge.readObjectField(info, "mTransformer",
                    "Ljava/lang/instrument/ClassFileTransformer;");
            if (!(rawTransformer instanceof ClassFileTransformer)) {
                continue;
            }
            ClassFileTransformer transformer = (ClassFileTransformer) rawTransformer;
            Class<?> tClass = transformer.getClass();
            String tName = tClass.getName();
            ClassLoader loader = tClass.getClassLoader();
            String loaderName = loader == null ? "<bootstrap>" : loader.getClass().getName();
            String loaderHash = identityHash(loader);
            String location = codeSourceLocation(tClass);
            DiskClassBytecodeProvider.DiskEntryPresence presence =
                    DiskClassBytecodeProvider.checkDiskEntryPresence(tClass);
            TrustCategory category = classifyTransformer(tName, loader, presence);
            out.add(new TransformerRecord(
                    inst,
                    transformer,
                    instHash,
                    isCurrentRadar,
                    fieldName,
                    i,
                    retransformable,
                    tName,
                    identityHash(transformer),
                    loaderName,
                    loaderHash,
                    location,
                    presence,
                    category));
        }
        return true;
    }

    private static TrustCategory classifyTransformer(String className, ClassLoader loader,
                                                     DiskClassBytecodeProvider.DiskEntryPresence presence) {
        for (int i = 0; i < RADAR_SELF_PREFIXES.length; i++) {
            if (className.startsWith(RADAR_SELF_PREFIXES[i])) {
                return TrustCategory.RADAR_SELF;
            }
        }
        if (loader == null) {
            return TrustCategory.JDK_BOOTSTRAP;
        }
        if (presence == DiskClassBytecodeProvider.DiskEntryPresence.FOUND) {
            if (BenignAgentRegistry.isKnownBenignPrefix(className)) {
                return TrustCategory.KNOWN_BENIGN_APM;
            }
            return TrustCategory.VERIFIED_DISK_OTHER;
        }
        return TrustCategory.SUSPICIOUS_NO_DISK;
    }

    private static AgentInjectionMode classifyMode(LiveBytecodeAnalyzer.ProbeReport probe,
                                                   boolean hasSuspiciousRetransformable,
                                                   boolean hasSuspiciousNonRetransformable,
                                                   Set<String> verifiedBenignPrefixes) {
        if (!probe.isTampered()) {
            return AgentInjectionMode.CLEAN;
        }
        if (probe.isBenignApmOnly(verifiedBenignPrefixes)) {
            return AgentInjectionMode.BENIGN_APM_INSTRUMENTED;
        }
        if (probe.isDiskHasAgentHook()) {
            return AgentInjectionMode.MODE_D_DISK_POISONED;
        }
        if (hasSuspiciousRetransformable) {
            return AgentInjectionMode.MODE_A_RESIDENT_TRANSFORMER;
        }
        if (hasSuspiciousNonRetransformable) {
            return AgentInjectionMode.MODE_C_REDEFINED_OR_NON_RETRANSFORMABLE;
        }
        return AgentInjectionMode.MODE_B_OR_C_NO_RESIDENT_TRANSFORMER;
    }

    private static String codeSourceLocation(Class<?> clazz) {
        try {
            ProtectionDomain pd = clazz.getProtectionDomain();
            if (pd == null) { return ""; }
            CodeSource cs = pd.getCodeSource();
            if (cs == null || cs.getLocation() == null) { return ""; }
            return cs.getLocation().toString();
        } catch (Throwable ignored) {
            return "";
        }
    }

    static String identityHash(Object obj) {
        return obj == null ? "0" : Integer.toHexString(System.identityHashCode(obj));
    }

    public enum TrustCategory {
        RADAR_SELF,
        JDK_BOOTSTRAP,
        KNOWN_BENIGN_APM,
        VERIFIED_DISK_OTHER,
        SUSPICIOUS_NO_DISK
    }

    public enum AgentInjectionMode {
        CLEAN,
        BENIGN_APM_INSTRUMENTED,
        MODE_A_RESIDENT_TRANSFORMER,
        MODE_B_OR_C_NO_RESIDENT_TRANSFORMER,
        MODE_C_REDEFINED_OR_NON_RETRANSFORMABLE,
        MODE_D_DISK_POISONED
    }

    public static final class TransformerRecord {
        private final Instrumentation ownerInstrumentation;
        private final ClassFileTransformer instance;
        private final String instrumentationHash;
        private final boolean currentRadarInstrumentation;
        private final String managerName;
        private final int managerIndex;
        private final boolean retransformable;
        private final String className;
        private final String identityHash;
        private final String classLoaderName;
        private final String classLoaderHash;
        private final String codeSourceLocation;
        private final DiskClassBytecodeProvider.DiskEntryPresence diskPresence;
        private final TrustCategory trustCategory;

        public TransformerRecord(Instrumentation ownerInstrumentation, ClassFileTransformer instance,
                                 String instrumentationHash, boolean currentRadarInstrumentation,
                                 String managerName, int managerIndex,
                                 boolean retransformable, String className, String identityHash,
                                 String classLoaderName, String classLoaderHash,
                                 String codeSourceLocation,
                                 DiskClassBytecodeProvider.DiskEntryPresence diskPresence,
                                 TrustCategory trustCategory) {
            this.ownerInstrumentation = ownerInstrumentation;
            this.instance = instance;
            this.instrumentationHash = instrumentationHash;
            this.currentRadarInstrumentation = currentRadarInstrumentation;
            this.managerName = managerName == null ? "" : managerName;
            this.managerIndex = managerIndex;
            this.retransformable = retransformable;
            this.className = className;
            this.identityHash = identityHash;
            this.classLoaderName = classLoaderName;
            this.classLoaderHash = classLoaderHash;
            this.codeSourceLocation = codeSourceLocation;
            this.diskPresence = diskPresence;
            this.trustCategory = trustCategory;
        }

        public Instrumentation getOwnerInstrumentation() { return ownerInstrumentation; }
        public ClassFileTransformer getInstance() { return instance; }
        public String getInstrumentationHash() { return instrumentationHash; }
        public boolean isCurrentRadarInstrumentation() { return currentRadarInstrumentation; }
        public String getManagerName() { return managerName; }
        public int getManagerIndex() { return managerIndex; }
        public boolean isRetransformable() { return retransformable; }
        public String getClassName() { return className; }
        public String getIdentityHash() { return identityHash; }
        public String getClassLoaderName() { return classLoaderName; }
        public String getClassLoaderHash() { return classLoaderHash; }
        public String getCodeSourceLocation() { return codeSourceLocation; }
        public DiskClassBytecodeProvider.DiskEntryPresence getDiskPresence() { return diskPresence; }
        public TrustCategory getTrustCategory() { return trustCategory; }

        public Class<?> getTransformerClass() {
            return instance == null ? null : instance.getClass();
        }

        public boolean isSuspiciousCandidate() {
            return trustCategory == TrustCategory.SUSPICIOUS_NO_DISK;
        }
    }

    public static final class HostHookAudit {
        private final Class<?> targetClass;
        private final String className;
        private final String classLoaderHash;
        private final LiveBytecodeAnalyzer.ProbeReport probe;
        private final AgentInjectionMode mode;
        private final boolean diskClassFound;
        private final String diskDetail;

        public HostHookAudit(Class<?> targetClass, String className, String classLoaderHash,
                             LiveBytecodeAnalyzer.ProbeReport probe, AgentInjectionMode mode,
                             boolean diskClassFound, String diskDetail) {
            this.targetClass = targetClass;
            this.className = className;
            this.classLoaderHash = classLoaderHash;
            this.probe = probe;
            this.mode = mode;
            this.diskClassFound = diskClassFound;
            this.diskDetail = diskDetail;
        }

        public Class<?> getTargetClass() { return targetClass; }
        public String getClassName() { return className; }
        public String getClassLoaderHash() { return classLoaderHash; }
        public LiveBytecodeAnalyzer.ProbeReport getProbe() { return probe; }
        public AgentInjectionMode getMode() { return mode; }
        public boolean isDiskClassFound() { return diskClassFound; }
        public String getDiskDetail() { return diskDetail; }
        public boolean isTampered() {
            return mode != AgentInjectionMode.CLEAN && mode != AgentInjectionMode.BENIGN_APM_INSTRUMENTED;
        }
    }

    public static final class AgentAuditReport {
        private final boolean jvmtiBytecodeReady;
        private final boolean jvmtiInstanceReady;
        private final String probeStatus;
        private final boolean fullJvmInventoryAvailable;
        private final long instanceWalkMillis;
        private final int instrumentationCount;
        private final List<TransformerRecord> transformers;
        private final List<HostHookAudit> hostHooks;
        private final Set<String> verifiedBenignPrefixes;

        public AgentAuditReport(boolean jvmtiBytecodeReady, boolean jvmtiInstanceReady,
                                String probeStatus, boolean fullJvmInventoryAvailable,
                                long instanceWalkMillis, int instrumentationCount,
                                List<TransformerRecord> transformers, List<HostHookAudit> hostHooks,
                                Set<String> verifiedBenignPrefixes) {
            this.jvmtiBytecodeReady = jvmtiBytecodeReady;
            this.jvmtiInstanceReady = jvmtiInstanceReady;
            this.probeStatus = probeStatus == null ? "" : probeStatus;
            this.fullJvmInventoryAvailable = fullJvmInventoryAvailable;
            this.instanceWalkMillis = instanceWalkMillis;
            this.instrumentationCount = instrumentationCount;
            this.transformers = transformers;
            this.hostHooks = hostHooks;
            this.verifiedBenignPrefixes = verifiedBenignPrefixes;
        }

        public boolean isJvmtiBytecodeReady() { return jvmtiBytecodeReady; }
        public boolean isJvmtiInstanceReady() { return jvmtiInstanceReady; }
        public String getProbeStatus() { return probeStatus; }
        public boolean isFullJvmInventoryAvailable() { return fullJvmInventoryAvailable; }
        public long getInstanceWalkMillis() { return instanceWalkMillis; }
        public int getInstrumentationCount() { return instrumentationCount; }
        public List<TransformerRecord> getTransformers() { return transformers; }
        public List<HostHookAudit> getHostHooks() { return hostHooks; }
        public Set<String> getVerifiedBenignPrefixes() { return verifiedBenignPrefixes; }

        public HostHookAudit findHostHook(Class<?> clazz) {
            if (clazz == null) {
                return null;
            }
            for (int i = 0; i < hostHooks.size(); i++) {
                HostHookAudit audit = hostHooks.get(i);
                if (audit.getTargetClass() == clazz) {
                    return audit;
                }
            }
            return null;
        }

        public List<HostHookAudit> getTamperedHostHooks() {
            List<HostHookAudit> out = new ArrayList<HostHookAudit>();
            for (int i = 0; i < hostHooks.size(); i++) {
                HostHookAudit h = hostHooks.get(i);
                if (h.isTampered()) { out.add(h); }
            }
            return out;
        }

        public List<HostHookAudit> getBenignApmHostHooks() {
            List<HostHookAudit> out = new ArrayList<HostHookAudit>();
            for (int i = 0; i < hostHooks.size(); i++) {
                HostHookAudit h = hostHooks.get(i);
                if (h.getMode() == AgentInjectionMode.BENIGN_APM_INSTRUMENTED) { out.add(h); }
            }
            return out;
        }

        public List<TransformerRecord> getSuspiciousTransformers() {
            List<TransformerRecord> out = new ArrayList<TransformerRecord>();
            for (int i = 0; i < transformers.size(); i++) {
                TransformerRecord t = transformers.get(i);
                if (t.isSuspiciousCandidate()) { out.add(t); }
            }
            return out;
        }

        public List<TransformerRecord> getBenignApmTransformers() {
            List<TransformerRecord> out = new ArrayList<TransformerRecord>();
            for (int i = 0; i < transformers.size(); i++) {
                TransformerRecord t = transformers.get(i);
                if (t.getTrustCategory() == TrustCategory.KNOWN_BENIGN_APM) { out.add(t); }
            }
            return out;
        }
    }
}
