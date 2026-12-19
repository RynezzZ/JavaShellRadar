package com.rynez.javashellradar.agent;

import com.rynez.javashellradar.agent.common.BytecodeCaptureTransformer;
import com.rynez.javashellradar.agent.common.Decompiler;
import com.rynez.javashellradar.agent.common.DeepCandidatePlanner;
import com.rynez.javashellradar.agent.common.DiskClassBytecodeProvider;
import com.rynez.javashellradar.agent.common.FindingClassification;
import com.rynez.javashellradar.agent.common.RuntimeComponentScanner;
import com.rynez.javashellradar.agent.common.ScanCancelledException;
import com.rynez.javashellradar.agent.common.ScanControl;
import com.rynez.javashellradar.agent.common.ScanStatusWriter;
import com.rynez.javashellradar.agent.common.WebShellProfile;
import com.rynez.javashellradar.agent.jvmti.AgentInventoryService;
import com.rynez.javashellradar.agent.jvmti.LiveBytecodeAnalyzer;
import com.rynez.javashellradar.agent.utils.ClassUtils;
import com.rynez.javashellradar.agent.utils.InstrumentationUtils;
import com.rynez.javashellradar.agent.utils.LogUtils;
import com.rynez.javashellradar.agent.utils.PathUtils;
import com.rynez.javashellradar.agent.utils.SearchUtils;
import com.rynez.javashellradar.agent.utils.TerminalTextEscaper;
import com.rynez.javashellradar.detector.DefaultDetectorChains;
import com.rynez.javashellradar.detector.DetectionContext;
import com.rynez.javashellradar.detector.DetectionResult;
import com.rynez.javashellradar.detector.DetectorChain;
import com.rynez.javashellradar.detector.Evidence;
import com.rynez.javashellradar.detector.agent.AgentHookTargets;
import com.rynez.javashellradar.detector.rules.AgentHookDetector;
import com.rynez.javashellradar.detector.rules.AnnotationDetector;
import com.rynez.javashellradar.detector.rules.ClassNameDetector;
import com.rynez.javashellradar.detector.score.RiskScore;

import java.io.File;
import java.io.FileInputStream;
import java.io.IOException;
import java.lang.instrument.Instrumentation;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.HashSet;
import java.util.IdentityHashMap;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.Properties;


public class Agent {
    private static final String DEEP_APPROVAL_FILE = "deep-approval.properties";
    private static final int BYTECODE_BATCH_SIZE = 64;
    private static final int MAX_REGISTERED_ON_DISK_CANDIDATES = 256;
    private static final int TRANSFORMER_SCORE = 25;
    private static final int RETRANSFORMABLE_TRANSFORMER_SCORE = 30;
    private static final int RUNTIME_COMPONENT_SCORE = 5;
    private static final int RUNTIME_COMPONENT_NO_LOCATION_SCORE = 20;
    private static final int RUNTIME_COMPONENT_STRONG_SCORE = 25;
    private static final int PROTOCOL_VERSION = 2;
    private static final char[] HEX = "0123456789abcdef".toCharArray();
    private static final Object SCAN_LOCK = new Object();
    private static ScanTask activeScan;
    public static File agent_work_directory = null;

    public static void agentmain(String agentArgs, Instrumentation instrumentation) {
        AgentOptions options = AgentOptions.parse(agentArgs);
        File outputDirectory = options.outputDir == null || options.outputDir.length() == 0
                ? new File(PathUtils.getCurrentDirectory()) : new File(options.outputDir);
        synchronized (SCAN_LOCK) {
            if (activeScan != null && activeScan.isRunning()) {
                ScanStatusWriter.write(outputDirectory, "busy", 0L, System.currentTimeMillis(), false,
                        "another JavaShellRadar scan is still running");
                return;
            }
            ScanTask task = new ScanTask(options, instrumentation, outputDirectory);
            activeScan = task;
            task.accept();
            task.start();
        }
    }


    private static void catchThief(AgentOptions options, Instrumentation ins){
        if(options.outputDir != null && options.outputDir.length() > 0){
            PathUtils.setCurrentDirectory(options.outputDir);
            LogUtils.resetOutputFiles();
        }
        String name = options.className;
        LogUtils.resetProgress();
        LogUtils.progress("JavaShellRadar scan started, scope: " + scanScopeDescription(name)
                + ", strategy: " + options.scanMode);
        LogUtils.logit("Agent.jar is success attached");
        LogUtils.logit("Current Agent.jar Directory : " + PathUtils.getCurrentDirectory());
        LogUtils.logit("Prepared Dump class name    : " + name);
        LogUtils.logit("Report threshold            : " + options.threshold);
        LogUtils.logit("Bytecode threshold          : " + options.bytecodeThreshold);
        LogUtils.logit("Bytecode batch size         : " + options.bytecodeBatchSize);
        LogUtils.logit("Class scan budget(ms)       : " + options.classBudgetMs);
        LogUtils.logit("Payload sweep mode          : " + options.payloadSweep);
        LogUtils.logit("Scan mode                   : " + options.scanMode);
        LogUtils.logit("No agent instance walk      : " + options.noAgentWalk);
        LogUtils.logit("Global scan timeout(ms)     : " + options.scanTimeoutMs);
        ScanControl.checkpoint();

        List<Class<?>> resultClasses = new ArrayList<Class<?>>();
        Map<Class<?>, DetectionResult> detectionResults = new LinkedHashMap<Class<?>, DetectionResult>();
        Map<Class<?>, byte[]> capturedBytecode = new LinkedHashMap<Class<?>, byte[]>();
        Map<Class<?>, AgentInventoryService.HostHookAudit> jvmtiProbedHosts =
                new IdentityHashMap<Class<?>, AgentInventoryService.HostHookAudit>();
        DetectorChain outlookChain = buildOutlookDetectorChain();
        DetectorChain bytecodeChain = buildBytecodeDetectorChain();
        DetectorChain agentHookChain = buildAgentHookDetectorChain();
        DetectorChain finalChain = buildFinalDetectorChain();

        Class<?>[] loadedClasses = ins.getAllLoadedClasses();
        options.loadedClassCount = loadedClasses.length;
        ScanControl.checkpoint();
        LogUtils.logit("Found All Loaded Classes    : " + loadedClasses.length);
        LogUtils.progress("Loaded classes: " + loadedClasses.length);
        List<String> loadedClassesNames = new ArrayList<String>();
        for(Class<?> cls: loadedClasses){
            ScanControl.checkpoint();
            loadedClassesNames.add(cls.getName());
        }

        agent_work_directory = new File(PathUtils.getCurrentDirectory());
        File allLoadedClassFile = new File(new File(agent_work_directory, "logs"), "allLoadedClasses.txt");
        LogUtils.logit("Prepared Store All Loaded Classes Name ...");
        PathUtils.appendTextToFile(allLoadedClassFile, "[*] Format: [classname | class-hashcode | classloader | classloader-hashcode]\n");
        ClassUtils.storeAllLoadedClassesName(allLoadedClassFile, loadedClasses);
        LogUtils.logit("All Loaded Classes Name Store in : " + allLoadedClassFile.getAbsolutePath());
        LogUtils.progress("Loaded class inventory written: " + allLoadedClassFile.getAbsolutePath());

        LogUtils.progress("Agent and Transformer audit started");
        AgentInventoryService.AgentAuditReport agentAudit =
                AgentInventoryService.audit(ins, loadedClasses, !options.noAgentWalk);
        options.jvmtiBytecodeReady = agentAudit.isJvmtiBytecodeReady();
        options.bytecodeCaptureMethod = agentAudit.isJvmtiBytecodeReady()
                ? "jvmti-readonly" : "retransform-fallback";
        options.captureSideEffectBoundary = agentAudit.isJvmtiBytecodeReady()
                ? "protected-agent-targets-jvmti-zero-retransform;other-candidates-retransform-readonly"
                : "retransform-fallback-mode-b-hooks-may-revert-and-mode-a-callbacks-may-retrigger";
        options.tamperedHostCount = agentAudit.getTamperedHostHooks().size();
        options.benignApmHostCount = agentAudit.getBenignApmHostHooks().size();
        options.suspiciousTransformerCount = agentAudit.getSuspiciousTransformers().size();

        Map<Class<?>, List<AgentInventoryService.TransformerRecord>> transformersByClass =
                groupTransformerRecordsByClass(agentAudit.getTransformers());
        File transformerFile = new File(new File(agent_work_directory, "logs"), "registeredTransformers.txt");
        writeRegisteredTransformers(transformerFile, agentAudit);
        LogUtils.logit("JVMTI bytecode probe ready   : " + agentAudit.isJvmtiBytecodeReady()
                + " (" + agentAudit.getProbeStatus() + ")");
        LogUtils.logit("InstrumentationImpl count    : " + agentAudit.getInstrumentationCount()
                + " (fullJvm=" + agentAudit.isFullJvmInventoryAvailable()
                + ", walkMs=" + agentAudit.getInstanceWalkMillis() + ")");
        LogUtils.logit("Registered transformers      : " + agentAudit.getTransformers().size()
                + " (suspicious=" + options.suspiciousTransformerCount
                + ", benignApm=" + agentAudit.getBenignApmTransformers().size() + ")");
        LogUtils.logit("Protected host hooks audited : " + agentAudit.getHostHooks().size()
                + " (tampered=" + options.tamperedHostCount
                + ", benignApm=" + options.benignApmHostCount + ")");
        LogUtils.logit("Registered transformers file : " + transformerFile.getAbsolutePath());
        LogUtils.progress("Agent audit completed: capture=" + options.bytecodeCaptureMethod
                + ", inst=" + agentAudit.getInstrumentationCount()
                + ", transformers=" + agentAudit.getTransformers().size()
                + " (suspicious=" + options.suspiciousTransformerCount + ")"
                + ", hostHooks=" + agentAudit.getHostHooks().size()
                + " (tampered=" + options.tamperedHostCount
                + ", benignApm=" + options.benignApmHostCount + ")");
        if(!agentAudit.isJvmtiBytecodeReady()){
            LogUtils.progress("WARNING: JVMTI readonly probe unavailable (" + agentAudit.getProbeStatus()
                    + "); falling back to retransformClasses (Mode B hooks may revert)");
        }

        LogUtils.progress("Runtime component scan started");
        Map<Class<?>, List<RuntimeComponentScanner.ComponentDescriptor>> runtimeComponentsByClass;
        try {
            runtimeComponentsByClass = RuntimeComponentScanner.scan(loadedClasses, !options.noAgentWalk);
        } catch (ScanCancelledException cancelled) {
            throw cancelled;
        } catch (Throwable runtimeScanError) {
            runtimeComponentsByClass = new LinkedHashMap<Class<?>, List<RuntimeComponentScanner.ComponentDescriptor>>();
            LogUtils.logit("Runtime component scan failed; continue with class and bytecode detection: "
                    + runtimeScanError.getClass().getName() + ": " + runtimeScanError.getMessage());
            LogUtils.progress("Runtime component scan failed; continuing with class and bytecode detection");
        }
        File runtimeComponentFile = new File(new File(agent_work_directory, "logs"), "runtimeComponents.txt");
        writeRuntimeComponents(runtimeComponentFile, runtimeComponentsByClass);
        File runtimeDiscoveryFile = new File(new File(agent_work_directory, "logs"), "runtimeDiscovery.txt");
        writeRuntimeDiscovery(runtimeDiscoveryFile, RuntimeComponentScanner.diagnostics());
        LogUtils.logit("Runtime components           : " + countRuntimeComponents(runtimeComponentsByClass));
        LogUtils.logit("Runtime components file      : " + runtimeComponentFile.getAbsolutePath());
        LogUtils.logit("Runtime discovery file       : " + runtimeDiscoveryFile.getAbsolutePath());
        LogUtils.progress("Runtime component scan completed, components: " + countRuntimeComponents(runtimeComponentsByClass));

        if(name.equals("[unknown]")){
            Map<Class<?>, DetectionContext> contexts = new LinkedHashMap<Class<?>, DetectionContext>();
            Set<Class<?>> candidateSet = new LinkedHashSet<Class<?>>();
            Set<Class<?>> protectedAgentHookTargets = new LinkedHashSet<Class<?>>();
            int scanned = 0;
            int registeredOnDiskAdded = 0;
            DiskClassBytecodeProvider annotationBytecodeProvider = new DiskClassBytecodeProvider();
            try{
                for(Class<?> clazz: loadedClasses){
                    ScanControl.checkpoint();
                    if(isInternalAgentClass(clazz)){
                        continue;
                    }
                    scanned += 1;
                    DetectionContext context = DetectionContext.fromClass(clazz);
                    context.setModifiableClass(safeIsModifiable(ins, clazz));
                    DetectionResult detectionResult = outlookChain.detect(context);
                    addAnnotationEvidence(context, detectionResult, clazz, runtimeComponentsByClass.get(clazz),
                            annotationBytecodeProvider);
                    addTransformerEvidence(detectionResult, transformersByClass.get(clazz));
                    addRuntimeComponentEvidence(detectionResult, runtimeComponentsByClass.get(clazz));
                    contexts.put(clazz, context);
                    detectionResults.put(clazz, detectionResult);
                    boolean protectedAgentHook = AgentHookTargets.isProtectedTarget(clazz);
                    if(protectedAgentHook){
                        protectedAgentHookTargets.add(clazz);
                    }
                    boolean registeredCandidate = false;
                    if(runtimeComponentsByClass.containsKey(clazz) && !isPlatformClass(clazz.getName())){
                        boolean memoryOnly = context.getLocation() == null || context.getLocation().length() == 0;
                        if(memoryOnly){
                            registeredCandidate = true;
                        }else if(registeredOnDiskAdded < MAX_REGISTERED_ON_DISK_CANDIDATES){
                            registeredCandidate = true;
                            registeredOnDiskAdded += 1;
                        }
                    }
                    boolean suspiciousTransformer = hasSuspiciousTransformer(transformersByClass.get(clazz));
                    boolean standardCandidate = protectedAgentHook
                            || registeredCandidate
                            || suspiciousTransformer
                            || shouldBytecodeScan(detectionResult, options.bytecodeThreshold)
                            || isStandardCandidateShape(clazz)
                            || options.isPayloadSweepAll();
                    if(standardCandidate && (protectedAgentHook && agentAudit.isJvmtiBytecodeReady()
                            || canCaptureBytecode(ins, clazz))){
                        candidateSet.add(clazz);
                    }
                    if(shouldPrintProgress(scanned, loadedClasses.length)){
                        LogUtils.progress("Outlook scan: " + scanned + "/" + loadedClasses.length + ", bytecode candidates: " + candidateSet.size());
                    }
                }
            }finally{
                annotationBytecodeProvider.close();
            }

            options.scannedClassCount = scanned;
            List<Class<?>> bytecodeTargets = new ArrayList<Class<?>>(candidateSet);
            LogUtils.logit("Prepared priority bytecode scan classes: " + bytecodeTargets.size());
            LogUtils.progress("Outlook scan completed, bytecode candidates: " + bytecodeTargets.size()
                    + ", protected host targets: " + protectedAgentHookTargets.size());
            if(options.isDeep()){
                long planningStarted = System.currentTimeMillis();
                DeepCandidatePlanner.Plan plan = DeepCandidatePlanner.plan(loadedClasses, bytecodeTargets,
                        runtimeComponentsByClass, bytecodeChain);
                options.deepPlanningElapsedMs = System.currentTimeMillis() - planningStarted;
                bytecodeTargets = plan.getTargets();
                options.standardCandidateCount = plan.getStandardCandidates();
                options.totalCandidateCount = plan.getTotalCandidates();
                options.additionalCandidateCount = plan.getAdditionalCandidates();
                options.candidatePlanSummary = plan.summary();
                LogUtils.logit("Deep candidate plan          : " + plan.summary());
                LogUtils.progress("Deep candidate plan: " + plan.summary());
                awaitDeepConfirmation(options, plan);
            }else{
                options.standardCandidateCount = bytecodeTargets.size();
                options.totalCandidateCount = bytecodeTargets.size();
                options.additionalCandidateCount = 0;
                options.candidatePlanSummary = "standard=" + bytecodeTargets.size()
                        + ", protectedHooks=" + protectedAgentHookTargets.size();
            }

            // Split AgentHookTargets out of retransformTargets when JVMTI readonly probe is available
            List<Class<?>> jvmtiTargets = new ArrayList<Class<?>>();
            List<Class<?>> retransformTargets = new ArrayList<Class<?>>();
            for(int i = 0; i < bytecodeTargets.size(); i++){
                Class<?> candidate = bytecodeTargets.get(i);
                if(agentAudit.isJvmtiBytecodeReady() && AgentHookTargets.isProtectedTarget(candidate)){
                    jvmtiTargets.add(candidate);
                }else if(canCaptureBytecode(ins, candidate)){
                    retransformTargets.add(candidate);
                }
            }

            DetectorChain payloadChain = buildPayloadDetectorChain();
            Set<String> hookHelperNames = new LinkedHashSet<String>();
            long captureStarted = System.currentTimeMillis();

            // Pass-1a: Zero-retransform JVMTI live inspection of protected AgentHookTargets
            DiskClassBytecodeProvider diskBytecodeProvider = new DiskClassBytecodeProvider();
            try{
                for(int i = 0; i < jvmtiTargets.size(); i++){
                    ScanControl.checkpoint();
                    Class<?> clazz = jvmtiTargets.get(i);
                    DetectionContext context = contexts.get(clazz);
                    DetectionResult detectionResult = detectionResults.get(clazz);
                    if(context == null || detectionResult == null){
                        continue;
                    }
                    try{
                        AgentInventoryService.HostHookAudit hostAudit = agentAudit.findHostHook(clazz);
                        if(hostAudit != null && hostAudit.getProbe() != null){
                            jvmtiProbedHosts.put(clazz, hostAudit);
                            detectionResult.setSha256(hostAudit.getProbe().getLiveMethodDigest());
                            applyJvmtiProbeFindings(context, detectionResult, hostAudit, hookHelperNames);
                        }
                    }catch (Throwable ignored){
                    }
                }

                // Pass-1b: Retransform bytecode capture for non-JVMTI candidates
                Map<Class<?>, byte[]> bytecodeByClass = captureBytecodeBatch(
                        ins, retransformTargets, options.classBudgetMs, options.bytecodeBatchSize);
                capturedBytecode.putAll(bytecodeByClass);
                LogUtils.progress("Bytecode capture completed, retransform captured: " + bytecodeByClass.size()
                        + ", jvmti readonly probed: " + jvmtiProbedHosts.size());

                for(Map.Entry<Class<?>, byte[]> entry: bytecodeByClass.entrySet()){
                    ScanControl.checkpoint();
                    Class<?> clazz = entry.getKey();
                    byte[] bytecode = entry.getValue();
                    DetectionContext context = contexts.get(clazz);
                    DetectionResult detectionResult = detectionResults.get(clazz);
                    if(context == null || detectionResult == null || bytecode == null || bytecode.length == 0){
                        continue;
                    }
                    context.setBytecode(bytecode);
                    detectionResult.setSha256(sha256(bytecode));
                    compareCodeSourceBytecode(context, clazz, bytecode, diskBytecodeProvider);
                    if(AgentHookTargets.isProtectedTarget(clazz)){
                        agentHookChain.detect(context, detectionResult);
                        hookHelperNames.addAll(AgentHookDetector.extractHelperClassNames(detectionResult));
                        checkDiskHookInFallbackMode(clazz, detectionResult, diskBytecodeProvider);
                    }
                    if(options.isDeep() || shouldBytecodeScan(detectionResult, options.bytecodeThreshold)
                            || runtimeComponentsByClass.containsKey(clazz)
                            || isStandardCandidateShape(clazz)
                            || hasSuspiciousTransformer(transformersByClass.get(clazz))){
                        bytecodeChain.detect(context, detectionResult);
                    }else if(options.isPayloadSweepAll()){
                        payloadChain.detect(context, detectionResult);
                    }
                }

                // Pass-2: Automatic follow-up capture of external POJO helper classes referenced by agent hooks
                if(!hookHelperNames.isEmpty()){
                    List<Class<?>> extraHelpers = new ArrayList<Class<?>>();
                    for(Class<?> clazz: contexts.keySet()){
                        if(hookHelperNames.contains(clazz.getName())
                                && !capturedBytecode.containsKey(clazz)
                                && !jvmtiProbedHosts.containsKey(clazz)
                                && canCaptureBytecode(ins, clazz)){
                            extraHelpers.add(clazz);
                        }
                    }
                    if(!extraHelpers.isEmpty()){
                        LogUtils.progress("Pass-2 external hook helper capture started: " + extraHelpers.size());
                        Map<Class<?>, byte[]> helperBytes = captureBytecodeBatch(
                                ins, extraHelpers, options.classBudgetMs, options.bytecodeBatchSize);
                        capturedBytecode.putAll(helperBytes);
                        options.totalCandidateCount += helperBytes.size();
                        for(Map.Entry<Class<?>, byte[]> entry: helperBytes.entrySet()){
                            ScanControl.checkpoint();
                            Class<?> clazz = entry.getKey();
                            byte[] bytecode = entry.getValue();
                            DetectionContext context = contexts.get(clazz);
                            DetectionResult detectionResult = detectionResults.get(clazz);
                            if(context == null || detectionResult == null || bytecode == null || bytecode.length == 0){
                                continue;
                            }
                            context.setBytecode(bytecode);
                            detectionResult.setSha256(sha256(bytecode));
                            compareCodeSourceBytecode(context, clazz, bytecode, diskBytecodeProvider);
                            bytecodeChain.detect(context, detectionResult);
                        }
                        LogUtils.progress("Pass-2 external hook helper capture completed: " + helperBytes.size());
                    }
                }

                options.captureElapsedMs = System.currentTimeMillis() - captureStarted;
                options.bytecodeCapturedCount = capturedBytecode.size() + jvmtiProbedHosts.size();

                // Pass-3: Final verification and threshold filtering
                int finalized = 0;
                for(Map.Entry<Class<?>, DetectionContext> entry: contexts.entrySet()){
                    ScanControl.checkpoint();
                    finalized += 1;
                    Class<?> clazz = entry.getKey();
                    DetectionContext context = entry.getValue();
                    DetectionResult detectionResult = detectionResults.get(clazz);
                    if(options.isDeep() && runtimeComponentsByClass.containsKey(clazz)
                            && !jvmtiProbedHosts.containsKey(clazz)){
                        context.setSuppressTrustedCodeSourceDiscount(!context.isCodeSourceBytecodeMatch());
                    }
                    finalChain.detect(context, detectionResult);
                    if(shouldReport(detectionResult, options.threshold)){
                        addResult(clazz, detectionResult, runtimeComponentsByClass.get(clazz), resultClasses, detectionResults);
                    }
                    if(shouldPrintProgress(finalized, contexts.size())){
                        LogUtils.progress("Final scoring: " + finalized + "/" + contexts.size() + ", reported: " + resultClasses.size());
                    }
                }
            }finally{
                diskBytecodeProvider.close();
            }
        }else{
            LogUtils.progress("Specific class scan mode enabled: " + name);
            if(loadedClassesNames.contains(name)){
                Class<?> clazz = findLoadedClass(loadedClasses, name);
                if(clazz != null){
                    options.scannedClassCount = 1;
                    DetectionResult detectionResult = scanClass(ins, clazz, outlookChain, bytecodeChain, agentHookChain,
                            finalChain, transformersByClass, runtimeComponentsByClass, capturedBytecode,
                            jvmtiProbedHosts, agentAudit, false, options.classBudgetMs, options.isDeep());
                    options.bytecodeCapturedCount = capturedBytecode.size() + jvmtiProbedHosts.size();
                    addResult(clazz, detectionResult, runtimeComponentsByClass.get(clazz), resultClasses, detectionResults);
                }
            }else if(name.contains("*")){
                Set<Class<?>> findClasses = SearchUtils.searchClass(ins, name, true, null);
                options.scannedClassCount = findClasses.size();
                for(Class<?> clazz: findClasses){
                    ScanControl.checkpoint();
                    DetectionResult detectionResult = scanClass(ins, clazz, outlookChain, bytecodeChain, agentHookChain,
                            finalChain, transformersByClass, runtimeComponentsByClass, capturedBytecode,
                            jvmtiProbedHosts, agentAudit, false, options.classBudgetMs, options.isDeep());
                    addResult(clazz, detectionResult, runtimeComponentsByClass.get(clazz), resultClasses, detectionResults);
                }
                options.bytecodeCapturedCount = capturedBytecode.size() + jvmtiProbedHosts.size();
            }else{
                LogUtils.logit("class name [" + name + "] not found in loaded classes");
            }
        }

        ScanCache cache = ScanCache.load(new File(agent_work_directory, "cache.json"));
        ScanControl.checkpoint();
        writeResults(resultClasses, detectionResults, runtimeComponentsByClass, capturedBytecode,
                jvmtiProbedHosts, agentAudit, cache, options);
        LogUtils.progress("JavaShellRadar scan completed, reported classes: " + resultClasses.size()
                + ", primary findings: " + options.primaryFindingCount);
    }

    private static void awaitDeepConfirmation(AgentOptions options, DeepCandidatePlanner.Plan plan){
        if(options == null || plan == null || options.deepForce || options.deepConfirmThreshold <= 0
                || plan.getTotalCandidates() <= options.deepConfirmThreshold){
            return;
        }
        ScanTask task;
        synchronized (SCAN_LOCK){
            task = activeScan;
        }
        String message = "deep scan planned " + plan.getTotalCandidates() + " bytecode captures, threshold "
                + options.deepConfirmThreshold + "; confirmation required";
        if(task != null){
            task.update("confirmation_required", message);
        }
        LogUtils.progress(message);
        File approvalFile = new File(PathUtils.getCurrentDirectory(), DEEP_APPROVAL_FILE);
        while(true){
            ScanControl.checkpoint();
            Properties properties = loadProperties(approvalFile);
            String approved = properties.getProperty("approved");
            if(approved != null){
                if("true".equalsIgnoreCase(approved)){
                    if(task != null){
                        task.update("running", "deep scan confirmed by user");
                    }
                    LogUtils.progress("Deep scan confirmed; bytecode capture continues");
                    return;
                }
                if(task != null){
                    task.cancelByUser("deep scan rejected or not approved");
                }
                throw new ScanCancelledException("deep scan rejected or not approved");
            }
            try{
                Thread.sleep(200L);
            }catch (InterruptedException interrupted){
                Thread.currentThread().interrupt();
                ScanControl.checkpoint();
            }
        }
    }

    private static Properties loadProperties(File file){
        Properties properties = new Properties();
        if(file == null || !file.isFile()){
            return properties;
        }
        FileInputStream input = null;
        try{
            input = new FileInputStream(file);
            properties.load(input);
        }catch (Throwable ignored){
        }finally{
            if(input != null){
                try{
                    input.close();
                }catch (IOException ignored){
                }
            }
        }
        return properties;
    }

    private static DetectionResult scanClass(Instrumentation ins, Class<?> clazz, DetectorChain outlookChain,
                                             DetectorChain bytecodeChain, DetectorChain agentHookChain,
                                             DetectorChain finalChain,
                                             Map<Class<?>, List<AgentInventoryService.TransformerRecord>> transformersByClass,
                                             Map<Class<?>, List<RuntimeComponentScanner.ComponentDescriptor>> runtimeComponentsByClass,
                                             Map<Class<?>, byte[]> capturedBytecode,
                                             Map<Class<?>, AgentInventoryService.HostHookAudit> jvmtiProbedHosts,
                                             AgentInventoryService.AgentAuditReport agentAudit,
                                             boolean defaultScan, long classBudgetMs, boolean deepMode){
        ScanControl.checkpoint();
        long started = System.currentTimeMillis();
        DetectionContext context = DetectionContext.fromClass(clazz);
        context.setModifiableClass(safeIsModifiable(ins, clazz));
        DetectionResult result = outlookChain.detect(context);
        DiskClassBytecodeProvider provider = new DiskClassBytecodeProvider();
        try{
            addAnnotationEvidence(context, result, clazz,
                    runtimeComponentsByClass == null ? null : runtimeComponentsByClass.get(clazz), provider);
            addTransformerEvidence(result, transformersByClass == null ? null : transformersByClass.get(clazz));
            addRuntimeComponentEvidence(result, runtimeComponentsByClass == null ? null : runtimeComponentsByClass.get(clazz));
            if(agentAudit != null && agentAudit.isJvmtiBytecodeReady() && AgentHookTargets.isProtectedTarget(clazz)){
                AgentInventoryService.HostHookAudit hostAudit = agentAudit.findHostHook(clazz);
                if(hostAudit != null && hostAudit.getProbe() != null){
                    if(jvmtiProbedHosts != null){
                        jvmtiProbedHosts.put(clazz, hostAudit);
                    }
                    result.setSha256(hostAudit.getProbe().getLiveMethodDigest());
                    applyJvmtiProbeFindings(context, result, hostAudit, new LinkedHashSet<String>());
                }
            }else if(shouldBytecodeScan(ins, clazz, result, defaultScan)){
                ScanControl.checkpoint();
                byte[] bytecode = captureBytecode(ins, clazz);
                ScanControl.checkpoint();
                context.setBytecode(bytecode);
                if(bytecode != null && bytecode.length > 0){
                    if(capturedBytecode != null){
                        capturedBytecode.put(clazz, bytecode);
                    }
                    result.setSha256(sha256(bytecode));
                    compareCodeSourceBytecode(context, clazz, bytecode, provider);
                    if(AgentHookTargets.isProtectedTarget(clazz)){
                        agentHookChain.detect(context, result);
                        checkDiskHookInFallbackMode(clazz, result, provider);
                    }
                    bytecodeChain.detect(context, result);
                }
            }
        }finally{
            provider.close();
        }
        if(deepMode && runtimeComponentsByClass != null && runtimeComponentsByClass.containsKey(clazz)
                && (jvmtiProbedHosts == null || !jvmtiProbedHosts.containsKey(clazz))){
            context.setSuppressTrustedCodeSourceDiscount(!context.isCodeSourceBytecodeMatch());
        }
        if(finalChain != null){
            finalChain.detect(context, result);
        }
        long elapsed = System.currentTimeMillis() - started;
        if(classBudgetMs > 0 && elapsed > classBudgetMs){
            LogUtils.logit("class scan over budget, name: " + TerminalTextEscaper.escape(safeClassName(clazz))
                    + ", elapsed(ms): " + elapsed + ", budget(ms): " + classBudgetMs);
        }
        return result;
    }

    private static void applyJvmtiProbeFindings(DetectionContext context, DetectionResult result,
                                                AgentInventoryService.HostHookAudit hostAudit,
                                                Set<String> hookHelperNames){
        if(context == null || result == null || hostAudit == null || hostAudit.getProbe() == null){
            return;
        }
        LiveBytecodeAnalyzer.ProbeReport probe = hostAudit.getProbe();
        // Benign APM/RASP coexistence: verified on-disk APM/RASP instrumentation without malicious
        // signals stays clean in the main suspicious table and is reported in the Agent audit section.
        if(hostAudit.getMode() == AgentInventoryService.AgentInjectionMode.BENIGN_APM_INSTRUMENTED){
            if(probe.isDiskCompared()){
                context.setCodeSourceBytecodeCompared(true);
                context.setCodeSourceBytecodeMatch(true);
                context.setSuppressTrustedCodeSourceDiscount(false);
            }
            return;
        }
        if(probe.isDiskCompared()){
            context.setCodeSourceBytecodeCompared(true);
            context.setCodeSourceBytecodeMatch(!probe.isLiveDiffersFromDisk());
            context.setSuppressTrustedCodeSourceDiscount(probe.isLiveDiffersFromDisk() || probe.isDiskHasAgentHook());
        }
        if(probe.isProtectedShortCircuitHook()){
            String helper = probe.getHelperClassNames().isEmpty()
                    ? "<unknown>" : probe.getHelperClassNames().get(0);
            result.addEvidence(new Evidence("agent-hook", "short-circuit-request-hook",
                    "Protected request hook " + probe.getClassName() + "." + probe.getProtectedMethod()
                            + " creates helper " + helper
                            + " and short-circuits through Object.equals(Object[]) (verified via JVMTI zero-retransform probe)",
                    RiskScore.HIGH, "agent.hook"));
            if(hookHelperNames != null){
                hookHelperNames.addAll(probe.getHelperClassNames());
            }
        }
        if(probe.isLiveDiffersFromDisk()){
            result.addEvidence(new Evidence("agent-hook", "jvmti-live-method-tampered",
                    "Live JVMTI method bytecode differs from on-disk class without retransform: "
                            + probe.getModifiedMethods(),
                    RiskScore.HIGH, "agent.hook"));
        }
        if(!probe.getInlineRiskyCalls().isEmpty()){
            result.addEvidence(new Evidence("agent-hook", "agent-hook-inline-sink",
                    "Protected host method invokes high-risk API inline (JVMTI probe): "
                            + probe.getInlineRiskyCalls(),
                    RiskScore.HIGH, "agent.hook"));
        }
        if(probe.isDiskHasAgentHook()){
            result.addEvidence(new Evidence("agent-hook", "agent-hook-disk-tampered",
                    "On-disk archive class for " + probe.getClassName()
                            + " is ALSO poisoned with an agent hook (Mode D); do not trust local JAR",
                    RiskScore.HIGH, "agent.hook"));
        }
    }

    private static void checkDiskHookInFallbackMode(Class<?> clazz, DetectionResult result,
                                                    DiskClassBytecodeProvider provider){
        if(clazz == null || result == null || provider == null){
            return;
        }
        DiskClassBytecodeProvider.Result disk = provider.read(clazz);
        if(disk.isFound() && LiveBytecodeAnalyzer.detectHookInClassBytes(clazz.getName(), disk.getBytecode())){
            result.addEvidence(new Evidence("agent-hook", "agent-hook-disk-tampered",
                    "On-disk archive class for " + clazz.getName()
                            + " is ALSO poisoned with an agent hook (Mode D); do not trust local JAR",
                    RiskScore.HIGH, "agent.hook"));
        }
    }

    private static void compareCodeSourceBytecode(DetectionContext context, Class<?> clazz, byte[] captured,
                                                   DiskClassBytecodeProvider provider){
        if(context == null || clazz == null || captured == null || captured.length == 0 || provider == null){
            return;
        }
        DiskClassBytecodeProvider.Result disk = provider.read(clazz);
        if(!disk.isFound()){
            return;
        }
        boolean equivalent = DiskClassBytecodeProvider.equivalent(captured, disk.getBytecode());
        context.setCodeSourceBytecodeCompared(true);
        context.setCodeSourceBytecodeMatch(equivalent);
        context.setSuppressTrustedCodeSourceDiscount(!equivalent);
    }

    private static void addAnnotationEvidence(DetectionContext context, DetectionResult result, Class<?> clazz,
                                              List<RuntimeComponentScanner.ComponentDescriptor> runtimeComponents,
                                              DiskClassBytecodeProvider provider){
        if(context == null || result == null || clazz == null || provider == null){
            return;
        }
        AnnotationDetector detector = new AnnotationDetector();
        DiskClassBytecodeProvider.Result disk = provider.read(clazz);
        if(disk.isFound()){
            byte[] previous = context.getBytecode();
            try{
                context.setBytecode(disk.getBytecode());
                detector.detect(context, result);
            }finally{
                context.setBytecode(previous);
            }
            if(result.getTags().contains("annotation")){
                return;
            }
        }
        if(result.getScore() > 0 || (runtimeComponents != null && !runtimeComponents.isEmpty())){
            detector.detect(context, result);
        }
    }

    private static void addTransformerEvidence(DetectionResult result, List<AgentInventoryService.TransformerRecord> records){
        if(result == null || records == null || records.isEmpty()){
            return;
        }
        int suspiciousTotal = 0;
        int suspiciousRetransformable = 0;
        StringBuilder sources = new StringBuilder();
        for(int i = 0; i < records.size(); i++){
            AgentInventoryService.TransformerRecord record = records.get(i);
            if(record == null || !record.isSuspiciousCandidate()){
                continue;
            }
            suspiciousTotal += 1;
            if(record.isRetransformable()){
                suspiciousRetransformable += 1;
            }
            if(sources.length() > 0){
                sources.append(", ");
            }
            sources.append(record.getManagerName()).append("@").append(record.getInstrumentationHash());
        }
        if(suspiciousTotal == 0){
            return;
        }
        if(suspiciousRetransformable > 0){
            result.addEvidence(new Evidence("transformer", "registered-retransformer",
                    "Class is registered as suspicious no-disk retransformable ClassFileTransformer, count: "
                            + suspiciousRetransformable + "/" + suspiciousTotal + ", managers: " + sources,
                    RETRANSFORMABLE_TRANSFORMER_SCORE, "transformer"));
        }else{
            result.addEvidence(new Evidence("transformer", "registered-transformer",
                    "Class is registered as suspicious no-disk ClassFileTransformer, count: "
                            + suspiciousTotal + ", managers: " + sources,
                    TRANSFORMER_SCORE, "transformer"));
        }
    }

    private static boolean hasSuspiciousTransformer(List<AgentInventoryService.TransformerRecord> records){
        if(records == null || records.isEmpty()){
            return false;
        }
        for(int i = 0; i < records.size(); i++){
            AgentInventoryService.TransformerRecord record = records.get(i);
            if(record != null && record.isSuspiciousCandidate()){
                return true;
            }
        }
        return false;
    }

    private static void addRuntimeComponentEvidence(DetectionResult result, List<RuntimeComponentScanner.ComponentDescriptor> descriptors){
        if(result == null || descriptors == null || descriptors.isEmpty()){
            return;
        }
        Set<String> scoredTypes = new HashSet<String>();
        boolean noLocationScored = false;
        boolean strongScored = false;
        for(int i = 0; i < descriptors.size(); i++){
            RuntimeComponentScanner.ComponentDescriptor descriptor = descriptors.get(i);
            if(descriptor == null){
                continue;
            }
            String typeKey = normalizeRuleName(descriptor.getType());
            int score = scoredTypes.contains(typeKey) || !descriptor.isNoCodeSource() ? 0 : RUNTIME_COMPONENT_SCORE;
            scoredTypes.add(typeKey);
            result.addEvidence(new Evidence("runtime-component", "registered-" + typeKey,
                    descriptor.describe(), score, "runtime.component"));
            if(descriptor.isNoCodeSource() && !noLocationScored && !isPlatformClass(result.getClassName())){
                result.addEvidence(new Evidence("runtime-component", "registered-no-codesource",
                        "Runtime registered component has no CodeSource: " + descriptor.describe(),
                        RUNTIME_COMPONENT_NO_LOCATION_SCORE, "runtime.component.no-location"));
                noLocationScored = true;
            }
            if(descriptor.isStrong() && !strongScored){
                result.addEvidence(new Evidence("runtime-component", "strong-runtime-hook",
                        "Runtime component is a strong hook shape: " + descriptor.describe(),
                        RUNTIME_COMPONENT_STRONG_SCORE, "runtime.component.strong"));
                strongScored = true;
            }
        }
    }

    private static void addResult(Class<?> clazz, DetectionResult detectionResult,
                                  List<RuntimeComponentScanner.ComponentDescriptor> runtimeComponents,
                                  List<Class<?>> resultClasses, Map<Class<?>, DetectionResult> detectionResults){
        String safeName = TerminalTextEscaper.escape(safeClassName(clazz));
        LogUtils.logit("[!] find suspicious class: [" + safeName + "]  class hashcode: ["
                + safeIdentityHash(clazz) + "]  ClassLoader: ["
                + TerminalTextEscaper.escape(safeClassLoaderName(clazz)) + "]  ClassLoader hashcode: ["
                + safeClassLoaderHash(clazz) + "]\n\n");
        FindingClassification classification = FindingClassification.classify(detectionResult, runtimeComponents);
        if(classification.isPrimaryFinding()){
            String prefix = detectionResult.getScore() >= RiskScore.HIGH ? "FOUND" : "REPORTED";
            LogUtils.progress(prefix + " " + detectionResult.getRiskLevel() + " behaviorScore="
                    + detectionResult.getScore() + " memoryConfidence=" + classification.getMemoryConfidence()
                    + " category=" + classification.getCategory() + " class=" + safeName);
        }else{
            LogUtils.progress("APP_RISK behaviorScore=" + detectionResult.getScore() + " memoryScore="
                    + classification.getMemoryScore() + " category=" + classification.getCategory()
                    + " class=" + safeName);
        }
        resultClasses.add(clazz);
        detectionResults.put(clazz, detectionResult);
    }

    private static void writeResults(List<Class<?>> resultClasses, Map<Class<?>, DetectionResult> detectionResults,
                                     Map<Class<?>, List<RuntimeComponentScanner.ComponentDescriptor>> runtimeComponentsByClass,
                                     Map<Class<?>, byte[]> capturedBytecode,
                                     Map<Class<?>, AgentInventoryService.HostHookAudit> jvmtiProbedHosts,
                                     AgentInventoryService.AgentAuditReport agentAudit,
                                     ScanCache cache, AgentOptions options){
        List<ReportItem> reportItems = prepareReportItems(resultClasses, detectionResults,
                runtimeComponentsByClass, capturedBytecode, jvmtiProbedHosts, cache);
        sortReportItems(reportItems);
        prepareReportGrouping(reportItems);
        int order = 1;

        String results = "All Suspicious Class    : " + reportItems.size() + "\n\n";
        String primaryLevel = "============================================================\nmemory threats and active runtime hooks : \n";
        String applicationLevel = "============================================================\ndisk-backed application risks : \n";
        StringBuilder markdown = new StringBuilder();
        StringBuilder primaryIndex = new StringBuilder();
        StringBuilder applicationIndex = new StringBuilder();
        List<String> jsonItems = new ArrayList<String>();
        Set<String> currentSha256 = new LinkedHashSet<String>();
        int highCount = 0;
        int criticalCount = 0;
        int primaryCount = 0;
        int applicationRiskCount = 0;
        int indexedFindingCount = 0;

        markdown.append("# JavaShellRadar 扫描结果\n\n");
        markdown.append("## 扫描摘要\n\n");
        markdown.append("| 项目 | 值 |\n");
        markdown.append("| --- | --- |\n");
        markdown.append("| 协议版本 | ").append(PROTOCOL_VERSION).append(" |\n");
        markdown.append("| 报告阈值 | ").append(options.threshold).append(" |\n");
        markdown.append("| 字节码扫描阈值 | ").append(options.bytecodeThreshold).append(" |\n");
        markdown.append("| 字节码捕获批次 | ").append(options.bytecodeBatchSize).append(" |\n");
        markdown.append("| 全局扫描超时(ms) | ").append(options.scanTimeoutMs).append(" |\n");
        markdown.append("| 扫描模式 | ").append(markdownEscape(options.scanMode)).append(" |\n");
        markdown.append("| 字节码采集方式 | `").append(markdownEscape(options.bytecodeCaptureMethod)).append("` |\n");
        markdown.append("| 采集副作用边界 | ").append(markdownEscape(options.captureSideEffectBoundary)).append(" |\n");
        markdown.append("| 已加载类总数 | ").append(options.loadedClassCount).append(" |\n");
        markdown.append("| 已扫描类数 | ").append(options.scannedClassCount).append(" |\n");
        markdown.append("| 已采集/探针核验类数 | ").append(options.bytecodeCapturedCount).append(" |\n");
        markdown.append("| Standard 候选数 | ").append(options.standardCandidateCount).append(" |\n");
        markdown.append("| 最终字节码候选数 | ").append(options.totalCandidateCount).append(" |\n");
        markdown.append("| Deep 新增候选数 | ").append(options.additionalCandidateCount).append(" |\n");
        markdown.append("| Deep 候选规划耗时(ms) | ").append(options.deepPlanningElapsedMs).append(" |\n");
        markdown.append("| 字节码捕获耗时(ms) | ").append(options.captureElapsedMs).append(" |\n");
        markdown.append("| Payload sweep | ").append(markdownEscape(options.payloadSweep)).append(" |\n");
        markdown.append("| 增量模式 | ").append(options.incremental).append(" |\n");
        markdown.append("| 可疑类数量 | ").append(resultClasses.size()).append(" |\n\n");

        appendAgentAuditMarkdownSection(markdown, agentAudit, options);

        for(ReportItem item: reportItems){
            ScanControl.checkpoint();
            Class<?> clazz = item.clazz;
            File classFile = item.classFile;
            File sourceFile = item.sourceFile;
            DetectionResult detectionResult = item.detectionResult;
            String level = detectionResult.getScore() >= RiskScore.HIGH ? "high" : "normal";
            if(detectionResult.getScore() >= RiskScore.HIGH){
                highCount += 1;
            }
            if(detectionResult.getScore() >= RiskScore.CRITICAL){
                criticalCount += 1;
            }
            String status = item.status;
            if(detectionResult.getSha256() != null && detectionResult.getSha256().length() > 0){
                currentSha256.add(detectionResult.getSha256());
            }
            WebShellProfile profile = item.profile;
            FindingClassification classification = item.classification;
            List<RuntimeComponentScanner.ComponentDescriptor> runtimeComponents = item.runtimeComponents;
            String safeName = TerminalTextEscaper.escape(safeClassName(clazz));
            String safeLocation = TerminalTextEscaper.escape(safe(detectionResult.getLocation()));
            String safeLoader = TerminalTextEscaper.escape(safeClassLoaderName(clazz));
            String safeSuper = TerminalTextEscaper.escape(safeSuperClassName(clazz));
            String safeIfaces = TerminalTextEscaper.escape(safeInterfaceNames(clazz));
            String safeRuntime = TerminalTextEscaper.escape(formatRuntimeComponents(runtimeComponents));
            String safeEvidence = TerminalTextEscaper.escape(formatEvidence(detectionResult));
            String tmp = String.format("order       : %d\nname        : %s\nrisk level  : %s\nscore       : %d\nlevel       : %s\ntype        : %s (%s)\nprofile     : entry=%s; loader=%s; crypto=%s; protocol=%s; context=%s\ntypeReasons : %s\nsha256      : %s\nstatus      : %s\ndecompile   : %s\nclassFile   : %s\nsourceFile  : %s\ncodeSource  : %s\nhashcode    : %s\nclassloader : %s\nsuperClass  : %s\ninterfaces  : %s\nruntime     : %s\nevidence    : %s\n\n",
                    order, safeName, level, detectionResult.getScore(), detectionResult.getRiskLevel(),
                    TerminalTextEscaper.escape(safe(profile.getPossibleType())),
                    TerminalTextEscaper.escape(safe(profile.getConfidence())),
                    TerminalTextEscaper.escape(safe(profile.getEntry())),
                    TerminalTextEscaper.escape(safe(profile.getLoader())),
                    TerminalTextEscaper.escape(safe(profile.getCrypto())),
                    TerminalTextEscaper.escape(safe(profile.getProtocol())),
                    TerminalTextEscaper.escape(safe(profile.getContext())),
                    TerminalTextEscaper.escape(safe(profile.reasonText())),
                    TerminalTextEscaper.escape(safe(detectionResult.getSha256())),
                    TerminalTextEscaper.escape(status),
                    TerminalTextEscaper.escape(item.decompileStatus),
                    TerminalTextEscaper.escape(classFile.getAbsolutePath()),
                    TerminalTextEscaper.escape(sourceFile.getAbsolutePath()),
                    safeLocation, safeIdentityHash(clazz), safeLoader, safeSuper, safeIfaces,
                    safeRuntime, safeEvidence);
            tmp = "category    : " + classification.getCategory()
                    + "\nfinding conf: " + classification.getFindingConfidence()
                    + "\nmemory conf : " + classification.getMemoryConfidence()
                    + "\nmemory score: " + classification.getMemoryScore() + "\n" + tmp;
            if(classification.isPrimaryFinding()){
                primaryLevel += tmp;
                primaryCount += 1;
                if(item.indexVisible){
                    appendMarkdownIndex(primaryIndex, order, clazz, detectionResult, status, profile,
                            runtimeComponents, classification, reportIndexSummary(item));
                    indexedFindingCount += 1;
                }
            }else{
                applicationLevel += tmp;
                applicationRiskCount += 1;
                if(item.indexVisible){
                    appendMarkdownIndex(applicationIndex, order, clazz, detectionResult, status, profile,
                            runtimeComponents, classification, reportIndexSummary(item));
                    indexedFindingCount += 1;
                }
            }
            jsonItems.add(toJsonItem(order, item));
            order += 1;
        }

        options.primaryFindingCount = primaryCount;
        options.applicationRiskCount = applicationRiskCount;
        options.highCount = highCount;
        options.criticalCount = criticalCount;
        options.reportedCount = reportItems.size();

        appendMarkdownIndexSection(markdown, "内存威胁与活动运行时入口", primaryIndex);
        appendMarkdownIndexSection(markdown, "磁盘一致的应用风险与注入器", applicationIndex);

        markdown.append("\n");
        markdown.append("## 风险统计\n\n");
        markdown.append("| 项目 | 数量 |\n");
        markdown.append("| --- | ---: |\n");
        markdown.append("| HIGH 及以上 | ").append(highCount).append(" |\n");
        markdown.append("| CRITICAL | ").append(criticalCount).append(" |\n");
        markdown.append("| 主报告发现 | ").append(primaryCount).append(" |\n");
        markdown.append("| 磁盘一致应用风险 | ").append(applicationRiskCount).append(" |\n");
        markdown.append("| 聚合后索引发现 | ").append(indexedFindingCount).append(" |\n\n");

        markdown.append("## 详情\n\n");
        order = 1;
        for(ReportItem item: reportItems){
            ScanControl.checkpoint();
            appendMarkdownDetail(markdown, order, item);
            order += 1;
        }

        LogUtils.logit(results + primaryLevel + applicationLevel);
        LogUtils.result(results + primaryLevel + applicationLevel);
        LogUtils.markdownResult(markdown.toString());
        if(options.writeJson){
            PathUtils.writeTextToFile(new File(agent_work_directory, "result.json"),
                    toJson(options, agentAudit, jsonItems));
        }
        cache.store(new File(agent_work_directory, "cache.json"), currentSha256);
        LogUtils.progress("Result written: " + new File(agent_work_directory, "result.md").getAbsolutePath());
    }

    private static List<ReportItem> prepareReportItems(List<Class<?>> resultClasses,
                                                       Map<Class<?>, DetectionResult> detectionResults,
                                                       Map<Class<?>, List<RuntimeComponentScanner.ComponentDescriptor>> runtimeComponentsByClass,
                                                       Map<Class<?>, byte[]> capturedBytecode,
                                                       Map<Class<?>, AgentInventoryService.HostHookAudit> jvmtiProbedHosts,
                                                       ScanCache cache){
        List<ReportItem> items = new ArrayList<ReportItem>();
        for(int i = 0; i < resultClasses.size(); i++){
            ScanControl.checkpoint();
            Class<?> clazz = resultClasses.get(i);
            byte[] bytes = capturedBytecode == null ? null : capturedBytecode.get(clazz);
            boolean jvmtiOnly = (bytes == null || bytes.length == 0)
                    && jvmtiProbedHosts != null && jvmtiProbedHosts.containsKey(clazz);
            String decompileState = writeCapturedArtifacts(clazz, bytes, jvmtiOnly);
            File classFile = PathUtils.getStorePath(clazz, true);
            File sourceFile = PathUtils.getStorePath(clazz, false);
            DetectionResult detectionResult = detectionResults == null ? null : detectionResults.get(clazz);
            if(detectionResult == null){
                detectionResult = new DetectionResult(DetectionContext.fromClass(clazz));
            }
            String status = cache == null ? "unknown" : cache.statusOf(detectionResult.getSha256());
            WebShellProfile profile = WebShellProfile.analyze(clazz, detectionResult, sourceFile);
            List<RuntimeComponentScanner.ComponentDescriptor> runtimeComponents = runtimeComponentsByClass == null ? null : runtimeComponentsByClass.get(clazz);
            FindingClassification classification = FindingClassification.classify(detectionResult, runtimeComponents, profile);
            items.add(new ReportItem(clazz, detectionResult, classFile, sourceFile, decompileState, status, profile,
                    runtimeComponents, classification, i));
        }
        return items;
    }

    private static void sortReportItems(List<ReportItem> items){
        Collections.sort(items, new Comparator<ReportItem>() {
            public int compare(ReportItem left, ReportItem right) {
                int value = compareDesc(classificationRank(left), classificationRank(right));
                if(value != 0) return value;
                value = compareDesc(noCodeSourceRank(left), noCodeSourceRank(right));
                if(value != 0) return value;
                value = compareDesc(entryRank(left), entryRank(right));
                if(value != 0) return value;
                value = compareDesc(scoreOf(left), scoreOf(right));
                if(value != 0) return value;
                value = compareDesc(behaviorRank(left), behaviorRank(right));
                if(value != 0) return value;
                value = compareDesc(runtimeRank(left), runtimeRank(right));
                if(value != 0) return value;
                value = compareAsc(traceRank(left), traceRank(right));
                if(value != 0) return value;
                value = safeClassName(left.clazz).compareTo(safeClassName(right.clazz));
                if(value != 0) return value;
                return compareAsc(left.originalOrder, right.originalOrder);
            }
        });
    }

    private static void prepareReportGrouping(List<ReportItem> items){
        Map<String, ReportItem> parentsByLoader = new LinkedHashMap<String, ReportItem>();
        for(ReportItem item: items){
            if(!isJspLoaderHelper(item)){
                parentsByLoader.put(safeClassName(item.clazz) + "|" + safeClassLoaderHash(item.clazz), item);
            }
        }

        Map<String, ReportItem> leaders = new LinkedHashMap<String, ReportItem>();
        for(ReportItem item: items){
            if(isJspLoaderHelper(item)){
                String className = safeClassName(item.clazz);
                String parentName = className.substring(0, className.indexOf('$'));
                ReportItem parent = parentsByLoader.get(parentName + "|" + safeClassLoaderHash(item.clazz));
                item.indexVisible = false;
                item.relatedTo = parentName;
                if(parent != null){
                    parent.relatedHelperCount += 1;
                    item.groupLeader = parent;
                }
                continue;
            }
            String sha256 = safe(item.detectionResult == null ? "" : item.detectionResult.getSha256());
            String key = safeClassName(item.clazz) + "|" + (sha256.length() > 0 ? sha256 : safeClassLoaderHash(item.clazz));
            item.reportGroupKey = key;
            ReportItem leader = leaders.get(key);
            if(leader == null){
                leaders.put(key, item);
                item.groupLeader = item;
                item.groupedItems.add(item);
            }else{
                item.indexVisible = false;
                item.relatedTo = safeClassName(leader.clazz);
                item.groupLeader = leader;
                leader.groupedItems.add(item);
            }
        }
        for(ReportItem leader: leaders.values()){
            leader.groupSize = leader.groupedItems.size();
            for(ReportItem member: leader.groupedItems){
                member.groupSize = leader.groupSize;
                member.reportGroupKey = leader.reportGroupKey;
            }
        }
    }

    private static boolean isJspLoaderHelper(ReportItem item){
        if(item == null || item.profile == null){
            return false;
        }
        return "JSP payload-loader helper".equals(item.profile.getPossibleType());
    }

    private static String reportIndexSummary(ReportItem item){
        if(item == null){
            return "";
        }
        List<String> values = new ArrayList<String>();
        if(item.groupSize > 1){
            values.add(item.groupSize + " loaded instances");
        }
        Set<String> contexts = new LinkedHashSet<String>();
        Set<String> runtime = new LinkedHashSet<String>();
        for(ReportItem member: item.groupedItems){
            String summary = summarizeRuntimeComponents(member.runtimeComponents);
            if(summary.length() > 0){
                runtime.add(summary);
            }
            collectRuntimeContexts(member.runtimeComponents, contexts);
        }
        if(contexts.size() > 1){
            values.add("contexts: " + joinValues(contexts, ", "));
        }
        if(runtime.size() > 1){
            values.add("runtime: " + joinValues(runtime, "; "));
        }
        if(item.relatedHelperCount > 0){
            values.add(item.relatedHelperCount + " related loader helper(s)");
        }
        return joinValues(values, "; ");
    }

    private static void collectRuntimeContexts(List<RuntimeComponentScanner.ComponentDescriptor> components,
                                               Set<String> contexts){
        if(components == null || contexts == null){
            return;
        }
        for(RuntimeComponentScanner.ComponentDescriptor descriptor: components){
            if(descriptor == null){
                continue;
            }
            String context = safe(descriptor.getContext());
            if(context.length() > 0){
                contexts.add(context);
            }
        }
    }

    private static String joinValues(Iterable<String> values, String separator){
        StringBuilder builder = new StringBuilder();
        for(String value: values){
            if(value == null || value.length() == 0){
                continue;
            }
            if(builder.length() > 0){
                builder.append(separator);
            }
            builder.append(value);
        }
        return builder.toString();
    }

    private static int compareDesc(int left, int right){
        if(left == right) return 0;
        return left > right ? -1 : 1;
    }

    private static int compareAsc(int left, int right){
        if(left == right) return 0;
        return left < right ? -1 : 1;
    }

    private static int scoreOf(ReportItem item){
        return item == null || item.detectionResult == null ? 0 : item.detectionResult.getScore();
    }

    private static int classificationRank(ReportItem item){
        if(item == null || item.classification == null){
            return 0;
        }
        return item.classification.isPrimaryFinding() ? 2 : 1;
    }

    private static int noCodeSourceRank(ReportItem item){
        if(item == null || item.detectionResult == null){
            return 0;
        }
        if(safe(item.detectionResult.getLocation()).length() == 0){
            return 2;
        }
        if(hasRuntimeNoCodeSource(item) || hasEvidenceRule(item.detectionResult, "location-none") || hasEvidenceRule(item.detectionResult, "registered-no-codesource")){
            return 1;
        }
        return 0;
    }

    private static int entryRank(ReportItem item){
        if(item == null){
            return 0;
        }
        if(item.profile != null && safe(item.profile.getEntry()).length() > 0){
            return 3;
        }
        if(hasRuntimeComponents(item)){
            return 3;
        }
        if(isEntryClass(item.clazz)){
            return 3;
        }
        if(hasEvidenceTag(item.detectionResult, "runtime.component")){
            return 2;
        }
        return 0;
    }

    private static int behaviorRank(ReportItem item){
        DetectionResult result = item == null ? null : item.detectionResult;
        if(result == null){
            return 0;
        }
        if(hasEvidenceTag(result, "behavior.tunnel") || hasEvidenceTag(result, "command")){
            return 3;
        }
        if(hasEvidenceTag(result, "payload") || hasEvidenceTag(result, "defineClass") || hasEvidenceTag(result, "bcel")){
            return 2;
        }
        if(hasEvidenceTag(result, "agent") || hasEvidenceTag(result, "transformer")){
            return 2;
        }
        if(hasEvidenceTag(result, "script")){
            return 1;
        }
        return 0;
    }

    private static int runtimeRank(ReportItem item){
        if(item == null || item.runtimeComponents == null || item.runtimeComponents.isEmpty()){
            return 0;
        }
        for(int i = 0; i < item.runtimeComponents.size(); i++){
            RuntimeComponentScanner.ComponentDescriptor descriptor = item.runtimeComponents.get(i);
            if(descriptor != null && descriptor.isStrong()){
                return 2;
            }
        }
        return 1;
    }

    private static int traceRank(ReportItem item){
        String className = item == null ? "" : safeClassName(item.clazz);
        if(className.startsWith("jdk.nashorn.internal.scripts.")
                || className.indexOf("$$Lambda$") >= 0
                || className.indexOf("$Proxy") >= 0
                || className.indexOf("$$EnhancerBy") >= 0
                || className.indexOf("$ByteBuddy$") >= 0){
            return 1;
        }
        return 0;
    }

    private static boolean hasRuntimeComponents(ReportItem item){
        return item != null && item.runtimeComponents != null && !item.runtimeComponents.isEmpty();
    }

    private static boolean hasRuntimeNoCodeSource(ReportItem item){
        if(item == null || item.runtimeComponents == null){
            return false;
        }
        for(int i = 0; i < item.runtimeComponents.size(); i++){
            RuntimeComponentScanner.ComponentDescriptor descriptor = item.runtimeComponents.get(i);
            if(descriptor != null && descriptor.isNoCodeSource()){
                return true;
            }
        }
        return false;
    }

    private static boolean hasEvidenceTag(DetectionResult result, String tag){
        return result != null && tag != null && result.getTags().contains(tag);
    }

    private static boolean hasEvidenceRule(DetectionResult result, String rule){
        if(result == null || rule == null){
            return false;
        }
        List<Evidence> evidenceList = result.getEvidenceList();
        for(int i = 0; i < evidenceList.size(); i++){
            Evidence evidence = evidenceList.get(i);
            if(rule.equals(evidence.getRuleName())){
                return true;
            }
        }
        return false;
    }

    private static boolean isEntryClass(Class<?> clazz){
        return assignable(clazz, "javax.servlet.Filter")
                || assignable(clazz, "jakarta.servlet.Filter")
                || assignable(clazz, "javax.servlet.Servlet")
                || assignable(clazz, "jakarta.servlet.Servlet")
                || assignable(clazz, "javax.servlet.ServletRequestListener")
                || assignable(clazz, "jakarta.servlet.ServletRequestListener")
                || assignable(clazz, "javax.servlet.ServletContextListener")
                || assignable(clazz, "jakarta.servlet.ServletContextListener")
                || assignable(clazz, "org.apache.catalina.Valve")
                || assignable(clazz, "com.tongweb.web.thor.Valve")
                || assignable(clazz, "com.tongweb.catalina.Valve")
                || assignable(clazz, "com.tongweb.container.Valve")
                || assignable(clazz, "com.tongweb.server.Valve")
                || assignable(clazz, "com.bes.enterprise.webtier.Valve")
                || assignable(clazz, "org.glassfish.web.valve.GlassFishValve")
                || assignable(clazz, "org.springframework.web.servlet.HandlerInterceptor")
                || assignable(clazz, "org.springframework.web.servlet.mvc.Controller")
                || assignable(clazz, "org.springframework.web.server.WebFilter")
                || assignable(clazz, "org.springframework.web.server.WebHandler")
                || assignable(clazz, "org.springframework.web.server.WebExceptionHandler")
                || assignable(clazz, "org.springframework.web.reactive.function.server.HandlerFunction")
                || assignable(clazz, "org.springframework.web.reactive.function.server.HandlerFilterFunction")
                || assignable(clazz, "org.springframework.web.reactive.socket.WebSocketHandler")
                || assignable(clazz, "io.netty.channel.ChannelHandler")
                || assignable(clazz, "reactor.netty.ChannelPipelineConfigurer")
                || assignable(clazz, "javax.websocket.Endpoint")
                || assignable(clazz, "jakarta.websocket.Endpoint")
                || assignable(clazz, "org.eclipse.jetty.server.Handler")
                || assignable(clazz, "org.eclipse.jetty.server.HttpConfiguration$Customizer")
                || assignable(clazz, "io.undertow.server.HttpHandler")
                || assignable(clazz, "com.opensymphony.xwork2.Action")
                || assignable(clazz, "org.apache.struts2.Action")
                || assignable(clazz, "org.apache.catalina.connector.CoyoteAdapter")
                || assignable(clazz, "org.apache.coyote.UpgradeProtocol")
                || assignable(clazz, "org.apache.coyote.http11.upgrade.InternalHttpUpgradeHandler")
                || assignable(clazz, "org.apache.dubbo.rpc.Filter")
                || assignable(clazz, "com.alibaba.dubbo.rpc.Filter");
    }

    private static boolean isStandardCandidateShape(Class<?> clazz){
        if(clazz == null || isPlatformClass(clazz.getName())){
            return false;
        }
        return assignable(clazz, "org.apache.catalina.Valve")
                || assignable(clazz, "com.tongweb.catalina.Valve")
                || assignable(clazz, "com.tongweb.container.Valve")
                || assignable(clazz, "com.tongweb.server.Valve")
                || assignable(clazz, "com.tongweb.web.thor.Valve")
                || assignable(clazz, "com.bes.enterprise.webtier.Valve")
                || assignable(clazz, "org.glassfish.web.valve.GlassFishValve")
                || assignable(clazz, "org.springframework.web.server.WebFilter")
                || assignable(clazz, "org.springframework.web.server.WebExceptionHandler")
                || assignable(clazz, "org.springframework.web.server.WebHandler")
                || assignable(clazz, "org.springframework.web.reactive.socket.WebSocketHandler")
                || assignable(clazz, "org.springframework.web.reactive.function.server.HandlerFunction")
                || assignable(clazz, "org.springframework.web.reactive.function.server.HandlerFilterFunction")
                || assignable(clazz, "org.springframework.web.servlet.HandlerInterceptor")
                || assignable(clazz, "java.lang.instrument.ClassFileTransformer");
    }

    private static boolean assignable(Class<?> clazz, String target){
        Class<?> current = clazz;
        while(current != null){
            if(target.equals(current.getName())){
                return true;
            }
            Class<?>[] interfaces = current.getInterfaces();
            for(int i = 0; i < interfaces.length; i++){
                if(interfaceMatches(interfaces[i], target)){
                    return true;
                }
            }
            current = current.getSuperclass();
        }
        return false;
    }

    private static boolean interfaceMatches(Class<?> type, String target){
        if(type == null){
            return false;
        }
        if(target.equals(type.getName())){
            return true;
        }
        Class<?>[] parents = type.getInterfaces();
        for(int i = 0; i < parents.length; i++){
            if(interfaceMatches(parents[i], target)){
                return true;
            }
        }
        return false;
    }

    private static String writeCapturedArtifacts(Class<?> clazz, byte[] bytecode, boolean jvmtiOnly){
        if(clazz == null){
            return "failed";
        }
        if(jvmtiOnly){
            return "not-applicable-jvmti-readonly";
        }
        if(bytecode == null || bytecode.length == 0){
            return "not-captured";
        }
        File classFile = PathUtils.getStorePath(clazz, true);
        File sourceFile = PathUtils.getStorePath(clazz, false);
        if(!classFile.exists() || classFile.length() <= 0){
            PathUtils.writeByteArrayToFile(classFile, bytecode);
        }
        if(sourceFile.exists() && sourceFile.length() > 0){
            return decompileStatus(sourceFile);
        }
        String source;
        boolean ok;
        try{
            source = Decompiler.decompile(classFile.getAbsolutePath(), null, false);
            if(source == null || source.trim().length() == 0
                    || "unknown".equals(source.trim())
                    || source.trim().startsWith("decompile failed:")){
                source = "decompile failed: empty decompiler output";
                ok = false;
            }else{
                ok = true;
            }
        }catch (Throwable e){
            source = "decompile failed: " + e.getClass().getName() + ": " + e.getMessage();
            ok = false;
        }
        try{
            PathUtils.writeByteArrayToFile(sourceFile, source.getBytes("UTF-8"));
        }catch (Throwable ignored){
            PathUtils.writeTextToFile(sourceFile, source);
        }
        LogUtils.logit("Store java: " + TerminalTextEscaper.escape(clazz.getName())
                + " to " + sourceFile.getAbsolutePath() + " (status=" + (ok ? "success" : "failed") + ")");
        return ok ? "success" : "failed";
    }

    private static DetectorChain buildOutlookDetectorChain(){
        return DefaultDetectorChains.outlookWithoutAnnotations();
    }

    private static DetectorChain buildBytecodeDetectorChain(){
        return DefaultDetectorChains.bytecode();
    }

    private static DetectorChain buildAgentHookDetectorChain(){
        return DefaultDetectorChains.agentHook();
    }

    private static DetectorChain buildPayloadDetectorChain(){
        return DefaultDetectorChains.payload();
    }

    private static DetectorChain buildFinalDetectorChain(){
        return DefaultDetectorChains.finalVerification();
    }

    private static boolean shouldReport(DetectionResult detectionResult, int threshold){
        return detectionResult != null && detectionResult.getScore() >= threshold;
    }

    private static boolean shouldBytecodeScan(Instrumentation ins, Class<?> clazz, DetectionResult result, boolean defaultScan){
        if(!canCaptureBytecode(ins, clazz)){
            return false;
        }
        if(shouldBytecodeScan(result, AgentOptions.DEFAULT_BYTECODE_THRESHOLD)){
            return true;
        }
        return !defaultScan;
    }

    private static boolean shouldBytecodeScan(DetectionResult result, int bytecodeThreshold){
        return result != null && result.getScore() >= bytecodeThreshold;
    }

    private static boolean canCaptureBytecode(Instrumentation ins, Class<?> clazz){
        if(clazz == null || clazz.isArray() || clazz.isPrimitive()){
            return false;
        }
        if(isGenuineJvmHiddenLambda(ins, clazz)){
            return false;
        }
        Boolean modifiable = safeIsModifiable(ins, clazz);
        return modifiable != null && modifiable.booleanValue();
    }

    private static Boolean safeIsModifiable(Instrumentation ins, Class<?> clazz){
        if(ins == null || clazz == null){
            return null;
        }
        try{
            return Boolean.valueOf(ins.isModifiableClass(clazz));
        }catch (Throwable ignored){
            return Boolean.FALSE;
        }
    }

    private static boolean isGenuineJvmHiddenLambda(Instrumentation ins, Class<?> clazz){
        if(clazz == null || clazz.getName() == null){
            return false;
        }
        if(ClassNameDetector.isHiddenClass(clazz)){
            return true;
        }
        String name = clazz.getName();
        if(name.indexOf("$$Lambda$") < 0){
            return false;
        }
        int marker = name.indexOf("$$Lambda$") + "$$Lambda$".length();
        int slash = name.indexOf('/', marker);
        if(slash < 0){
            return false;
        }
        for(int i = marker; i < slash; i++){
            char c = name.charAt(i);
            if(c < '0' || c > '9'){
                return false;
            }
        }
        Boolean modifiable = safeIsModifiable(ins, clazz);
        return modifiable != null && !modifiable.booleanValue();
    }

    private static boolean isInternalAgentClass(Class<?> clazz){
        if(clazz == null){
            return false;
        }
        String name = clazz.getName();
        return name.startsWith("com.rynez.javashellradar.detector.")
                || name.startsWith("com.rynez.javashellradar.agent.")
                || name.startsWith("com.rynez.javashellradar.shaded.")
                || name.startsWith("com.rynez.javashellkiller.arthas.agent.");
    }

    private static byte[] captureBytecode(Instrumentation ins, Class<?> clazz){
        ScanControl.checkpoint();
        Set<Class<?>> classes = new HashSet<Class<?>>();
        classes.add(clazz);
        BytecodeCaptureTransformer transformer = new BytecodeCaptureTransformer(classes);
        InstrumentationUtils.retransformClasses(ins, transformer, classes);
        ScanControl.checkpoint();
        return transformer.getBytecode(clazz);
    }

    private static Map<Class<?>, byte[]> captureBytecodeBatch(Instrumentation ins, List<Class<?>> classes, long classBudgetMs, int batchSize){
        Map<Class<?>, byte[]> bytecodeByClass = new LinkedHashMap<Class<?>, byte[]>();
        if(classes == null || classes.isEmpty()){
            return bytecodeByClass;
        }
        int effectiveBatchSize = batchSize <= 0 ? BYTECODE_BATCH_SIZE : batchSize;
        File captureLog = new File(new File(PathUtils.getCurrentDirectory(), "logs"), "bytecodeCapture.log");
        PathUtils.writeTextToFile(captureLog, "JavaShellRadar bytecode capture diagnostic log");
        for(int offset = 0; offset < classes.size(); offset += effectiveBatchSize){
            ScanControl.checkpoint();
            int end = Math.min(offset + effectiveBatchSize, classes.size());
            Set<Class<?>> batch = new LinkedHashSet<Class<?>>();
            for(int i = offset; i < end; i++){
                Class<?> clazz = classes.get(i);
                if(clazz != null){
                    batch.add(clazz);
                }
            }
            long started = System.currentTimeMillis();
            BytecodeCaptureTransformer transformer = new BytecodeCaptureTransformer(batch);
            boolean batchFailed = false;
            try{
                logBytecodeBatch(captureLog, offset, end, classes.size(), batch);
                if(effectiveBatchSize == 1 && !batch.isEmpty()){
                    LogUtils.progress("Bytecode capture class: " + describeRetransformClass(batch.iterator().next()));
                }
                ins.addTransformer(transformer, true);
                ins.retransformClasses(batch.toArray(new Class[batch.size()]));
                ScanControl.checkpoint();
            }catch (Throwable e){
                if(e instanceof ScanCancelledException){
                    throw (ScanCancelledException)e;
                }
                batchFailed = true;
                LogUtils.logit("batch retransformClasses error, fallback to single class, offset: " + offset + ", size: " + batch.size()
                        + ", error: " + e.getClass().getName() + ": " + e.getMessage());
                PathUtils.appendTextToFile(captureLog, "  batch error: " + e.getClass().getName() + ": " + e.getMessage());
            }finally{
                try{
                    ins.removeTransformer(transformer);
                }catch (Throwable ignored){
                }
            }
            if(batchFailed){
                for(Class<?> clazz: batch){
                    ScanControl.checkpoint();
                    byte[] bytecode = captureBytecode(ins, clazz);
                    if(bytecode != null && bytecode.length > 0){
                        bytecodeByClass.put(clazz, bytecode);
                    }
                }
            }else{
                for(Class<?> clazz: batch){
                    ScanControl.checkpoint();
                    byte[] bytecode = transformer.getBytecode(clazz);
                    if(bytecode != null && bytecode.length > 0){
                        bytecodeByClass.put(clazz, bytecode);
                    }
                }
            }
            long elapsed = System.currentTimeMillis() - started;
            if(classBudgetMs > 0 && batch.size() > 0 && elapsed > classBudgetMs * batch.size()){
                LogUtils.logit("bytecode sweep batch over budget, offset: " + offset + ", size: " + batch.size() + ", elapsed(ms): " + elapsed);
            }
            LogUtils.progress("Bytecode capture batch: " + end + "/" + classes.size() + ", captured: " + bytecodeByClass.size());
        }
        return bytecodeByClass;
    }

    private static void logBytecodeBatch(File captureLog, int offset, int end, int total, Set<Class<?>> batch){
        PathUtils.appendTextToFile(captureLog, "batch offset=" + offset + ", end=" + end + ", total=" + total + ", size=" + batch.size());
        for(Class<?> clazz: batch){
            PathUtils.appendTextToFile(captureLog, "  " + describeRetransformClass(clazz));
        }
    }

    private static String describeRetransformClass(Class<?> clazz){
        if(clazz == null){
            return "[null]";
        }
        String loaderName = "bootstrap";
        String loaderHash = "bootstrap";
        ClassLoader loader = clazz.getClassLoader();
        if(loader != null){
            loaderName = TerminalTextEscaper.escape(loader.getClass().getName());
            loaderHash = Integer.toHexString(System.identityHashCode(loader));
        }
        return TerminalTextEscaper.escape(clazz.getName()) + " | classHash=" + safeIdentityHash(clazz)
                + " | loader=" + loaderName + "@" + loaderHash;
    }

    private static boolean shouldPrintProgress(int current, int total){
        if(total <= 0){
            return false;
        }
        if(current == 1 || current == total){
            return true;
        }
        if(current % 1000 == 0){
            return true;
        }
        int step = Math.max(1, total / 10);
        return current % step == 0;
    }

    private static Class<?> findLoadedClass(Class<?>[] loadedClasses, String name){
        for(int i = 0; i < loadedClasses.length; i++){
            if(loadedClasses[i].getName().equals(name)){
                return loadedClasses[i];
            }
        }
        return null;
    }

    private static String classLoaderFilterCode(Class<?> clazz){
        ClassLoader classLoader = clazz.getClassLoader();
        if(classLoader == null){
            return null;
        }
        return Integer.toHexString(System.identityHashCode(classLoader));
    }

    static String safeIdentityHash(Object value){
        return value == null ? "0" : Integer.toHexString(System.identityHashCode(value));
    }

    private static String safeClassName(Class<?> clazz){
        return clazz == null ? "null" : clazz.getName();
    }

    private static String safeClassLoaderName(Class<?> clazz){
        if(clazz == null || clazz.getClassLoader() == null){
            return "bootstrap";
        }
        return clazz.getClassLoader().getClass().getName();
    }

    private static String safeClassLoaderHash(Class<?> clazz){
        if(clazz == null || clazz.getClassLoader() == null){
            return "bootstrap";
        }
        return Integer.toHexString(System.identityHashCode(clazz.getClassLoader()));
    }

    private static String safeSuperClassName(Class<?> clazz){
        if(clazz == null){
            return "";
        }
        try{
            Class<?> superClass = clazz.getSuperclass();
            return superClass == null ? "" : superClass.getName();
        }catch (Throwable ignored){
            return "[unknown]";
        }
    }

    private static String safeInterfaceNames(Class<?> clazz){
        if(clazz == null){
            return "";
        }
        try{
            Set<String> names = new LinkedHashSet<String>();
            collectInterfaceNames(clazz, names);
            if(names.isEmpty()){
                return "";
            }
            StringBuilder builder = new StringBuilder();
            for(String name: names){
                if(builder.length() > 0){
                    builder.append(", ");
                }
                builder.append(name);
            }
            return builder.toString();
        }catch (Throwable ignored){
            return "[unknown]";
        }
    }

    private static void collectInterfaceNames(Class<?> clazz, Set<String> names){
        Class<?> current = clazz;
        while(current != null && !"java.lang.Object".equals(current.getName())){
            Class<?>[] interfaces = current.getInterfaces();
            for(int i = 0; i < interfaces.length; i++){
                collectInterfaceName(interfaces[i], names);
            }
            current = current.getSuperclass();
        }
    }

    private static void collectInterfaceName(Class<?> interfaceClass, Set<String> names){
        if(interfaceClass == null){
            return;
        }
        names.add(interfaceClass.getName());
        Class<?>[] parents = interfaceClass.getInterfaces();
        for(int i = 0; i < parents.length; i++){
            collectInterfaceName(parents[i], names);
        }
    }

    private static String scanScopeDescription(String className){
        if(className == null || className.length() == 0 || "[unknown]".equals(className)){
            return "full";
        }
        return "class filter: " + className;
    }

    private static String safe(String value){
        return value == null ? "" : value;
    }

    private static String normalizeRuleName(String value){
        if(value == null || value.length() == 0){
            return "unknown";
        }
        StringBuilder builder = new StringBuilder();
        for(int i = 0; i < value.length(); i++){
            char c = value.charAt(i);
            if(c >= 'A' && c <= 'Z'){
                if(i > 0 && builder.length() > 0 && builder.charAt(builder.length() - 1) != '-'){
                    builder.append('-');
                }
                builder.append((char)(c - 'A' + 'a'));
            }else if(c >= 'a' && c <= 'z'){
                builder.append(c);
            }else if(c >= '0' && c <= '9'){
                builder.append(c);
            }else if(builder.length() > 0 && builder.charAt(builder.length() - 1) != '-'){
                builder.append('-');
            }
        }
        if(builder.length() == 0){
            return "unknown";
        }
        return builder.toString();
    }

    private static boolean isPlatformClass(String className){
        if(className == null){
            return false;
        }
        return className.startsWith("java.")
                || className.startsWith("javax.")
                || className.startsWith("sun.")
                || className.startsWith("com.sun.")
                || className.startsWith("jdk.")
                || className.startsWith("org.w3c.")
                || className.startsWith("org.xml.");
    }

    private static String formatEvidence(DetectionResult detectionResult){
        if(detectionResult == null || detectionResult.getEvidenceList().isEmpty()){
            return "";
        }
        StringBuilder builder = new StringBuilder();
        List<Evidence> evidenceList = detectionResult.getEvidenceList();
        for(int i = 0; i < evidenceList.size(); i++){
            Evidence evidence = evidenceList.get(i);
            if(i > 0){
                builder.append("; ");
            }
            builder.append(evidence.getDetectorName())
                    .append("/")
                    .append(evidence.getRuleName())
                    .append("(")
                    .append(evidence.getScore())
                    .append(")");
            if(evidence.getDescription() != null && evidence.getDescription().length() > 0){
                builder.append(": ").append(evidence.getDescription());
            }
        }
        return builder.toString();
    }

    private static void appendMarkdownIndexSection(StringBuilder markdown, String title, StringBuilder rows){
        markdown.append("## ").append(markdownEscape(title)).append("\n\n");
        markdown.append("| 序号 | 分类 | 行为等级 | 行为分 | 内存分 | 内存置信度 | 画像类型 | 画像置信度 | Runtime 注册 | 类名 | CodeSource | 聚合信息 |\n");
        markdown.append("| --- | --- | --- | ---: | ---: | --- | --- | --- | --- | --- | --- | --- |\n");
        if(rows == null || rows.length() == 0){
            markdown.append("|  |  |  | 0 | 0 |  |  |  |  |  |  |  |\n");
        }else{
            markdown.append(rows);
        }
        markdown.append("\n");
    }

    private static void appendMarkdownIndex(StringBuilder markdown, int order, Class<?> clazz,
                                            DetectionResult detectionResult, String status,
                                            WebShellProfile profile,
                                            List<RuntimeComponentScanner.ComponentDescriptor> runtimeComponents,
                                            FindingClassification classification,
                                            String groupingSummary){
        markdown.append("| ")
                .append(order)
                .append(" | ")
                .append(markdownEscape(classification.getCategory()))
                .append(" | ")
                .append(detectionResult.getRiskLevel())
                .append(" | ")
                .append(detectionResult.getScore())
                .append(" | ")
                .append(classification.getMemoryScore())
                .append(" | ")
                .append(markdownEscape(classification.getMemoryConfidence()))
                .append(" | ")
                .append(markdownEscape(profile.getPossibleType()))
                .append(" | ")
                .append(markdownEscape(profile.getConfidence()))
                .append(" | ")
                .append(markdownEscape(summarizeRuntimeComponents(runtimeComponents)))
                .append(" | `")
                .append(markdownEscape(safeClassName(clazz)))
                .append("` | ")
                .append(markdownEscape(safe(detectionResult.getLocation())))
                .append(" | ")
                .append(markdownEscape(safe(groupingSummary)))
                .append(" |\n");
    }

    private static void appendAgentAuditMarkdownSection(StringBuilder markdown,
                                                        AgentInventoryService.AgentAuditReport agentAudit,
                                                        AgentOptions options){
        markdown.append("## Agent 与 Transformer 审计摘要\n\n");
        if(agentAudit == null){
            markdown.append("未执行 Agent 与 Transformer 审计。\n\n");
            return;
        }
        List<AgentInventoryService.TransformerRecord> suspiciousTransformers = agentAudit.getSuspiciousTransformers();
        List<AgentInventoryService.TransformerRecord> benignApmTransformers = agentAudit.getBenignApmTransformers();
        List<AgentInventoryService.HostHookAudit> tamperedHosts = agentAudit.getTamperedHostHooks();
        List<AgentInventoryService.HostHookAudit> benignApmHosts = agentAudit.getBenignApmHostHooks();

        markdown.append("| 审计项 | 值 |\n");
        markdown.append("| --- | --- |\n");
        markdown.append("| JVMTI 只读字节码探针 | ").append(agentAudit.isJvmtiBytecodeReady()).append(" (`")
                .append(markdownEscape(agentAudit.getProbeStatus())).append("`) |\n");
        markdown.append("| 全 JVM InstrumentationImpl 盘点 | ").append(agentAudit.getInstrumentationCount())
                .append(" (fullJvm=").append(agentAudit.isFullJvmInventoryAvailable())
                .append(", walkMs=").append(agentAudit.getInstanceWalkMillis()).append(") |\n");
        markdown.append("| 已注册 Transformer 总数 | ").append(agentAudit.getTransformers().size()).append(" |\n");
        markdown.append("| 可疑无磁盘 Transformer 数 | ").append(suspiciousTransformers.size()).append(" |\n");
        markdown.append("| 已验盘良性 APM/RASP Transformer 数 | ").append(benignApmTransformers.size()).append(" |\n");
        markdown.append("| 已核验受保护宿主类数 | ").append(agentAudit.getHostHooks().size()).append(" |\n");
        markdown.append("| 检出篡改/投毒宿主类数 | ").append(tamperedHosts.size()).append(" |\n");
        markdown.append("| 良性 APM/RASP 插桩宿主类数 | ").append(benignApmHosts.size()).append(" |\n\n");

        if(!agentAudit.isJvmtiBytecodeReady()){
            markdown.append("> **采集边界提示**：当前平台未启用 JVMTI 原生只读探针，已降级为 `retransform-fallback`；Mode B 一次性注入 Hook 在降级模式下可能被 JVM 复原。\n\n");
        }

        if(!suspiciousTransformers.isEmpty()){
            markdown.append("### 可疑无磁盘 Transformer\n\n");
            markdown.append("| 序号 | 类名 | 信任分类 | 磁盘校验 | Retransformable | Inst Hash | ClassLoader |\n");
            markdown.append("| --- | --- | --- | --- | --- | --- | --- |\n");
            for(int i = 0; i < suspiciousTransformers.size(); i++){
                AgentInventoryService.TransformerRecord t = suspiciousTransformers.get(i);
                markdown.append("| ").append(i + 1)
                        .append(" | `").append(markdownEscape(t.getClassName())).append("`")
                        .append(" | ").append(markdownEscape(String.valueOf(t.getTrustCategory())))
                        .append(" | ").append(markdownEscape(String.valueOf(t.getDiskPresence())))
                        .append(" | ").append(t.isRetransformable())
                        .append(" | `").append(markdownEscape(t.getInstrumentationHash())).append("`")
                        .append(" | ").append(markdownEscape(t.getClassLoaderName())).append("@")
                        .append(markdownEscape(t.getClassLoaderHash())).append(" |\n");
            }
            markdown.append("\n");
        }

        if(!benignApmTransformers.isEmpty()){
            markdown.append("### 已识别良性 APM / RASP Transformer\n\n");
            markdown.append("| 序号 | 类名 | 磁盘校验 | Retransformable | CodeSource |\n");
            markdown.append("| --- | --- | --- | --- | --- |\n");
            for(int i = 0; i < benignApmTransformers.size(); i++){
                AgentInventoryService.TransformerRecord t = benignApmTransformers.get(i);
                markdown.append("| ").append(i + 1)
                        .append(" | `").append(markdownEscape(t.getClassName())).append("`")
                        .append(" | ").append(markdownEscape(String.valueOf(t.getDiskPresence())))
                        .append(" | ").append(t.isRetransformable())
                        .append(" | ").append(markdownEscape(safe(t.getCodeSourceLocation()))).append(" |\n");
            }
            markdown.append("\n");
        }

        if(!tamperedHosts.isEmpty() || !benignApmHosts.isEmpty()){
            markdown.append("### 受保护宿主类运行态核验\n\n");
            markdown.append("| 宿主类 | 审计模式 | 变更方法 | 短路 Helper | 内联高危调用 | 说明 |\n");
            markdown.append("| --- | --- | --- | --- | --- | --- |\n");
            for(int i = 0; i < tamperedHosts.size(); i++){
                AgentInventoryService.HostHookAudit h = tamperedHosts.get(i);
                LiveBytecodeAnalyzer.ProbeReport p = h.getProbe();
                String note = h.getMode() == AgentInventoryService.AgentInjectionMode.MODE_D_DISK_POISONED
                        ? "磁盘 JAR 已被投毒，不可信本地归档，请离线替换完整包"
                        : "运行态字节码存在非良性篡改";
                markdown.append("| `").append(markdownEscape(h.getClassName())).append("`")
                        .append(" | **").append(markdownEscape(String.valueOf(h.getMode()))).append("**")
                        .append(" | ").append(markdownEscape(joinValues(p.getModifiedMethods(), ", ")))
                        .append(" | ").append(markdownEscape(joinValues(p.getHelperClassNames(), ", ")))
                        .append(" | ").append(markdownEscape(joinValues(p.getInlineRiskyCalls(), ", ")))
                        .append(" | ").append(markdownEscape(note)).append(" |\n");
            }
            for(int i = 0; i < benignApmHosts.size(); i++){
                AgentInventoryService.HostHookAudit h = benignApmHosts.get(i);
                LiveBytecodeAnalyzer.ProbeReport p = h.getProbe();
                markdown.append("| `").append(markdownEscape(h.getClassName())).append("`")
                        .append(" | ").append(markdownEscape(String.valueOf(h.getMode())))
                        .append(" | ").append(markdownEscape(joinValues(p.getModifiedMethods(), ", ")))
                        .append(" |  |  | 仅命中已落盘良性 APM/RASP 调用，已自动豁免主报告误报 |\n");
            }
            markdown.append("\n");
        }
    }

    private static void appendMarkdownDetail(StringBuilder markdown, int order, ReportItem item){
        Class<?> clazz = item.clazz;
        DetectionResult detectionResult = item.detectionResult;
        File classFile = item.classFile;
        File sourceFile = item.sourceFile;
        String status = item.status;
        WebShellProfile profile = item.profile;
        List<RuntimeComponentScanner.ComponentDescriptor> runtimeComponents = item.runtimeComponents;
        FindingClassification classification = item.classification;
        markdown.append("### ")
                .append(order)
                .append(". `")
                .append(markdownEscape(safeClassName(clazz)))
                .append("`\n\n");
        markdown.append("| 项目 | 值 |\n");
        markdown.append("| --- | --- |\n");
        markdown.append("| 风险等级 | ").append(detectionResult.getRiskLevel()).append(" |\n");
        markdown.append("| 行为分 | ").append(detectionResult.getScore()).append(" |\n");
        markdown.append("| 发现分类 | ").append(markdownEscape(classification.getCategory())).append(" |\n");
        markdown.append("| 发现置信度 | ").append(markdownEscape(classification.getFindingConfidence())).append(" |\n");
        markdown.append("| 内存分 | ").append(classification.getMemoryScore()).append(" |\n");
        markdown.append("| 内存异常置信度 | ").append(markdownEscape(classification.getMemoryConfidence())).append(" |\n");
        if("disk-poisoned-agent-hook".equals(classification.getCategory())){
            markdown.append("| 处置提醒 | **磁盘 JAR 已被投毒，不可信本地归档，请离线核验并替换完整发行包** |\n");
        }
        markdown.append("| 状态 | ").append(markdownEscape(status)).append(" |\n");
        markdown.append("| SHA-256 | `").append(markdownEscape(safe(detectionResult.getSha256()))).append("` |\n");
        markdown.append("| Class 文件 | `").append(markdownEscape(classFile.getAbsolutePath())).append("` |\n");
        markdown.append("| 反编译源码 | `").append(markdownEscape(sourceFile.getAbsolutePath())).append("` |\n");
        markdown.append("| 反编译状态 | ").append(markdownEscape(item.decompileStatus)).append(" |\n");
        markdown.append("| CodeSource | ").append(markdownEscape(safe(detectionResult.getLocation()))).append(" |\n");
        markdown.append("| Hashcode | `").append(safeIdentityHash(clazz)).append("` |\n");
        markdown.append("| ClassLoader | ").append(markdownEscape(safeClassLoaderName(clazz))).append(" |\n");
        markdown.append("| 父类 | ").append(markdownEscape(safeSuperClassName(clazz))).append(" |\n");
        markdown.append("| 实现接口 | ").append(markdownEscape(safeInterfaceNames(clazz))).append(" |\n");
        markdown.append("\n");

        appendRuntimeComponents(markdown, runtimeComponents);

        markdown.append("#### 类型画像\n\n");
        markdown.append("| 项目 | 值 |\n");
        markdown.append("| --- | --- |\n");
        markdown.append("| 可能类型 | ").append(markdownEscape(profile.getPossibleType())).append(" |\n");
        markdown.append("| 画像置信度 | ").append(markdownEscape(profile.getConfidence())).append(" |\n");
        markdown.append("| 入口 | ").append(markdownEscape(profile.getEntry())).append(" |\n");
        markdown.append("| Loader | ").append(markdownEscape(profile.getLoader())).append(" |\n");
        markdown.append("| Crypto | ").append(markdownEscape(profile.getCrypto())).append(" |\n");
        markdown.append("| Protocol | ").append(markdownEscape(profile.getProtocol())).append(" |\n");
        markdown.append("| Context | ").append(markdownEscape(profile.getContext())).append(" |\n");
        markdown.append("| 画像依据 | ").append(markdownEscape(profile.reasonText())).append(" |\n");
        markdown.append("\n");

        markdown.append("| 检测器 | 规则 | 分值 | 标签 | 描述 |\n");
        markdown.append("| --- | --- | ---: | --- | --- |\n");
        List<Evidence> evidenceList = detectionResult.getEvidenceList();
        if(evidenceList.isEmpty()){
            markdown.append("|  |  | 0 |  |  |\n");
        }else{
            for(int i = 0; i < evidenceList.size(); i++){
                Evidence evidence = evidenceList.get(i);
                markdown.append("| ")
                        .append(markdownEscape(evidence.getDetectorName()))
                        .append(" | ")
                        .append(markdownEscape(evidence.getRuleName()))
                        .append(" | ")
                        .append(evidence.getScore())
                        .append(" | ")
                        .append(markdownEscape(evidence.getTag()))
                        .append(" | ")
                        .append(markdownEscape(evidence.getDescription()))
                        .append(" |\n");
            }
        }
        markdown.append("\n");
    }

    private static void appendRuntimeComponents(StringBuilder markdown, List<RuntimeComponentScanner.ComponentDescriptor> runtimeComponents){
        markdown.append("#### Runtime 注册信息\n\n");
        if(runtimeComponents == null || runtimeComponents.isEmpty()){
            markdown.append("未匹配到已支持的运行时注册入口。\n\n");
            return;
        }
        markdown.append("| 容器 | 类型 | 注册表 | Context | 名称 | 路径/映射/位置 | 强特征 | 无 CodeSource | 说明 |\n");
        markdown.append("| --- | --- | --- | --- | --- | --- | --- | --- | --- |\n");
        for(int i = 0; i < runtimeComponents.size(); i++){
            RuntimeComponentScanner.ComponentDescriptor descriptor = runtimeComponents.get(i);
            markdown.append("| ")
                    .append(markdownEscape(safe(descriptor.getContainer())))
                    .append(" | ")
                    .append(markdownEscape(safe(descriptor.getType())))
                    .append(" | ")
                    .append(markdownEscape(safe(descriptor.getRegistry())))
                    .append(" | ")
                    .append(markdownEscape(safe(descriptor.getContext())))
                    .append(" | ")
                    .append(markdownEscape(safe(descriptor.getName())))
                    .append(" | ")
                    .append(markdownEscape(safe(descriptor.getMapping())))
                    .append(" | ")
                    .append(descriptor.isStrong())
                    .append(" | ")
                    .append(descriptor.isNoCodeSource())
                    .append(" | ")
                    .append(markdownEscape(safe(descriptor.getDetail())))
                    .append(" |\n");
        }
        markdown.append("\n");
    }

    private static String summarizeRuntimeComponents(List<RuntimeComponentScanner.ComponentDescriptor> runtimeComponents){
        if(runtimeComponents == null || runtimeComponents.isEmpty()){
            return "";
        }
        StringBuilder builder = new StringBuilder();
        for(int i = 0; i < runtimeComponents.size(); i++){
            if(i > 0){
                builder.append("; ");
            }
            RuntimeComponentScanner.ComponentDescriptor descriptor = runtimeComponents.get(i);
            builder.append(safe(descriptor.getContainer()))
                    .append(" ")
                    .append(safe(descriptor.getType()));
            String mapping = descriptor.getMapping();
            String name = descriptor.getName();
            if(mapping != null && mapping.length() > 0 && mapping.charAt(0) == '#' && name != null && name.length() > 0){
                builder.append(" ").append(shortClassName(name)).append(" ").append(mapping);
            }else if(mapping != null && mapping.length() > 0){
                builder.append(" ").append(mapping);
            }else if(descriptor.getName() != null && descriptor.getName().length() > 0){
                builder.append(" ").append(shortClassName(descriptor.getName()));
            }
        }
        return builder.toString();
    }

    private static String shortClassName(String name){
        if(name == null || name.length() == 0){
            return "";
        }
        int index = name.lastIndexOf('.');
        if(index >= 0 && index + 1 < name.length()){
            return name.substring(index + 1);
        }
        return name;
    }

    private static String formatRuntimeComponents(List<RuntimeComponentScanner.ComponentDescriptor> runtimeComponents){
        if(runtimeComponents == null || runtimeComponents.isEmpty()){
            return "";
        }
        StringBuilder builder = new StringBuilder();
        for(int i = 0; i < runtimeComponents.size(); i++){
            if(i > 0){
                builder.append("; ");
            }
            builder.append(runtimeComponents.get(i).describe());
        }
        return builder.toString();
    }

    static String decompileStatus(File sourceFile){
        if(sourceFile == null || !sourceFile.isFile() || sourceFile.length() <= 0){
            return "failed";
        }
        String content = PathUtils.getFileContent(sourceFile);
        if(content == null){
            return "failed";
        }
        String trimmed = content.trim();
        if(trimmed.length() == 0
                || "unknown".equals(trimmed)
                || trimmed.startsWith("decompile failed:")){
            return "failed";
        }
        return "success";
    }

    static String markdownEscape(String value){
        if(value == null){
            return "";
        }
        StringBuilder builder = new StringBuilder(value.length() + 16);
        for(int i = 0; i < value.length(); i++){
            char c = value.charAt(i);
            if(c == '|'){
                builder.append("\\|");
            }else if(c == '`'){
                builder.append("\\`");
            }else if(c == '\r'){
                builder.append("<br>");
                if(i + 1 < value.length() && value.charAt(i + 1) == '\n'){
                    i++;
                }
            }else if(c == '\n'){
                builder.append("<br>");
            }else if(c == '\t'){
                builder.append("\\t");
            }else if(TerminalTextEscaper.isUnsafe(c)){
                appendUnicodeEscape(builder, c);
            }else{
                builder.append(c);
            }
        }
        return builder.toString();
    }

    private static void appendUnicodeEscape(StringBuilder builder, char c){
        builder.append("\\u")
                .append(HEX[(c >>> 12) & 0x0f])
                .append(HEX[(c >>> 8) & 0x0f])
                .append(HEX[(c >>> 4) & 0x0f])
                .append(HEX[c & 0x0f]);
    }

    private static String sha256(byte[] data){
        if(data == null){
            return null;
        }
        try{
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            byte[] hash = digest.digest(data);
            StringBuilder builder = new StringBuilder();
            for(int i = 0; i < hash.length; i++){
                int value = hash[i] & 0xff;
                if(value < 16){
                    builder.append('0');
                }
                builder.append(Integer.toHexString(value));
            }
            return builder.toString();
        }catch (Throwable ignored){
            return null;
        }
    }

    private static String toJson(AgentOptions options, AgentInventoryService.AgentAuditReport agentAudit,
                                 List<String> items){
        StringBuilder builder = new StringBuilder();
        builder.append("{\n");
        builder.append("  \"protocolVersion\": ").append(PROTOCOL_VERSION).append(",\n");
        builder.append("  \"observedAtMillis\": ").append(System.currentTimeMillis()).append(",\n");
        builder.append("  \"threshold\": ").append(options.threshold).append(",\n");
        builder.append("  \"bytecodeThreshold\": ").append(options.bytecodeThreshold).append(",\n");
        builder.append("  \"bytecodeBatchSize\": ").append(options.bytecodeBatchSize).append(",\n");
        builder.append("  \"scanTimeoutMs\": ").append(options.scanTimeoutMs).append(",\n");
        builder.append("  \"scanMode\": \"").append(jsonEscape(options.scanMode)).append("\",\n");
        builder.append("  \"loadedClassCount\": ").append(options.loadedClassCount).append(",\n");
        builder.append("  \"scannedClassCount\": ").append(options.scannedClassCount).append(",\n");
        builder.append("  \"bytecodeCapturedCount\": ").append(options.bytecodeCapturedCount).append(",\n");
        builder.append("  \"bytecodeCaptureMethod\": \"").append(jsonEscape(options.bytecodeCaptureMethod)).append("\",\n");
        builder.append("  \"captureSideEffectBoundary\": \"").append(jsonEscape(options.captureSideEffectBoundary)).append("\",\n");
        builder.append("  \"standardCandidateCount\": ").append(options.standardCandidateCount).append(",\n");
        builder.append("  \"totalCandidateCount\": ").append(options.totalCandidateCount).append(",\n");
        builder.append("  \"additionalCandidateCount\": ").append(options.additionalCandidateCount).append(",\n");
        builder.append("  \"deepPlanningElapsedMs\": ").append(options.deepPlanningElapsedMs).append(",\n");
        builder.append("  \"captureElapsedMs\": ").append(options.captureElapsedMs).append(",\n");
        builder.append("  \"candidatePlan\": \"").append(jsonEscape(options.candidatePlanSummary)).append("\",\n");
        builder.append("  \"payloadSweep\": \"").append(jsonEscape(options.payloadSweep)).append("\",\n");
        builder.append("  \"incremental\": ").append(options.incremental).append(",\n");
        builder.append("  \"primaryFindingCount\": ").append(options.primaryFindingCount).append(",\n");
        builder.append("  \"applicationRiskCount\": ").append(options.applicationRiskCount).append(",\n");
        builder.append("  \"highCount\": ").append(options.highCount).append(",\n");
        builder.append("  \"criticalCount\": ").append(options.criticalCount).append(",\n");
        builder.append("  \"agentAudit\": ");
        appendAgentAuditJson(builder, agentAudit);
        builder.append(",\n");
        builder.append("  \"results\": [\n");
        for(int i = 0; i < items.size(); i++){
            if(i > 0){
                builder.append(",\n");
            }
            builder.append(items.get(i));
        }
        builder.append("\n  ]\n");
        builder.append("}\n");
        return builder.toString();
    }

    private static void appendAgentAuditJson(StringBuilder builder, AgentInventoryService.AgentAuditReport audit){
        if(audit == null){
            builder.append("null");
            return;
        }
        builder.append("{\n");
        builder.append("    \"jvmtiBytecodeReady\": ").append(audit.isJvmtiBytecodeReady()).append(",\n");
        builder.append("    \"jvmtiInstanceReady\": ").append(audit.isJvmtiInstanceReady()).append(",\n");
        builder.append("    \"probeStatus\": \"").append(jsonEscape(audit.getProbeStatus())).append("\",\n");
        builder.append("    \"fullJvmInventoryAvailable\": ").append(audit.isFullJvmInventoryAvailable()).append(",\n");
        builder.append("    \"instanceWalkMillis\": ").append(audit.getInstanceWalkMillis()).append(",\n");
        builder.append("    \"instrumentationCount\": ").append(audit.getInstrumentationCount()).append(",\n");
        builder.append("    \"suspiciousTransformerCount\": ").append(audit.getSuspiciousTransformers().size()).append(",\n");
        builder.append("    \"benignApmTransformerCount\": ").append(audit.getBenignApmTransformers().size()).append(",\n");
        builder.append("    \"tamperedHostCount\": ").append(audit.getTamperedHostHooks().size()).append(",\n");
        builder.append("    \"benignApmHostCount\": ").append(audit.getBenignApmHostHooks().size()).append(",\n");
        builder.append("    \"transformers\": [");
        List<AgentInventoryService.TransformerRecord> transformers = audit.getTransformers();
        for(int i = 0; i < transformers.size(); i++){
            AgentInventoryService.TransformerRecord t = transformers.get(i);
            if(i > 0){
                builder.append(", ");
            }
            builder.append("{\"className\":\"").append(jsonEscape(safe(t.getClassName())))
                    .append("\",\"identityHash\":\"").append(jsonEscape(safe(t.getIdentityHash())))
                    .append("\",\"instrumentationHash\":\"").append(jsonEscape(safe(t.getInstrumentationHash())))
                    .append("\",\"currentRadarInstrumentation\":").append(t.isCurrentRadarInstrumentation())
                    .append(",\"manager\":\"").append(jsonEscape(safe(t.getManagerName())))
                    .append("\",\"managerIndex\":").append(t.getManagerIndex())
                    .append(",\"retransformable\":").append(t.isRetransformable())
                    .append(",\"classLoaderName\":\"").append(jsonEscape(safe(t.getClassLoaderName())))
                    .append("\",\"classLoaderHash\":\"").append(jsonEscape(safe(t.getClassLoaderHash())))
                    .append("\",\"codeSource\":\"").append(jsonEscape(safe(t.getCodeSourceLocation())))
                    .append("\",\"diskPresence\":\"").append(jsonEscape(String.valueOf(t.getDiskPresence())))
                    .append("\",\"trustCategory\":\"").append(jsonEscape(String.valueOf(t.getTrustCategory())))
                    .append("\",\"suspicious\":").append(t.isSuspiciousCandidate())
                    .append("}");
        }
        builder.append("],\n");
        builder.append("    \"hostHooks\": [");
        List<AgentInventoryService.HostHookAudit> hostHooks = audit.getHostHooks();
        for(int i = 0; i < hostHooks.size(); i++){
            AgentInventoryService.HostHookAudit h = hostHooks.get(i);
            LiveBytecodeAnalyzer.ProbeReport p = h.getProbe();
            if(i > 0){
                builder.append(", ");
            }
            builder.append("{\"className\":\"").append(jsonEscape(safe(h.getClassName())))
                    .append("\",\"classLoaderHash\":\"").append(jsonEscape(safe(h.getClassLoaderHash())))
                    .append("\",\"mode\":\"").append(jsonEscape(String.valueOf(h.getMode())))
                    .append("\",\"tampered\":").append(h.isTampered())
                    .append(",\"diskClassFound\":").append(h.isDiskClassFound())
                    .append(",\"liveMethodDigest\":\"").append(jsonEscape(p == null ? "" : safe(p.getLiveMethodDigest())))
                    .append("\",\"liveDiffersFromDisk\":").append(p != null && p.isLiveDiffersFromDisk())
                    .append(",\"diskHasAgentHook\":").append(p != null && p.isDiskHasAgentHook())
                    .append(",\"protectedShortCircuitHook\":").append(p != null && p.isProtectedShortCircuitHook())
                    .append(",\"modifiedMethods\":");
            appendStringArrayJson(builder, p == null ? null : p.getModifiedMethods());
            builder.append(",\"helperClassNames\":");
            appendStringArrayJson(builder, p == null ? null : p.getHelperClassNames());
            builder.append(",\"inlineRiskyCalls\":");
            appendStringArrayJson(builder, p == null ? null : p.getInlineRiskyCalls());
            builder.append("}");
        }
        builder.append("]\n");
        builder.append("  }");
    }

    private static void appendStringArrayJson(StringBuilder builder, List<String> values){
        builder.append("[");
        if(values != null){
            for(int i = 0; i < values.size(); i++){
                if(i > 0){
                    builder.append(", ");
                }
                builder.append("\"").append(jsonEscape(values.get(i))).append("\"");
            }
        }
        builder.append("]");
    }

    private static String toJsonItem(int order, ReportItem item){
        Class<?> clazz = item.clazz;
        DetectionResult detectionResult = item.detectionResult;
        File classFile = item.classFile;
        File sourceFile = item.sourceFile;
        String status = item.status;
        WebShellProfile profile = item.profile;
        List<RuntimeComponentScanner.ComponentDescriptor> runtimeComponents = item.runtimeComponents;
        FindingClassification classification = item.classification;
        StringBuilder builder = new StringBuilder();
        builder.append("    {\n");
        builder.append("      \"order\": ").append(order).append(",\n");
        builder.append("      \"className\": \"").append(jsonEscape(safeClassName(clazz))).append("\",\n");
        builder.append("      \"classHash\": \"").append(jsonEscape(safeIdentityHash(clazz))).append("\",\n");
        builder.append("      \"classLoaderName\": \"").append(jsonEscape(safeClassLoaderName(clazz))).append("\",\n");
        builder.append("      \"classLoaderHash\": \"").append(jsonEscape(safeClassLoaderHash(clazz))).append("\",\n");
        builder.append("      \"superClass\": \"").append(jsonEscape(safeSuperClassName(clazz))).append("\",\n");
        builder.append("      \"interfaces\": \"").append(jsonEscape(safeInterfaceNames(clazz))).append("\",\n");
        builder.append("      \"classFile\": \"").append(jsonEscape(classFile.getAbsolutePath())).append("\",\n");
        builder.append("      \"sourceFile\": \"").append(jsonEscape(sourceFile.getAbsolutePath())).append("\",\n");
        builder.append("      \"decompile\": \"").append(jsonEscape(item.decompileStatus)).append("\",\n");
        builder.append("      \"codeSource\": \"").append(jsonEscape(safe(detectionResult.getLocation()))).append("\",\n");
        builder.append("      \"sha256\": \"").append(jsonEscape(safe(detectionResult.getSha256()))).append("\",\n");
        builder.append("      \"score\": ").append(detectionResult.getScore()).append(",\n");
        builder.append("      \"level\": \"").append(detectionResult.getRiskLevel()).append("\",\n");
        builder.append("      \"category\": \"").append(jsonEscape(classification.getCategory())).append("\",\n");
        builder.append("      \"findingConfidence\": \"").append(jsonEscape(classification.getFindingConfidence())).append("\",\n");
        builder.append("      \"memoryScore\": ").append(classification.getMemoryScore()).append(",\n");
        builder.append("      \"memoryConfidence\": \"").append(jsonEscape(classification.getMemoryConfidence())).append("\",\n");
        builder.append("      \"primaryFinding\": ").append(classification.isPrimaryFinding()).append(",\n");
        builder.append("      \"status\": \"").append(jsonEscape(status)).append("\",\n");
        builder.append("      \"reportGroupKey\": \"").append(jsonEscape(safe(item.reportGroupKey))).append("\",\n");
        builder.append("      \"groupSize\": ").append(item.groupSize).append(",\n");
        builder.append("      \"indexVisible\": ").append(item.indexVisible).append(",\n");
        builder.append("      \"relatedTo\": \"").append(jsonEscape(safe(item.relatedTo))).append("\",\n");
        builder.append("      \"relatedHelperCount\": ").append(item.relatedHelperCount).append(",\n");
        builder.append("      \"profile\": {\n");
        builder.append("        \"possibleType\": \"").append(jsonEscape(profile.getPossibleType())).append("\",\n");
        builder.append("        \"confidence\": \"").append(jsonEscape(profile.getConfidence())).append("\",\n");
        builder.append("        \"confidenceKind\": \"profile-family\",\n");
        builder.append("        \"entry\": \"").append(jsonEscape(profile.getEntry())).append("\",\n");
        builder.append("        \"loader\": \"").append(jsonEscape(profile.getLoader())).append("\",\n");
        builder.append("        \"crypto\": \"").append(jsonEscape(profile.getCrypto())).append("\",\n");
        builder.append("        \"protocol\": \"").append(jsonEscape(profile.getProtocol())).append("\",\n");
        builder.append("        \"context\": \"").append(jsonEscape(profile.getContext())).append("\",\n");
        builder.append("        \"reasons\": [");
        List<String> reasons = profile.getReasons();
        for(int i = 0; i < reasons.size(); i++){
            if(i > 0){
                builder.append(", ");
            }
            builder.append("\"").append(jsonEscape(reasons.get(i))).append("\"");
        }
        builder.append("]\n");
        builder.append("      },\n");
        builder.append("      \"runtimeComponents\": ");
        appendRuntimeComponentsJson(builder, runtimeComponents);
        builder.append(",\n");
        builder.append("      \"evidence\": [");
        List<Evidence> evidenceList = detectionResult.getEvidenceList();
        for(int i = 0; i < evidenceList.size(); i++){
            Evidence evidence = evidenceList.get(i);
            if(i > 0){
                builder.append(", ");
            }
            builder.append("{\"detector\":\"").append(jsonEscape(evidence.getDetectorName()))
                    .append("\",\"rule\":\"").append(jsonEscape(evidence.getRuleName()))
                    .append("\",\"score\":").append(evidence.getScore())
                    .append(",\"tag\":\"").append(jsonEscape(evidence.getTag()))
                    .append("\",\"description\":\"").append(jsonEscape(evidence.getDescription())).append("\"}");
        }
        builder.append("]\n");
        builder.append("    }");
        return builder.toString();
    }

    private static void appendRuntimeComponentsJson(StringBuilder builder, List<RuntimeComponentScanner.ComponentDescriptor> runtimeComponents){
        builder.append("[");
        if(runtimeComponents != null){
            for(int i = 0; i < runtimeComponents.size(); i++){
                RuntimeComponentScanner.ComponentDescriptor descriptor = runtimeComponents.get(i);
                if(i > 0){
                    builder.append(", ");
                }
                builder.append("{\"container\":\"").append(jsonEscape(safe(descriptor.getContainer())))
                        .append("\",\"type\":\"").append(jsonEscape(safe(descriptor.getType())))
                        .append("\",\"registry\":\"").append(jsonEscape(safe(descriptor.getRegistry())))
                        .append("\",\"context\":\"").append(jsonEscape(safe(descriptor.getContext())))
                        .append("\",\"name\":\"").append(jsonEscape(safe(descriptor.getName())))
                        .append("\",\"mapping\":\"").append(jsonEscape(safe(descriptor.getMapping())))
                        .append("\",\"detail\":\"").append(jsonEscape(safe(descriptor.getDetail())))
                        .append("\",\"registryOwnerIdentity\":\"").append(jsonEscape(safe(descriptor.getRegistryOwnerIdentity())))
                        .append("\",\"componentIdentity\":\"").append(jsonEscape(safe(descriptor.getComponentIdentity())))
                        .append("\",\"noCodeSource\":").append(descriptor.isNoCodeSource())
                        .append(",\"strong\":").append(descriptor.isStrong())
                        .append("}");
            }
        }
        builder.append("]");
    }

    static String jsonEscape(String value){
        if(value == null){
            return "";
        }
        StringBuilder builder = new StringBuilder(value.length() + 16);
        for(int i = 0; i < value.length(); i++){
            char c = value.charAt(i);
            if(c == '\\'){
                builder.append("\\\\");
            }else if(c == '"'){
                builder.append("\\\"");
            }else if(c == '\b'){
                builder.append("\\b");
            }else if(c == '\f'){
                builder.append("\\f");
            }else if(c == '\n'){
                builder.append("\\n");
            }else if(c == '\r'){
                builder.append("\\r");
            }else if(c == '\t'){
                builder.append("\\t");
            }else if(c < 0x20){
                appendUnicodeEscape(builder, c);
            }else{
                builder.append(c);
            }
        }
        return builder.toString();
    }

    private static Map<Class<?>, List<AgentInventoryService.TransformerRecord>> groupTransformerRecordsByClass(
            List<AgentInventoryService.TransformerRecord> records){
        Map<Class<?>, List<AgentInventoryService.TransformerRecord>> grouped =
                new LinkedHashMap<Class<?>, List<AgentInventoryService.TransformerRecord>>();
        if(records == null){
            return grouped;
        }
        for(int i = 0; i < records.size(); i++){
            AgentInventoryService.TransformerRecord record = records.get(i);
            Class<?> transformerClass = record.getTransformerClass();
            if(transformerClass == null){
                continue;
            }
            List<AgentInventoryService.TransformerRecord> values = grouped.get(transformerClass);
            if(values == null){
                values = new ArrayList<AgentInventoryService.TransformerRecord>();
                grouped.put(transformerClass, values);
            }
            values.add(record);
        }
        return grouped;
    }

    private static void writeRegisteredTransformers(File file, AgentInventoryService.AgentAuditReport audit){
        StringBuilder builder = new StringBuilder();
        builder.append("[*] JVMTI Bytecode Probe: ").append(audit != null && audit.isJvmtiBytecodeReady())
                .append(" (").append(audit == null ? "unavailable" : TerminalTextEscaper.escape(audit.getProbeStatus())).append(")\n");
        builder.append("[*] InstrumentationImpl Count: ").append(audit == null ? 0 : audit.getInstrumentationCount())
                .append(" (fullJvm=").append(audit != null && audit.isFullJvmInventoryAvailable())
                .append(", walkMs=").append(audit == null ? -1L : audit.getInstanceWalkMillis()).append(")\n");
        builder.append("[*] Format: [index | transformer-class | transformer-hashcode | trustCategory | diskPresence | retransformable | inst-hash | manager | manager-index | classloader | classloader-hashcode | codeSource]\n");
        List<AgentInventoryService.TransformerRecord> records = audit == null ? null : audit.getTransformers();
        if(records == null || records.isEmpty()){
            builder.append("[empty]\n");
        }else{
            for(int i = 0; i < records.size(); i++){
                AgentInventoryService.TransformerRecord rec = records.get(i);
                builder.append(i + 1)
                        .append(" | ").append(TerminalTextEscaper.escape(safe(rec.getClassName())))
                        .append(" | ").append(safe(rec.getIdentityHash()))
                        .append(" | ").append(rec.getTrustCategory())
                        .append(" | ").append(rec.getDiskPresence())
                        .append(" | ").append(rec.isRetransformable())
                        .append(" | ").append(safe(rec.getInstrumentationHash()))
                        .append(" | ").append(safe(rec.getManagerName()))
                        .append(" | ").append(rec.getManagerIndex())
                        .append(" | ").append(TerminalTextEscaper.escape(safe(rec.getClassLoaderName())))
                        .append(" | ").append(safe(rec.getClassLoaderHash()))
                        .append(" | ").append(TerminalTextEscaper.escape(safe(rec.getCodeSourceLocation())))
                        .append("\n");
            }
        }
        PathUtils.writeTextToFile(file, builder.toString());
    }

    private static int countRuntimeComponents(Map<Class<?>, List<RuntimeComponentScanner.ComponentDescriptor>> components){
        if(components == null || components.isEmpty()){
            return 0;
        }
        int count = 0;
        for(List<RuntimeComponentScanner.ComponentDescriptor> descriptors : components.values()){
            if(descriptors != null){
                count += descriptors.size();
            }
        }
        return count;
    }

    private static void writeRuntimeComponents(File file, Map<Class<?>, List<RuntimeComponentScanner.ComponentDescriptor>> components){
        StringBuilder builder = new StringBuilder();
        builder.append("[*] Format: [index | component-type | class | class-hashcode | registry | context | name | mapping | classloader | classloader-hashcode | codeSource]\n");
        if(components == null || components.isEmpty()){
            builder.append("[empty]\n");
        }else{
            int index = 1;
            for(Map.Entry<Class<?>, List<RuntimeComponentScanner.ComponentDescriptor>> entry : components.entrySet()){
                Class<?> clazz = entry.getKey();
                List<RuntimeComponentScanner.ComponentDescriptor> descriptors = entry.getValue();
                if(descriptors == null || descriptors.isEmpty()){
                    continue;
                }
                for(int i = 0; i < descriptors.size(); i++){
                    RuntimeComponentScanner.ComponentDescriptor descriptor = descriptors.get(i);
                    builder.append(index++)
                            .append(" | ").append(descriptor.getType())
                            .append(" | ").append(safeClassName(clazz))
                            .append(" | ").append(clazz == null ? "" : Integer.toHexString(System.identityHashCode(clazz)))
                            .append(" | ").append(descriptor.getRegistry())
                            .append(" | ").append(descriptor.getContext())
                            .append(" | ").append(descriptor.getName())
                            .append(" | ").append(descriptor.getMapping())
                            .append(" | ").append(safeClassLoaderName(clazz))
                            .append(" | ").append(safeClassLoaderHash(clazz))
                            .append(" | ").append(clazz == null ? "" : safe(DetectionContext.fromClass(clazz).getLocation()))
                            .append("\n");
                }
            }
        }
        PathUtils.writeTextToFile(file, builder.toString());
    }

    private static void writeRuntimeDiscovery(File file, List<String> diagnostics){
        StringBuilder builder = new StringBuilder();
        if(diagnostics == null || diagnostics.isEmpty()){
            builder.append("[empty]\n");
        }else{
            for(int i = 0; i < diagnostics.size(); i++){
                builder.append(i + 1).append(" | ").append(diagnostics.get(i)).append("\n");
            }
        }
        PathUtils.writeTextToFile(file, builder.toString());
    }

    private static final class ScanTask implements Runnable {
        private final AgentOptions options;
        private final Instrumentation instrumentation;
        private final File outputDirectory;
        private final long startedAt = System.currentTimeMillis();
        private Thread worker;
        private Thread watchdog;
        private boolean started;
        private boolean terminal;

        private ScanTask(AgentOptions options, Instrumentation instrumentation, File outputDirectory) {
            this.options = options;
            this.instrumentation = instrumentation;
            this.outputDirectory = outputDirectory;
        }

        private void accept() {
            ScanStatusWriter.write(outputDirectory, "accepted", startedAt, 0L, false, "scan accepted");
        }

        private void start() {
            worker = new Thread(this, "javashellradar-scan-worker");
            worker.setDaemon(true);
            started = true;
            worker.start();
        }

        private boolean isRunning() {
            return started && worker != null && worker.isAlive();
        }

        public void run() {
            ScanControl.begin(Thread.currentThread(), options.scanTimeoutMs);
            ScanStatusWriter.write(outputDirectory, "running", startedAt, 0L, false, "scan running");
            startWatchdog();
            try {
                catchThief(options, instrumentation);
                ScanControl.checkpoint();
                finish("completed", false, "scan completed");
            } catch (ScanCancelledException cancelled) {
                finish("timed_out", true, cancelled.getMessage());
            } catch (Throwable error) {
                try {
                    LogUtils.logit("Scan failed: " + error.getClass().getName() + ": " + error.getMessage());
                } catch (Throwable ignored) {
                }
                finish("failed", true, error.getClass().getName() + ": " + safeMessage(error));
            } finally {
                if (watchdog != null) {
                    watchdog.interrupt();
                }
                ScanControl.end(Thread.currentThread());
                synchronized (SCAN_LOCK) {
                    if (activeScan == this) {
                        activeScan = null;
                    }
                }
            }
        }

        private void startWatchdog() {
            if (options.scanTimeoutMs <= 0L) {
                return;
            }
            watchdog = new Thread(new Runnable() {
                public void run() {
                    long deadline = startedAt + options.scanTimeoutMs;
                    while (!Thread.currentThread().isInterrupted()) {
                        long remaining = deadline - System.currentTimeMillis();
                        if (remaining <= 0L) {
                            if (worker != null && worker.isAlive()) {
                                finish("timed_out", true, "scan deadline exceeded; cancellation requested");
                                ScanControl.cancel(worker);
                            }
                            return;
                        }
                        try {
                            Thread.sleep(Math.min(remaining, 1000L));
                        } catch (InterruptedException ignored) {
                            Thread.currentThread().interrupt();
                            return;
                        }
                    }
                }
            }, "javashellradar-scan-watchdog");
            watchdog.setDaemon(true);
            watchdog.start();
        }

        private synchronized void finish(String state, boolean partial, String message) {
            if (terminal) {
                return;
            }
            terminal = true;
            Map<String, String> summary = new LinkedHashMap<String, String>();
            summary.put("reportedCount", String.valueOf(options.reportedCount));
            summary.put("primaryFindingCount", String.valueOf(options.primaryFindingCount));
            summary.put("applicationRiskCount", String.valueOf(options.applicationRiskCount));
            summary.put("highCount", String.valueOf(options.highCount));
            summary.put("criticalCount", String.valueOf(options.criticalCount));
            summary.put("tamperedHostCount", String.valueOf(options.tamperedHostCount));
            summary.put("benignApmHostCount", String.valueOf(options.benignApmHostCount));
            summary.put("suspiciousTransformerCount", String.valueOf(options.suspiciousTransformerCount));
            summary.put("jvmtiBytecodeReady", String.valueOf(options.jvmtiBytecodeReady));
            summary.put("bytecodeCaptureMethod", safe(options.bytecodeCaptureMethod));
            ScanStatusWriter.write(outputDirectory, state, startedAt, System.currentTimeMillis(), partial, message, summary);
        }

        private synchronized void update(String state, String message) {
            if (terminal) {
                return;
            }
            ScanStatusWriter.write(outputDirectory, state, startedAt, 0L, false, message);
        }

        private synchronized void cancelByUser(String message) {
            if (terminal) {
                return;
            }
            terminal = true;
            ScanStatusWriter.write(outputDirectory, "cancelled", startedAt, System.currentTimeMillis(), true, message);
        }

        private static String safeMessage(Throwable error) {
            if (error == null || error.getMessage() == null) {
                return "";
            }
            return error.getMessage();
        }
    }

    private static final class ReportItem {
        private final Class<?> clazz;
        private final DetectionResult detectionResult;
        private final File classFile;
        private final File sourceFile;
        private final String decompileStatus;
        private final String status;
        private final WebShellProfile profile;
        private final List<RuntimeComponentScanner.ComponentDescriptor> runtimeComponents;
        private final FindingClassification classification;
        private final int originalOrder;
        private boolean indexVisible = true;
        private String reportGroupKey = "";
        private int groupSize = 1;
        private int relatedHelperCount;
        private String relatedTo = "";
        private ReportItem groupLeader;
        private final List<ReportItem> groupedItems = new ArrayList<ReportItem>();

        private ReportItem(Class<?> clazz, DetectionResult detectionResult, File classFile, File sourceFile,
                           String decompileStatus, String status, WebShellProfile profile,
                           List<RuntimeComponentScanner.ComponentDescriptor> runtimeComponents,
                           FindingClassification classification, int originalOrder) {
            this.clazz = clazz;
            this.detectionResult = detectionResult;
            this.classFile = classFile;
            this.sourceFile = sourceFile;
            this.decompileStatus = decompileStatus == null ? "failed" : decompileStatus;
            this.status = status;
            this.profile = profile;
            this.runtimeComponents = runtimeComponents;
            this.classification = classification;
            this.originalOrder = originalOrder;
        }
    }

    private static final class AgentOptions {
        private static final int DEFAULT_BYTECODE_THRESHOLD = 10;
        private String className = "[unknown]";
        private int threshold = 30;
        private int bytecodeThreshold = DEFAULT_BYTECODE_THRESHOLD;
        private int bytecodeBatchSize = BYTECODE_BATCH_SIZE;
        private long classBudgetMs = 50L;
        private long scanTimeoutMs = 300L * 1000L;
        private String payloadSweep = "priority";
        private boolean writeJson = true;
        private boolean incremental = false;
        private String outputDir = "";
        private String scanMode = "standard";
        private boolean deepForce = false;
        private int deepConfirmThreshold = 512;
        private boolean noAgentWalk = false;
        private int loadedClassCount;
        private int scannedClassCount;
        private int bytecodeCapturedCount;
        private String bytecodeCaptureMethod = "retransform-fallback";
        private String captureSideEffectBoundary = "";
        private int standardCandidateCount;
        private int totalCandidateCount;
        private int additionalCandidateCount;
        private long captureElapsedMs;
        private long deepPlanningElapsedMs;
        private String candidatePlanSummary = "";
        private int reportedCount;
        private int primaryFindingCount;
        private int applicationRiskCount;
        private int highCount;
        private int criticalCount;
        private int tamperedHostCount;
        private int benignApmHostCount;
        private int suspiciousTransformerCount;
        private boolean jvmtiBytecodeReady;

        private boolean isPayloadSweepAll(){
            return "all".equalsIgnoreCase(payloadSweep);
        }

        private boolean isDeep(){
            return "deep".equalsIgnoreCase(scanMode);
        }

        private static AgentOptions parse(String agentArgs){
            AgentOptions options = new AgentOptions();
            if(agentArgs == null || agentArgs.length() == 0){
                return options;
            }
            String[] parts = agentArgs.split("\\|");
            if(parts.length > 0 && parts[0].length() > 0){
                options.className = parts[0];
            }
            for(int i = 1; i < parts.length; i++){
                String part = parts[i];
                int split = part.indexOf('=');
                if(split <= 0){
                    continue;
                }
                String key = part.substring(0, split);
                String value = part.substring(split + 1);
                if("threshold".equals(key)){
                    try{
                        options.threshold = Integer.parseInt(value);
                    }catch (Throwable ignored){
                        options.threshold = 30;
                    }
                }else if("bytecodeThreshold".equals(key)){
                    try{
                        options.bytecodeThreshold = Integer.parseInt(value);
                    }catch (Throwable ignored){
                        options.bytecodeThreshold = DEFAULT_BYTECODE_THRESHOLD;
                    }
                }else if("bytecodeBatchSize".equals(key)){
                    try{
                        options.bytecodeBatchSize = Integer.parseInt(value);
                        if(options.bytecodeBatchSize <= 0){
                            options.bytecodeBatchSize = BYTECODE_BATCH_SIZE;
                        }
                    }catch (Throwable ignored){
                        options.bytecodeBatchSize = BYTECODE_BATCH_SIZE;
                    }
                }else if("classBudgetMs".equals(key)){
                    try{
                        options.classBudgetMs = Long.parseLong(value);
                    }catch (Throwable ignored){
                        options.classBudgetMs = 50L;
                    }
                }else if("scanTimeoutMs".equals(key)){
                    try{
                        options.scanTimeoutMs = Long.parseLong(value);
                        if(options.scanTimeoutMs < 0L){
                            options.scanTimeoutMs = 300L * 1000L;
                        }
                    }catch (Throwable ignored){
                        options.scanTimeoutMs = 300L * 1000L;
                    }
                }else if("payloadSweep".equals(key)){
                    if("all".equalsIgnoreCase(value) || "priority".equalsIgnoreCase(value)){
                        options.payloadSweep = value.toLowerCase();
                    }else{
                        options.payloadSweep = "priority";
                    }
                }else if("json".equals(key)){
                    options.writeJson = !"false".equalsIgnoreCase(value);
                }else if("incremental".equals(key)){
                    options.incremental = "true".equalsIgnoreCase(value);
                }else if("outputDir".equals(key)){
                    options.outputDir = value;
                }else if("scanMode".equals(key)){
                    options.scanMode = "deep".equalsIgnoreCase(value) ? "deep" : "standard";
                }else if("deepForce".equals(key)){
                    options.deepForce = "true".equalsIgnoreCase(value);
                }else if("noAgentWalk".equals(key)){
                    options.noAgentWalk = "true".equalsIgnoreCase(value);
                }else if("deepConfirmThreshold".equals(key)){
                    try{
                        options.deepConfirmThreshold = Integer.parseInt(value);
                        if(options.deepConfirmThreshold < 0){
                            options.deepConfirmThreshold = 512;
                        }
                    }catch (Throwable ignored){
                        options.deepConfirmThreshold = 512;
                    }
                }
            }
            return options;
        }
    }

    private static final class ScanCache {
        private final Set<String> knownSha256 = new HashSet<String>();

        static ScanCache load(File file){
            ScanCache cache = new ScanCache();
            if(file == null || !file.exists()){
                return cache;
            }
            String content = PathUtils.getFileContent(file);
            int offset = 0;
            while(content != null){
                int index = content.indexOf("\"sha256\"", offset);
                if(index < 0){
                    break;
                }
                int colon = content.indexOf(':', index);
                int firstQuote = colon < 0 ? -1 : content.indexOf('"', colon + 1);
                int secondQuote = firstQuote < 0 ? -1 : content.indexOf('"', firstQuote + 1);
                if(firstQuote < 0 || secondQuote < 0){
                    break;
                }
                String sha = content.substring(firstQuote + 1, secondQuote);
                if(sha.length() > 0){
                    cache.knownSha256.add(sha);
                }
                offset = secondQuote + 1;
            }
            return cache;
        }

        String statusOf(String sha256){
            if(sha256 == null || sha256.length() == 0){
                return "unknown";
            }
            return knownSha256.contains(sha256) ? "known" : "new";
        }

        void store(File file, Set<String> currentSha256){
            StringBuilder builder = new StringBuilder();
            builder.append("{\n  \"classes\": [\n");
            int index = 0;
            for(String sha : currentSha256){
                if(index > 0){
                    builder.append(",\n");
                }
                builder.append("    {\"sha256\":\"").append(jsonEscape(sha)).append("\"}");
                index++;
            }
            builder.append("\n  ]\n}\n");
            PathUtils.writeTextToFile(file, builder.toString());
        }
    }
}
