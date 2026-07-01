package com.rynez.javashellradar.agent;

import com.rynez.javashellradar.agent.common.BytecodeCaptureTransformer;
import com.rynez.javashellradar.agent.utils.ClassUtils;
import com.rynez.javashellradar.agent.utils.InstrumentationUtils;
import com.rynez.javashellradar.agent.utils.LogUtils;
import com.rynez.javashellradar.agent.utils.PathUtils;
import com.rynez.javashellradar.agent.utils.SearchUtils;
import com.rynez.javashellradar.detector.DetectionContext;
import com.rynez.javashellradar.detector.DetectionResult;
import com.rynez.javashellradar.detector.DetectorChain;
import com.rynez.javashellradar.detector.Evidence;
import com.rynez.javashellradar.detector.rules.AccessorDetector;
import com.rynez.javashellradar.detector.rules.AnnotationDetector;
import com.rynez.javashellradar.detector.rules.ClassLoaderDetector;
import com.rynez.javashellradar.detector.rules.ClassNameDetector;
import com.rynez.javashellradar.detector.rules.CodeSourceVerifierDetector;
import com.rynez.javashellradar.detector.rules.FieldAccessDetector;
import com.rynez.javashellradar.detector.rules.InterfaceDetector;
import com.rynez.javashellradar.detector.rules.InvokeRuleDetector;
import com.rynez.javashellradar.detector.rules.LocationDetector;
import com.rynez.javashellradar.detector.rules.MethodHandleDetector;
import com.rynez.javashellradar.detector.rules.PackageNameDetector;
import com.rynez.javashellradar.detector.rules.PayloadConstantDetector;
import com.rynez.javashellradar.detector.rules.ProxyDetector;
import com.rynez.javashellradar.detector.rules.SuperClassDetector;
import com.rynez.javashellradar.detector.score.RiskScore;

import java.io.File;
import java.lang.instrument.ClassFileTransformer;
import java.lang.instrument.IllegalClassFormatException;
import java.lang.instrument.Instrumentation;
import java.security.MessageDigest;
import java.security.ProtectionDomain;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;


public class Agent {
    private static final int BYTECODE_BATCH_SIZE = 64;
    public static File agent_work_directory = null;

    public static void agentmain(String agentArgs, Instrumentation instrumentation) {
        catchThief(agentArgs, instrumentation);
        instrumentation.addTransformer(new DefineTransformer(), true);
    }


    static class DefineTransformer implements ClassFileTransformer {
        public byte[] transform(ClassLoader loader, String className, Class<?> classBeingRedefined, ProtectionDomain protectionDomain, byte[] classfileBuffer) throws IllegalClassFormatException {
            return classfileBuffer;
        }
    }


    private static synchronized void catchThief(String agentArgs, Instrumentation ins){
        AgentOptions options = AgentOptions.parse(agentArgs);
        String name = options.className;
        LogUtils.logit("Agent.jar is success attached");
        LogUtils.logit("Current Agent.jar Directory : " + PathUtils.getCurrentDirectory());
        LogUtils.logit("Prepared Dump class name    : " + name);
        LogUtils.logit("Report threshold            : " + options.threshold);
        LogUtils.logit("Bytecode threshold          : " + options.bytecodeThreshold);
        LogUtils.logit("Class scan budget(ms)       : " + options.classBudgetMs);
        LogUtils.logit("Payload sweep mode          : " + options.payloadSweep);

        List<Class<?>> resultClasses = new ArrayList<Class<?>>();
        Map<Class<?>, DetectionResult> detectionResults = new LinkedHashMap<Class<?>, DetectionResult>();
        DetectorChain outlookChain = buildOutlookDetectorChain();
        DetectorChain bytecodeChain = buildBytecodeDetectorChain();
        DetectorChain finalChain = buildFinalDetectorChain();

        Class<?>[] loadedClasses = ins.getAllLoadedClasses();
        LogUtils.logit("Found All Loaded Classes    : " + loadedClasses.length);
        List<String> loadedClassesNames = new ArrayList<String>();
        for(Class<?> cls: loadedClasses){
            loadedClassesNames.add(cls.getName());
        }

        agent_work_directory = new File(PathUtils.getCurrentDirectory());
        File allLoadedClassFile = new File(new File(agent_work_directory, "logs"), "allLoadedClasses.txt");
        LogUtils.logit("Prepared Store All Loaded Classes Name ...");
        PathUtils.appendTextToFile(allLoadedClassFile, "[*] Format: [classname | class-hashcode | classloader | classloader-hashcode]\n");
        ClassUtils.storeAllLoadedClassesName(allLoadedClassFile, loadedClasses);
        LogUtils.logit("All Loaded Classes Name Store in : " + allLoadedClassFile.getAbsolutePath());

        if(name.equals("[unknown]")){
            Map<Class<?>, DetectionContext> contexts = new LinkedHashMap<Class<?>, DetectionContext>();
            List<Class<?>> bytecodeTargets = new ArrayList<Class<?>>();
            for(Class<?> clazz: loadedClasses){
                if(isInternalAgentClass(clazz)){
                    continue;
                }
                DetectionContext context = DetectionContext.fromClass(clazz);
                DetectionResult detectionResult = outlookChain.detect(context);
                contexts.put(clazz, context);
                detectionResults.put(clazz, detectionResult);
                if(canCaptureBytecode(ins, clazz) && (shouldBytecodeScan(detectionResult, options.bytecodeThreshold) || options.isPayloadSweepAll())){
                    bytecodeTargets.add(clazz);
                }
            }

            LogUtils.logit("Prepared priority bytecode scan classes: " + bytecodeTargets.size());
            DetectorChain payloadChain = buildPayloadDetectorChain();
            Map<Class<?>, byte[]> bytecodeByClass = captureBytecodeBatch(ins, bytecodeTargets, options.classBudgetMs);
            for(Map.Entry<Class<?>, DetectionContext> entry: contexts.entrySet()){
                Class<?> clazz = entry.getKey();
                DetectionContext context = entry.getValue();
                DetectionResult detectionResult = detectionResults.get(clazz);
                byte[] bytecode = bytecodeByClass.get(clazz);
                if(bytecode != null && bytecode.length > 0){
                    context.setBytecode(bytecode);
                    detectionResult.setSha256(sha256(bytecode));
                    if(shouldBytecodeScan(detectionResult, options.bytecodeThreshold)){
                        bytecodeChain.detect(context, detectionResult);
                    }else if(options.isPayloadSweepAll()){
                        payloadChain.detect(context, detectionResult);
                    }
                }
                finalChain.detect(context, detectionResult);
                if(shouldReport(detectionResult, options.threshold)){
                    addResult(ins, clazz, detectionResult, resultClasses, detectionResults);
                }
            }
        }else{
            if(loadedClassesNames.contains(name)){
                Class<?> clazz = findLoadedClass(loadedClasses, name);
                if(clazz != null){
                    DetectionResult detectionResult = scanClass(ins, clazz, outlookChain, bytecodeChain, finalChain, false, options.classBudgetMs);
                    addResult(ins, clazz, detectionResult, resultClasses, detectionResults);
                    ClassUtils.dumpClass(ins, clazz.getName(), false, classLoaderFilterCode(clazz));
                }
            }else if(name.contains("*")){
                Set<Class<?>> findClasses = SearchUtils.searchClass(ins, name, true, null);
                for(Class<?> clazz: findClasses){
                    DetectionResult detectionResult = scanClass(ins, clazz, outlookChain, bytecodeChain, finalChain, false, options.classBudgetMs);
                    addResult(ins, clazz, detectionResult, resultClasses, detectionResults);
                    ClassUtils.dumpClass(ins, clazz.getName(), false, classLoaderFilterCode(clazz));
                }
            }else{
                LogUtils.logit("class name [" + name + "] not found in loaded classes");
            }
        }

        ScanCache cache = ScanCache.load(new File(agent_work_directory, "cache.json"));
        writeResults(resultClasses, detectionResults, cache, options);
    }

    private static DetectionResult scanClass(Instrumentation ins, Class<?> clazz, DetectorChain outlookChain, DetectorChain bytecodeChain, DetectorChain finalChain, boolean defaultScan, long classBudgetMs){
        long started = System.currentTimeMillis();
        DetectionContext context = DetectionContext.fromClass(clazz);
        DetectionResult result = outlookChain.detect(context);
        if(shouldBytecodeScan(ins, clazz, result, defaultScan)){
            byte[] bytecode = captureBytecode(ins, clazz);
            context.setBytecode(bytecode);
            if(bytecode != null && bytecode.length > 0){
                result.setSha256(sha256(bytecode));
                bytecodeChain.detect(context, result);
            }
        }
        if(finalChain != null){
            finalChain.detect(context, result);
        }
        long elapsed = System.currentTimeMillis() - started;
        if(classBudgetMs > 0 && elapsed > classBudgetMs){
            LogUtils.logit("class scan over budget, name: " + safeClassName(clazz) + ", elapsed(ms): " + elapsed + ", budget(ms): " + classBudgetMs);
        }
        return result;
    }

    private static void addResult(Instrumentation ins, Class<?> clazz, DetectionResult detectionResult, List<Class<?>> resultClasses, Map<Class<?>, DetectionResult> detectionResults){
        LogUtils.logit("[!] find suspicious class: [" + safeClassName(clazz) + "]  class hashcode: [" + Integer.toHexString(clazz.hashCode()) + "]  ClassLoader: [" + safeClassLoaderName(clazz) + "]  ClassLoader hashcode: [" + safeClassLoaderHash(clazz) + "]\n\n");
        resultClasses.add(clazz);
        detectionResults.put(clazz, detectionResult);
        ClassUtils.dumpClass(ins, clazz.getName(), false, classLoaderFilterCode(clazz));
    }

    private static void writeResults(List<Class<?>> resultClasses, Map<Class<?>, DetectionResult> detectionResults, ScanCache cache, AgentOptions options){
        int order = 1;

        String results = "All Suspicious Class    : " + resultClasses.size() + "\n\n";
        String highLevel = "============================================================\nhigh risk level Class   : \n";
        String normalLevel = "============================================================\nnormal risk level Class : \n";
        List<String> jsonItems = new ArrayList<String>();
        Set<String> currentSha256 = new LinkedHashSet<String>();

        for(Class<?> clazz: resultClasses){
            File dumpPath = PathUtils.getStorePath(clazz, false);
            DetectionResult detectionResult = detectionResults.get(clazz);
            if(detectionResult == null){
                detectionResult = new DetectionResult(DetectionContext.fromClass(clazz));
            }
            String level = detectionResult.getScore() >= RiskScore.HIGH ? "high" : "normal";
            String status = cache.statusOf(detectionResult.getSha256());
            if(detectionResult.getSha256() != null && detectionResult.getSha256().length() > 0){
                currentSha256.add(detectionResult.getSha256());
            }
            String tmp = "";
            try{
                tmp = String.format("order       : %d\nname        : %s\nrisk level  : %s\nscore       : %d\nlevel       : %s\nsha256      : %s\nstatus      : %s\nlocation    : %s\ncodeSource  : %s\nhashcode    : %s\nclassloader : %s\nextends     : %s\nevidence    : %s\n\n", order, clazz.getName(), level, detectionResult.getScore(), detectionResult.getRiskLevel(), safe(detectionResult.getSha256()), status, dumpPath.getAbsolutePath(), safe(detectionResult.getLocation()), Integer.toHexString(clazz.hashCode()), safeClassLoaderName(clazz), clazz.getClassLoader(), formatEvidence(detectionResult));
            }catch (Throwable e){
                tmp = String.format("order       : %d\nname        : %s\nrisk level  : %s\nscore       : %d\nlevel       : %s\nsha256      : %s\nstatus      : %s\nlocation    : %s\ncodeSource  : %s\nhashcode    : %s\nclassloader : %s\nextends     : [unknown]\nevidence    : %s\n\n", order, safeClassName(clazz), level, detectionResult.getScore(), detectionResult.getRiskLevel(), safe(detectionResult.getSha256()), status, dumpPath.getAbsolutePath(), safe(detectionResult.getLocation()), Integer.toHexString(clazz.hashCode()), safeClassLoaderName(clazz), formatEvidence(detectionResult));
            }
            if(level.equals("high")){
                highLevel += tmp;
            }else{
                normalLevel += tmp;
            }
            jsonItems.add(toJsonItem(order, clazz, detectionResult, dumpPath, status));
            order += 1;
        }

        LogUtils.logit(results + highLevel + normalLevel);
        LogUtils.result(results + highLevel + normalLevel);
        if(options.writeJson){
            PathUtils.writeTextToFile(new File(agent_work_directory, "result.json"), toJson(options, jsonItems));
        }
        cache.store(new File(agent_work_directory, "cache.json"), currentSha256);
    }

    private static DetectorChain buildOutlookDetectorChain(){
        return new DetectorChain()
                .addDetector(new PackageNameDetector())
                .addDetector(new ClassNameDetector())
                .addDetector(new LocationDetector())
                .addDetector(new ClassLoaderDetector())
                .addDetector(new AnnotationDetector())
                .addDetector(new InterfaceDetector())
                .addDetector(new SuperClassDetector());
    }

    private static DetectorChain buildBytecodeDetectorChain(){
        return new DetectorChain()
                .addDetector(new PayloadConstantDetector())
                .addDetector(new InvokeRuleDetector())
                .addDetector(new FieldAccessDetector())
                .addDetector(new MethodHandleDetector())
                .addDetector(new AccessorDetector())
                .addDetector(new ProxyDetector());
    }

    private static DetectorChain buildPayloadDetectorChain(){
        return new DetectorChain()
                .addDetector(new PayloadConstantDetector());
    }

    private static DetectorChain buildFinalDetectorChain(){
        return new DetectorChain()
                .addDetector(new CodeSourceVerifierDetector());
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
        if(isJvmGeneratedLambdaClass(clazz)){
            return false;
        }
        try{
            return ins.isModifiableClass(clazz);
        }catch (Throwable ignored){
            return false;
        }
    }

    private static boolean isJvmGeneratedLambdaClass(Class<?> clazz){
        if(clazz == null || clazz.getName() == null){
            return false;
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
        return true;
    }

    private static boolean isInternalAgentClass(Class<?> clazz){
        if(clazz == null){
            return false;
        }
        String name = clazz.getName();
        return name.startsWith("com.rynez.javashellradar.detector.") || name.startsWith("com.rynez.javashellradar.agent.");
    }

    private static byte[] captureBytecode(Instrumentation ins, Class<?> clazz){
        Set<Class<?>> classes = new HashSet<Class<?>>();
        classes.add(clazz);
        BytecodeCaptureTransformer transformer = new BytecodeCaptureTransformer(classes);
        InstrumentationUtils.retransformClasses(ins, transformer, classes);
        return transformer.getBytecode(clazz);
    }

    private static Map<Class<?>, byte[]> captureBytecodeBatch(Instrumentation ins, List<Class<?>> classes, long classBudgetMs){
        Map<Class<?>, byte[]> bytecodeByClass = new LinkedHashMap<Class<?>, byte[]>();
        if(classes == null || classes.isEmpty()){
            return bytecodeByClass;
        }
        for(int offset = 0; offset < classes.size(); offset += BYTECODE_BATCH_SIZE){
            int end = Math.min(offset + BYTECODE_BATCH_SIZE, classes.size());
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
                ins.addTransformer(transformer, true);
                ins.retransformClasses(batch.toArray(new Class[batch.size()]));
            }catch (Throwable e){
                batchFailed = true;
                LogUtils.logit("batch retransformClasses error, fallback to single class, offset: " + offset + ", size: " + batch.size());
            }finally{
                try{
                    ins.removeTransformer(transformer);
                }catch (Throwable ignored){
                }
            }
            if(batchFailed){
                for(Class<?> clazz: batch){
                    byte[] bytecode = captureBytecode(ins, clazz);
                    if(bytecode != null && bytecode.length > 0){
                        bytecodeByClass.put(clazz, bytecode);
                    }
                }
            }else{
                for(Class<?> clazz: batch){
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
        }
        return bytecodeByClass;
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
        return Integer.toHexString(classLoader.hashCode());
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
        return Integer.toHexString(clazz.getClassLoader().hashCode());
    }

    private static String safe(String value){
        return value == null ? "" : value;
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

    private static String toJson(AgentOptions options, List<String> items){
        StringBuilder builder = new StringBuilder();
        builder.append("{\n");
        builder.append("  \"threshold\": ").append(options.threshold).append(",\n");
        builder.append("  \"bytecodeThreshold\": ").append(options.bytecodeThreshold).append(",\n");
        builder.append("  \"payloadSweep\": \"").append(jsonEscape(options.payloadSweep)).append("\",\n");
        builder.append("  \"incremental\": ").append(options.incremental).append(",\n");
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

    private static String toJsonItem(int order, Class<?> clazz, DetectionResult detectionResult, File dumpPath, String status){
        StringBuilder builder = new StringBuilder();
        builder.append("    {\n");
        builder.append("      \"order\": ").append(order).append(",\n");
        builder.append("      \"className\": \"").append(jsonEscape(safeClassName(clazz))).append("\",\n");
        builder.append("      \"classLoaderName\": \"").append(jsonEscape(safeClassLoaderName(clazz))).append("\",\n");
        builder.append("      \"classLoaderHash\": \"").append(jsonEscape(safeClassLoaderHash(clazz))).append("\",\n");
        builder.append("      \"location\": \"").append(jsonEscape(dumpPath.getAbsolutePath())).append("\",\n");
        builder.append("      \"codeSource\": \"").append(jsonEscape(safe(detectionResult.getLocation()))).append("\",\n");
        builder.append("      \"sha256\": \"").append(jsonEscape(safe(detectionResult.getSha256()))).append("\",\n");
        builder.append("      \"score\": ").append(detectionResult.getScore()).append(",\n");
        builder.append("      \"level\": \"").append(detectionResult.getRiskLevel()).append("\",\n");
        builder.append("      \"status\": \"").append(status).append("\",\n");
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

    private static String jsonEscape(String value){
        if(value == null){
            return "";
        }
        StringBuilder builder = new StringBuilder();
        for(int i = 0; i < value.length(); i++){
            char c = value.charAt(i);
            if(c == '\\' || c == '"'){
                builder.append('\\').append(c);
            }else if(c == '\n'){
                builder.append("\\n");
            }else if(c == '\r'){
                builder.append("\\r");
            }else if(c == '\t'){
                builder.append("\\t");
            }else{
                builder.append(c);
            }
        }
        return builder.toString();
    }

    private static final class AgentOptions {
        private static final int DEFAULT_BYTECODE_THRESHOLD = 10;
        private String className = "[unknown]";
        private int threshold = 30;
        private int bytecodeThreshold = DEFAULT_BYTECODE_THRESHOLD;
        private long classBudgetMs = 50L;
        private String payloadSweep = "priority";
        private boolean writeJson = true;
        private boolean incremental = false;

        private boolean isPayloadSweepAll(){
            return "all".equalsIgnoreCase(payloadSweep);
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
                }else if("classBudgetMs".equals(key)){
                    try{
                        options.classBudgetMs = Long.parseLong(value);
                    }catch (Throwable ignored){
                        options.classBudgetMs = 50L;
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
