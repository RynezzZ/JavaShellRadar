package com.rynez.javashellradar.cli;

import com.rynez.javashellradar.cli.common.AnsiLog;
import com.rynez.javashellradar.cli.utils.*;
import com.sun.tools.attach.VirtualMachine;
import com.sun.tools.attach.VirtualMachineDescriptor;
import org.apache.commons.cli.*;

import java.io.File;
import java.io.FileOutputStream;
import java.io.FileInputStream;
import java.io.IOException;
import java.io.RandomAccessFile;
import java.io.Console;
import java.text.SimpleDateFormat;
import java.lang.management.ManagementFactory;
import java.util.*;


public class JavaShellRadar {
    private static final String SCAN_STATUS_FILE = "scan-status.properties";
    private static final String DEEP_APPROVAL_FILE = "deep-approval.properties";
    private static final long SCAN_STATUS_GRACE_MS = 15000L;
    public static File agent_work_directory = new File(PathUtils.getCurrentDirectory(), ".javashellradar");

    public static void main(String[] args) throws Exception {
        long pid = -1;
        String jvm_pid = null;
        String filterClassName = "[unknown]";
        String threshold = "30";
        String bytecodeThreshold = "10";
        String bytecodeBatchSize = "64";
        String classBudgetMs = "50";
        String payloadSweep = "priority";
        String json = "true";
        String attachTimeoutSec = "300";
        String scanTimeoutSec = "300";
        String scanMode = "standard";
        String deepConfirmThreshold = "512";
        boolean deepForce = false;
        boolean incremental = false;
        String attach_jar_path = null;
        String current_jar_path = PathUtils.getCurrentJarPath();
//        AnsiLog.info("current_jarPth: " + current_jar_path);
        List<String> argsList = Arrays.asList(args);

        boolean is_boot_start = argsList.contains("bootstart_flag");
        boolean is_greater_than_jre9 = argsList.contains("greater_than_jdk9_flag");
        if(!is_boot_start && !is_greater_than_jre9){
            AnsiLog.info("Java version: "+ JavaVersionUtils.javaVersionStr());
        }
        HashMap<String, String> version_info = ProjectVersionUtils.get_version_info();

        if(is_boot_start || is_greater_than_jre9 ){
            jvm_pid = args[0];
            attach_jar_path = args[1];
            if(args.length >= 3){
                filterClassName = args[2];
            }
            File runDirectory = resolveRunDirectory(filterClassName);
            if(!runDirectory.exists()){
                PathUtils.createDirectory(runDirectory);
            }
            File progressFile = new File(runDirectory, "progress.log");
            resetFile(progressFile);
            AnsiLog.info("Try to attach process " + jvm_pid + ", please wait a moment ...");
            try{
                attach(jvm_pid, attach_jar_path, filterClassName);
                if(!waitForAcceptedStatus(runDirectory, 3000L)){
                    throw new IllegalStateException("Agent load returned without an accepted scan status: " + runDirectory.getAbsolutePath());
                }
            }catch (Throwable attachError){
                AnsiLog.error("Attach failed for process " + jvm_pid + ": " + attachError.getClass().getName()
                        + ": " + attachError.getMessage());
                System.exit(1);
                return;
            }
            AnsiLog.info("Attach process {} accepted; target Attach Listener has been released.", jvm_pid);
            System.exit(0);
        }else{
            try {
                Options options = new Options();
                options.addOption("h", "help", false, "print options information");
                options.addOption("v", "version", false, "print the version of JavaShellRadar");
                options.addOption("p", "pid", true, "attach jvm process pid");
                options.addOption("c", "class", true, "class name regex to dump");
                options.addOption(null, "threshold", true, "minimum score to report, default 30");
                options.addOption(null, "bytecode-threshold", true, "minimum outlook score to run ASM bytecode detectors, default 10");
                options.addOption(null, "bytecode-batch-size", true, "classes per retransform batch for bytecode capture, default 64");
                options.addOption(null, "class-budget-ms", true, "soft scan budget per class in milliseconds, default 50");
                options.addOption(null, "payload-sweep", true, "payload constant sweep mode: priority or all, default priority");
                options.addOption(null, "json", true, "write result.json, true or false, default true");
                options.addOption(null, "incremental", false, "mark result status by comparing .javashellradar/cache.json");
                options.addOption(null, "attach-timeout-sec", true, "attach helper timeout in seconds, default 300, 0 means no timeout");
                options.addOption(null, "scan-timeout-sec", true, "global scan timeout in seconds, default 300, 0 means no timeout");
                options.addOption(null, "scan-mode", true, "scan mode: standard or deep, default standard");
                options.addOption(null, "deep", false, "enable deep scan mode");
                options.addOption(null, "deep-force", false, "continue deep scan without candidate-count confirmation");
                options.addOption(null, "deep-confirm-threshold", true, "ask before deep scan captures more classes than this value, default 512, 0 disables confirmation");

                CommandLineParser parser = new DefaultParser();
                CommandLine cmdLine = parser.parse(options, args);

                if (cmdLine.hasOption("version")) {
                    AnsiLog.info("Version   :  " + version_info.get("Project-Version") + "\nBuild Time:  " + version_info.get("Build-Time") + "\n");
                    System.exit(0);
                } else if (cmdLine.hasOption("help")) {
                    new HelpFormatter().printHelp("java -jar javashellradar.jar", options, true);
                    System.exit(0);
                }
                if(cmdLine.hasOption("class")){
                    filterClassName = cmdLine.getOptionValue("class");
                }
                if(cmdLine.hasOption("threshold")){
                    threshold = cmdLine.getOptionValue("threshold");
                }
                if(cmdLine.hasOption("bytecode-threshold")){
                    bytecodeThreshold = cmdLine.getOptionValue("bytecode-threshold");
                }
                if(cmdLine.hasOption("bytecode-batch-size")){
                    bytecodeBatchSize = cmdLine.getOptionValue("bytecode-batch-size");
                }
                if(cmdLine.hasOption("class-budget-ms")){
                    classBudgetMs = cmdLine.getOptionValue("class-budget-ms");
                }
                if(cmdLine.hasOption("payload-sweep")){
                    payloadSweep = cmdLine.getOptionValue("payload-sweep");
                }
                if(cmdLine.hasOption("json")){
                    json = cmdLine.getOptionValue("json");
                }
                if(cmdLine.hasOption("attach-timeout-sec")){
                    attachTimeoutSec = cmdLine.getOptionValue("attach-timeout-sec");
                }
                if(cmdLine.hasOption("scan-timeout-sec")){
                    scanTimeoutSec = cmdLine.getOptionValue("scan-timeout-sec");
                }
                if(cmdLine.hasOption("scan-mode")){
                    scanMode = cmdLine.getOptionValue("scan-mode");
                    if(!"standard".equalsIgnoreCase(scanMode) && !"deep".equalsIgnoreCase(scanMode)){
                        throw new IllegalArgumentException("scan-mode must be standard or deep");
                    }
                    scanMode = scanMode.toLowerCase(Locale.ENGLISH);
                }
                if(cmdLine.hasOption("deep")){
                    scanMode = "deep";
                }
                if(cmdLine.hasOption("deep-force")){
                    deepForce = true;
                }
                if(cmdLine.hasOption("deep-confirm-threshold")){
                    deepConfirmThreshold = cmdLine.getOptionValue("deep-confirm-threshold");
                }
                if(cmdLine.hasOption("incremental")){
                    incremental = true;
                }
                if (cmdLine.hasOption("pid")) {
                    String input_pid = cmdLine.getOptionValue("pid");
                    pid = Long.parseLong(input_pid);
                    jvm_pid = Long.toString(pid);
                }
                else {
                    AnsiLog.info( AnsiLog.red("Version") + "    : " + AnsiLog.yellow(version_info.get("Project-Version")));
                    AnsiLog.info(AnsiLog.red("Build Time")+ " : " + AnsiLog.yellow(version_info.get("Build-Time")));

                    // select jvm process pid
                    try {
                        pid = ProcessUtils.select(false, -1, null);
                    } catch (InputMismatchException e) {
                        AnsiLog.warn("Please input an integer to select pid.");
                        System.exit(1);
                    }
                    if (pid < 0) {
                        AnsiLog.error("Please select an available pid.");
                        System.exit(1);
                    }
                    jvm_pid = Long.toString(pid);
                }
            } catch (Throwable e) {
                AnsiLog.error("Failed to parse options\n" + e.getMessage());
                System.exit(1);
            }

            // create JavaShellRadar agent work directory
            if(! agent_work_directory.exists()){
                if(! PathUtils.createDirectory(agent_work_directory)){
                    AnsiLog.warn("Create directory {} failed, use {}", agent_work_directory.getAbsolutePath(), PathUtils.getTempDirectory().getAbsolutePath());
                    agent_work_directory = PathUtils.getTempDirectory();
                }
            }
            File runDirectory = createRunDirectory(jvm_pid);
            AnsiLog.info("Scan output directory: {}", runDirectory.getAbsolutePath());

            // update attach jar path
            attach_jar_path = new File(agent_work_directory, "agent.jar").getAbsolutePath();

            // release agent.jar
            PathUtils.copyResources("/agent.jar", new File(attach_jar_path));
            // check agent.jar
            if(! new File(attach_jar_path).exists()){
                AnsiLog.error("Create agent.jar file [{}] failed !", attach_jar_path);
                System.exit(1);
            }

            /*
             * java <opts> -jar javashellradar.jar <pid> </path/to/agent.jar> <dumpClassName>
             * */
            List<String> opts = new ArrayList<String>();
            opts.add("-jar");
            opts.add(current_jar_path);
            opts.add(jvm_pid);
            opts.add(attach_jar_path);
            long scanTimeoutMs = parseTimeoutMs(scanTimeoutSec, 300L * 1000L);
            opts.add(buildAgentArgs(filterClassName, threshold, bytecodeThreshold, bytecodeBatchSize, classBudgetMs,
                    scanTimeoutMs, payloadSweep, json, incremental, runDirectory.getAbsolutePath(), scanMode,
                    deepForce, deepConfirmThreshold));

            // real start javashellradar.jar process
            File progressFile = new File(runDirectory, "progress.log");
            resetFile(progressFile);
            final boolean[] progressRunning = new boolean[]{true};
            Thread progressMonitor = startProgressMonitor(progressFile, progressRunning);
            ScanOutcome outcome = null;
            try{
                ProcessUtils.startProcess(pid, opts, parseTimeoutMs(attachTimeoutSec, 300L * 1000L));
                outcome = waitForScanCompletion(runDirectory, scanTimeoutMs);
            }catch (Throwable executionError){
                outcome = new ScanOutcome("failed", executionError.getMessage(), true);
            }finally{
                progressRunning[0] = false;
                try{
                    progressMonitor.join(1000L);
                }catch (InterruptedException ignored){
                    Thread.currentThread().interrupt();
                }
            }
            if(outcome == null){
                outcome = new ScanOutcome("failed", "scan ended without a terminal outcome", true);
            }
            if(!"completed".equals(outcome.state)){
                AnsiLog.error("Scan did not complete successfully. state: " + outcome.state + ", message: " + outcome.message);
                AnsiLog.error("Partial scan output directory: " + runDirectory.getAbsolutePath());
                System.exit(1);
            }
            AnsiLog.info("Scan completed successfully for process {}.", jvm_pid);
            AnsiLog.info("Scan output directory    : {}", runDirectory);
            AnsiLog.info("Markdown result store in : {}", new File(runDirectory, "result.md"));
            AnsiLog.info("Text result store in     : {}", new File(runDirectory, "result.txt"));
        }
        System.exit(0);
    }

    private static long parseTimeoutMs(String timeoutSec, long defaultValue) {
        try{
            long seconds = Long.parseLong(timeoutSec);
            if(seconds <= 0){
                return 0L;
            }
            if(seconds > Long.MAX_VALUE / 1000L){
                return defaultValue;
            }
            return seconds * 1000L;
        }catch (Throwable ignored){
            return defaultValue;
        }
    }

    private static String buildAgentArgs(String filterClassName, String threshold, String bytecodeThreshold, String bytecodeBatchSize,
                                         String classBudgetMs, long scanTimeoutMs, String payloadSweep, String json,
                                         boolean incremental, String outputDir, String scanMode, boolean deepForce,
                                         String deepConfirmThreshold) {
        StringBuilder builder = new StringBuilder();
        builder.append(filterClassName == null ? "[unknown]" : filterClassName);
        builder.append("|threshold=").append(threshold == null ? "30" : threshold);
        builder.append("|bytecodeThreshold=").append(bytecodeThreshold == null ? "10" : bytecodeThreshold);
        builder.append("|bytecodeBatchSize=").append(bytecodeBatchSize == null ? "64" : bytecodeBatchSize);
        builder.append("|classBudgetMs=").append(classBudgetMs == null ? "50" : classBudgetMs);
        builder.append("|scanTimeoutMs=").append(scanTimeoutMs);
        builder.append("|payloadSweep=").append(payloadSweep == null ? "priority" : payloadSweep);
        builder.append("|json=").append(json == null ? "true" : json);
        builder.append("|incremental=").append(incremental);
        builder.append("|outputDir=").append(outputDir == null ? "" : outputDir);
        builder.append("|scanMode=").append(scanMode == null ? "standard" : scanMode);
        builder.append("|deepForce=").append(deepForce);
        builder.append("|deepConfirmThreshold=").append(deepConfirmThreshold == null ? "512" : deepConfirmThreshold);
        return builder.toString();
    }

    private static File createRunDirectory(String jvmPid) {
        String timestamp = new SimpleDateFormat("yyyyMMdd-HHmmss").format(new Date());
        String processName = sanitizeRunName(findProcessDisplayName(jvmPid));
        if(processName.length() == 0){
            processName = "unknown";
        }
        if(processName.length() > 60){
            processName = processName.substring(0, 60);
        }
        String random = UUID.randomUUID().toString().replace("-", "").substring(0, 8);
        File runDirectory = new File(new File(agent_work_directory, "runs"), timestamp + "_pid" + jvmPid + "_" + processName + "_" + random);
        PathUtils.createDirectory(runDirectory);
        return runDirectory;
    }

    private static String findProcessDisplayName(String jvmPid) {
        try{
            for (VirtualMachineDescriptor descriptor : VirtualMachine.list()) {
                if(descriptor.id().equals(jvmPid)){
                    return descriptor.displayName();
                }
            }
        }catch (Throwable ignored){
        }
        return "";
    }

    private static String sanitizeRunName(String value) {
        if(value == null){
            return "";
        }
        StringBuilder builder = new StringBuilder();
        for(int i = 0; i < value.length(); i++){
            char c = value.charAt(i);
            if((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-'){
                builder.append(c);
            }else{
                builder.append('_');
            }
        }
        String result = builder.toString();
        while(result.startsWith("_")){
            result = result.substring(1);
        }
        while(result.endsWith("_")){
            result = result.substring(0, result.length() - 1);
        }
        return result;
    }

    private static File resolveRunDirectory(String agentArgs) {
        String outputDir = extractAgentOption(agentArgs, "outputDir");
        if(outputDir != null && outputDir.length() > 0){
            return new File(outputDir);
        }
        return agent_work_directory;
    }

    private static String extractAgentOption(String agentArgs, String optionName) {
        if(agentArgs == null || optionName == null){
            return "";
        }
        String[] parts = agentArgs.split("\\|");
        String prefix = optionName + "=";
        for(int i = 1; i < parts.length; i++){
            if(parts[i].startsWith(prefix)){
                return parts[i].substring(prefix.length());
            }
        }
        return "";
    }

    private static boolean waitForAcceptedStatus(File runDirectory, long timeoutMs) {
        long started = System.currentTimeMillis();
        while(timeoutMs <= 0L || System.currentTimeMillis() - started <= timeoutMs){
            ScanOutcome outcome = readScanOutcome(runDirectory);
            if(outcome.state.length() > 0){
                return true;
            }
            try{
                Thread.sleep(100L);
            }catch (InterruptedException e){
                Thread.currentThread().interrupt();
                return false;
            }
        }
        return false;
    }

    private static ScanOutcome waitForScanCompletion(File runDirectory, long scanTimeoutMs) {
        long started = System.currentTimeMillis();
        long waitLimit = scanTimeoutMs <= 0L ? 0L : scanTimeoutMs + SCAN_STATUS_GRACE_MS;
        boolean confirmationHandled = false;
        while(true){
            ScanOutcome outcome = readScanOutcome(runDirectory);
            if("completed".equals(outcome.state) || "failed".equals(outcome.state)
                    || "timed_out".equals(outcome.state) || "busy".equals(outcome.state)
                    || "cancelled".equals(outcome.state)){
                return outcome;
            }
            if("confirmation_required".equals(outcome.state) && !confirmationHandled){
                confirmationHandled = true;
                boolean approved = confirmDeepScan(outcome.message);
                if(!writeDeepApproval(runDirectory, approved)){
                    return new ScanOutcome("failed", "unable to write deep-scan confirmation", true);
                }
            }
            if(waitLimit > 0L && System.currentTimeMillis() - started > waitLimit){
                return new ScanOutcome("timed_out", "scan status did not become terminal within the global timeout and grace period", true);
            }
            try{
                Thread.sleep(200L);
            }catch (InterruptedException e){
                Thread.currentThread().interrupt();
                return new ScanOutcome("failed", "CLI wait interrupted", true);
            }
        }
    }

    private static boolean confirmDeepScan(String message) {
        AnsiLog.warn(message == null ? "Deep scan confirmation required." : message);
        Console console = System.console();
        if(console == null){
            AnsiLog.error("Deep scan confirmation requires an interactive console. Re-run with --deep-force or raise --deep-confirm-threshold.");
            return false;
        }
        String answer = console.readLine("Continue deep bytecode capture? [y/N]: ");
        return answer != null && ("y".equalsIgnoreCase(answer.trim()) || "yes".equalsIgnoreCase(answer.trim()));
    }

    private static boolean writeDeepApproval(File runDirectory, boolean approved) {
        if(runDirectory == null){
            return false;
        }
        File file = new File(runDirectory, DEEP_APPROVAL_FILE);
        FileOutputStream output = null;
        try{
            Properties properties = new Properties();
            properties.setProperty("approved", String.valueOf(approved));
            output = new FileOutputStream(file, false);
            properties.store(output, "JavaShellRadar deep scan approval");
            output.flush();
            return true;
        }catch (Throwable ignored){
            return false;
        }finally{
            if(output != null){
                try{
                    output.close();
                }catch (IOException ignored){
                }
            }
        }
    }

    private static ScanOutcome readScanOutcome(File runDirectory) {
        if(runDirectory == null){
            return new ScanOutcome("", "", false);
        }
        File statusFile = new File(runDirectory, SCAN_STATUS_FILE);
        if(!statusFile.isFile()){
            return new ScanOutcome("", "", false);
        }
        FileInputStream input = null;
        try{
            Properties properties = new Properties();
            input = new FileInputStream(statusFile);
            properties.load(input);
            return new ScanOutcome(properties.getProperty("state", ""), properties.getProperty("message", ""),
                    "true".equalsIgnoreCase(properties.getProperty("partial", "false")));
        }catch (Throwable ignored){
            return new ScanOutcome("", "", false);
        }finally{
            if(input != null){
                try{
                    input.close();
                }catch (IOException ignored){
                }
            }
        }
    }

    private static Thread startProgressMonitor(final File progressFile, final boolean[] running) {
        Thread thread = new Thread(new Runnable() {
            @Override
            public void run() {
                long position = 0L;
                while (running[0]) {
                    RandomAccessFile reader = null;
                    try {
                        if (progressFile.exists()) {
                            reader = new RandomAccessFile(progressFile, "r");
                            if (reader.length() < position) {
                                position = 0L;
                            }
                            reader.seek(position);
                            String line;
                            while ((line = reader.readLine()) != null) {
                                if (line.length() > 0) {
                                    System.out.println("[SCAN] " + line);
                                }
                            }
                            position = reader.getFilePointer();
                        }
                        Thread.sleep(500L);
                    } catch (Throwable ignored) {
                        try {
                            Thread.sleep(500L);
                        } catch (InterruptedException e) {
                            Thread.currentThread().interrupt();
                            return;
                        }
                    } finally {
                        if (reader != null) {
                            try {
                                reader.close();
                            } catch (IOException ignored) {
                            }
                        }
                    }
                }
                printRemainingProgress(progressFile, position);
            }
        }, "javashellradar-progress-monitor");
        thread.setDaemon(true);
        thread.start();
        return thread;
    }

    private static void printRemainingProgress(File progressFile, long position) {
        RandomAccessFile reader = null;
        try {
            if (!progressFile.exists()) {
                return;
            }
            reader = new RandomAccessFile(progressFile, "r");
            if (reader.length() < position) {
                position = 0L;
            }
            reader.seek(position);
            String line;
            while ((line = reader.readLine()) != null) {
                if (line.length() > 0) {
                    System.out.println("[SCAN] " + line);
                }
            }
        } catch (Throwable ignored) {
        } finally {
            if (reader != null) {
                try {
                    reader.close();
                } catch (IOException ignored) {
                }
            }
        }
    }

    private static void resetFile(File file) {
        FileOutputStream outputStream = null;
        try {
            File parent = file.getParentFile();
            if (parent != null && !parent.exists()) {
                parent.mkdirs();
            }
            outputStream = new FileOutputStream(file, false);
        } catch (Throwable ignored) {
        } finally {
            if (outputStream != null) {
                try {
                    outputStream.close();
                } catch (IOException ignored) {
                }
            }
        }
    }

    private static final class ScanOutcome {
        private final String state;
        private final String message;
        private final boolean partial;

        private ScanOutcome(String state, String message, boolean partial) {
            this.state = state == null ? "" : state;
            this.message = message == null ? "" : message;
            this.partial = partial;
        }
    }


    public static void attach(String jvm_pid, String agent_jar_path, String filterClass) throws Exception{
    VirtualMachine virtualMachine = null;
    VirtualMachineDescriptor virtualMachineDescriptor = null;
    for (VirtualMachineDescriptor descriptor : VirtualMachine.list()) {
        String pid = descriptor.id();
        if (pid.equals(jvm_pid)) {
            virtualMachineDescriptor = descriptor;
            break;
        }
    }
    try{
        if (null == virtualMachineDescriptor) {
            virtualMachine = VirtualMachine.attach(jvm_pid);
        } else {
            virtualMachine = VirtualMachine.attach(virtualMachineDescriptor);
        }
        Properties targetSystemProperties = virtualMachine.getSystemProperties();
        String targetJavaVersion = JavaVersionUtils.javaVersionStr(targetSystemProperties);
        String currentJavaVersion = JavaVersionUtils.javaVersionStr();
        if (targetJavaVersion != null && currentJavaVersion != null) {
            if (!targetJavaVersion.equals(currentJavaVersion)) {
                AnsiLog.warn("Current VM java version: {} do not match target VM java version: {}, attach may fail.", currentJavaVersion, targetJavaVersion);
                AnsiLog.warn("Target VM JAVA_HOME is {}, JavaShellRadar JAVA_HOME is {}, try to set the same JAVA_HOME.", targetSystemProperties.getProperty("java.home"), System.getProperty("java.home"));
            }
        }
        virtualMachine.loadAgent(agent_jar_path, filterClass);
    }catch (Throwable t){
        File runDirectory = resolveRunDirectory(filterClass);
        if(isNonNumericAttachResponse(t) && waitForAcceptedStatus(runDirectory, 2000L)){
            AnsiLog.warn("Attach channel returned a non-numeric response after loadAgent. The agent may still have completed; check result.md and progress.log in the scan output directory.");
            AnsiLog.warn("Attach response detail: {}", t.toString());
        }else{
            if(t instanceof Exception){
                throw (Exception)t;
            }
            throw new Exception("Attach failed: " + t.getClass().getName() + ": " + t.getMessage(), t);
        }
    } finally {
        if (null != virtualMachine) {
            try{
                virtualMachine.detach();
            }catch (Throwable detachError){
                AnsiLog.warn("Detach returned an error after loadAgent: {}", detachError.toString());
            }
        }
    }
}

    private static boolean isNonNumericAttachResponse(Throwable throwable){
        if(throwable == null){
            return false;
        }
        String message = throwable.getMessage();
        if(message != null && message.indexOf("Non-numeric value found") >= 0){
            return true;
        }
        return isNonNumericAttachResponse(throwable.getCause());
    }

}
