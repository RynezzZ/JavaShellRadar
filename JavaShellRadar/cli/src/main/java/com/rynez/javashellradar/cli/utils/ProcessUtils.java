package com.rynez.javashellradar.cli.utils;

import com.rynez.javashellradar.cli.common.AnsiLog;
import com.rynez.javashellradar.cli.common.ExecutingCommand;

import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.util.*;


/**
 *
 * Referer https://github.com/alibaba/arthas/blob/master/boot/src/main/java/com/taobao/arthas/boot/ProcessUtils.java
 *
 */

public class ProcessUtils {
    private static String FOUND_JAVA_HOME = null;
    private static final long ATTACH_PROCESS_TIMEOUT_MS = 5 * 60 * 1000L;
    private static final long ATTACH_MONITOR_INTERVAL_MS = 1000L;
    private static final String[] JAVA_HOME_ENV_NAMES = {"JAVA_HOME", "JDK_HOME"};

    @SuppressWarnings("resource")
    public static long select(boolean v, long telnetPortPid, String select) throws InputMismatchException {
        Map<Long, String> processMap = listProcessByJps(v);
        // Put the port that is already listening at the first
        if (telnetPortPid > 0 && processMap.containsKey(telnetPortPid)) {
            String telnetPortProcess = processMap.get(telnetPortPid);
            processMap.remove(telnetPortPid);
            Map<Long, String> newProcessMap = new LinkedHashMap<Long, String>();
            newProcessMap.put(telnetPortPid, telnetPortProcess);
            newProcessMap.putAll(processMap);
            processMap = newProcessMap;
        }

        if (processMap.isEmpty()) {
            if (findJps() == null) {
                AnsiLog.error("Cannot list Java processes because jps is unavailable in the current runtime.");
                AnsiLog.info("Start JavaShellRadar with a JDK java.exe, or set JAVA_HOME/JDK_HOME to a JDK. You can also pass -p <pid> after switching to a JDK.");
            } else {
                AnsiLog.info("Can not find java process. Try to pass <pid> in command line.");
            }
            return -1;
        }

        // select target process by the '--select' option when match only one process
        if (select != null && !select.trim().isEmpty()) {
            int matchedSelectCount = 0;
            Long matchedPid = null;
            for (Map.Entry<Long, String> entry : processMap.entrySet()) {
                if (entry.getValue().contains(select)) {
                    matchedSelectCount++;
                    matchedPid = entry.getKey();
                }
            }
            if (matchedSelectCount == 1) {
                return matchedPid;
            }
        }

        AnsiLog.info("Found existing java process, please choose one and hit RETURN.");
        // print list
        int count = 1;
        for (String process : processMap.values()) {
            if (count == 1) {
                System.out.println("* [" + count + "]: " + process);
            } else {
                System.out.println("  [" + count + "]: " + process);
            }
            count++;
        }

        // read choice
        System.out.print("Please input process number and press RETURN (default 1): ");
        System.out.flush();
        String line = new Scanner(System.in).nextLine();
        if (line.trim().isEmpty()) {
            // get the first process id
            return processMap.keySet().iterator().next();
        }

        int choice = new Scanner(line).nextInt();

        if (choice <= 0 || choice > processMap.size()) {
            return -1;
        }

        Iterator<Long> idIter = processMap.keySet().iterator();
        for (int i = 1; i <= choice; ++i) {
            if (i == choice) {
                return idIter.next();
            }
            idIter.next();
        }

        return -1;
    }

    private static Map<Long, String> listProcessByJps(boolean v) {
        Map<Long, String> result = new LinkedHashMap<Long, String>();

        String jps = "jps";
        File jpsFile = findJps();
        if (jpsFile != null) {
            jps = jpsFile.getAbsolutePath();
        } else {
            AnsiLog.warn("Java process listing requires jps. No JDK jps was found from java.home, JAVA_HOME, or JDK_HOME; the command may return an empty process list.");
        }

        AnsiLog.debug("Try use jps to lis java process, jps: " + jps);

        String[] command = null;
        if (v) {
            command = new String[] { jps, "-v", "-l" };
        } else {
            command = new String[] { jps, "-l" };
        }

        List<String> lines = ExecutingCommand.runNative(command);

        AnsiLog.debug("jps result: " + lines);

        long currentPid = Long.parseLong(PidUtils.currentPid());
        for (String line : lines) {
            String[] strings = line.trim().split("\\s+");
            if (strings.length < 1) {
                continue;
            }
            try {
                long pid = Long.parseLong(strings[0]);
                if (pid == currentPid) {
                    continue;
                }
                if (strings.length >= 2 && isJpsProcess(strings[1])) { // skip jps
                    continue;
                }

                result.put(pid, line);
            } catch (Throwable e) {
                // https://github.com/alibaba/arthas/issues/970
                // ignore
            }
        }

        return result;
    }

    private static File findJps() {
        List<File> jpsList = new ArrayList<File>();
        for (File javaHome : javaHomeCandidates()) {
            File[] paths = isWindows()
                    ? new File[] {new File(javaHome, "bin/jps.exe")}
                    : new File[] {new File(javaHome, "bin/jps")};
            for (File jpsFile : paths) {
                if (jpsFile.exists()) {
                    AnsiLog.debug("Found jps: " + jpsFile.getAbsolutePath());
                    jpsList.add(jpsFile);
                }
            }
        }

        if (jpsList.isEmpty()) {
            AnsiLog.debug("Can not find jps under the discovered JDK candidates.");
            return null;
        }

        // find the shortest path, jre path longer than jdk path
        if (jpsList.size() > 1) {
            Collections.sort(jpsList, new Comparator<File>() {
                @Override
                public int compare(File file1, File file2) {
                    try {
                        return file1.getCanonicalPath().length() - file2.getCanonicalPath().length();
                    } catch (IOException e) {
                        // ignore
                    }
                    return -1;
                }
            });
        }
        return jpsList.get(0);
    }

    private static boolean isJpsProcess(String mainClassName) {
        return "sun.tools.jps.Jps".equals(mainClassName) || "jdk.jcmd/sun.tools.jps.Jps".equals(mainClassName);
    }

    /**
     * Resolve a JDK home. Java 8 may report java.home as a JRE directory,
     * while jps/tools.jar live in a sibling or parent JDK directory.
     */
    public static String findJavaHome() {
        if (FOUND_JAVA_HOME != null) {
            return FOUND_JAVA_HOME;
        }

        if (JavaVersionUtils.isLessThanJava9()) {
            String jdkHome = findJdkHome();
            if (jdkHome != null) {
                FOUND_JAVA_HOME = jdkHome;
                return FOUND_JAVA_HOME;
            }
        } else {
            FOUND_JAVA_HOME = canonicalPath(new File(System.getProperty("java.home")));
        }

        String javaHome = System.getProperty("java.home");
        throw new IllegalArgumentException("JavaShellRadar requires a JDK for Java 8 attach (tools.jar). "
                + "No JDK was found from java.home=" + javaHome
                + ", JAVA_HOME, or JDK_HOME. Start with the JDK java executable, "
                + "for example: <jdk>\\bin\\java.exe -jar javashellradar.jar");
    }

    private static String findJdkHome() {
        for (File candidate : javaHomeCandidates()) {
            if (new File(candidate, "lib/tools.jar").exists()) {
                return canonicalPath(candidate);
            }
        }
        return null;
    }

    private static List<File> javaHomeCandidates() {
        LinkedHashMap<String, File> candidates = new LinkedHashMap<String, File>();
        addJavaHomeCandidate(candidates, System.getProperty("java.home"));
        for (String envName : JAVA_HOME_ENV_NAMES) {
            addJavaHomeCandidate(candidates, System.getenv(envName));
        }

        List<File> initial = new ArrayList<File>(candidates.values());
        for (File candidate : initial) {
            File parent = candidate.getParentFile();
            if (parent == null) {
                continue;
            }
            String name = candidate.getName();
            if (name.toLowerCase(Locale.ENGLISH).startsWith("jre")) {
                String suffix = name.substring(3);
                addJavaHomeCandidate(candidates, new File(parent, "jdk" + suffix).getPath());
                addJavaHomeCandidate(candidates, parent.getPath());
            }
            File[] siblings = parent.listFiles();
            if (siblings != null) {
                for (File sibling : siblings) {
                    if (sibling.isDirectory() && sibling.getName().toLowerCase(Locale.ENGLISH).startsWith("jdk")) {
                        addJavaHomeCandidate(candidates, sibling.getPath());
                    }
                }
            }
        }
        return new ArrayList<File>(candidates.values());
    }

    private static void addJavaHomeCandidate(Map<String, File> candidates, String path) {
        if (path == null || path.trim().isEmpty()) {
            return;
        }
        File file = new File(path);
        candidates.put(canonicalPath(file), file);
    }

    private static String canonicalPath(File file) {
        try {
            return file.getCanonicalPath();
        } catch (IOException ignored) {
            return file.getAbsolutePath();
        }
    }

    private static boolean isWindows() {
        String osName = System.getProperty("os.name");
        return osName != null && osName.toLowerCase(Locale.ENGLISH).startsWith("windows");
    }

    private static File findJava() {
        String javaHome = findJavaHome();
        String[] paths = isWindows()
                ? new String[] { "bin/java.exe", "../bin/java.exe" }
                : new String[] { "bin/java", "../bin/java" };

        List<File> javaList = new ArrayList<File>();
        for (String path : paths) {
            File javaFile = new File(javaHome, path);
            if (javaFile.exists()) {
                AnsiLog.debug("Found java: " + javaFile.getAbsolutePath());
                javaList.add(javaFile);
            }
        }

        if (javaList.isEmpty()) {
            AnsiLog.debug("Can not find java/java.exe under current java home: " + javaHome);
            return null;
        }

        // find the shortest path, jre path longer than jdk path
        if (javaList.size() > 1) {
            Collections.sort(javaList, new Comparator<File>() {
                @Override
                public int compare(File file1, File file2) {
                    try {
                        return file1.getCanonicalPath().length() - file2.getCanonicalPath().length();
                    } catch (IOException e) {
                        // ignore
                    }
                    return -1;
                }
            });
        }
        return javaList.get(0);
    }

    private static File findToolsJar() {
        if (JavaVersionUtils.isGreaterThanJava8()) {
            return null;
        }

        String javaHome = findJavaHome();
        File toolsJar = new File(javaHome, "lib/tools.jar");
        if (!toolsJar.exists()) {
            toolsJar = new File(javaHome, "../lib/tools.jar");
        }
        if (!toolsJar.exists()) {
            // maybe jre
            toolsJar = new File(javaHome, "../../lib/tools.jar");
        }

        if (!toolsJar.exists()) {
            throw new IllegalArgumentException("Can not find tools.jar under java home: " + javaHome);
        }

        AnsiLog.debug("Found tools.jar: " + toolsJar.getAbsolutePath());
        return toolsJar;
    }

    public static void startProcess(long targetPid, List<String> attachArgs) {
        startProcess(targetPid, attachArgs, ATTACH_PROCESS_TIMEOUT_MS);
    }

    public static void startProcess(long targetPid, List<String> attachArgs, long attachTimeoutMs) {
        // find java/java.exe, then try to find tools.jar
        String javaHome = findJavaHome();

        // find java/java.exe
        File javaPath = findJava();
        if (javaPath == null) {
            throw new IllegalArgumentException(
                    "Can not find java/java.exe executable file under java home: " + javaHome);
        }

        File toolsJar = findToolsJar();

        if (JavaVersionUtils.isLessThanJava9()) {
            if (toolsJar == null || !toolsJar.exists()) {
                throw new IllegalArgumentException("Can not find tools.jar under java home: " + javaHome);
            }
        }

        List<String> command = new ArrayList<String>();
        command.add(javaPath.getAbsolutePath());

        if (toolsJar != null && toolsJar.exists()) {
            // solve tools.jar com.sun.tools.attach.VirtualMachine Class not found exception
            command.add("-Xbootclasspath/a:" + toolsJar.getAbsolutePath());
        }

        command.addAll(attachArgs);

        if (!JavaVersionUtils.isLessThanJava9())
            command.add("greater_than_jdk9_flag");
        if (toolsJar != null && toolsJar.exists())
            command.add("bootstart_flag");

        ProcessBuilder pb = new ProcessBuilder(command);

        try {
            final Process proc = pb.start();
            Runtime.getRuntime().addShutdownHook(new Thread(new Runnable() {
                @Override
                public void run() {
                    destroyQuietly(proc);
                }
            }, "javashellradar-attach-shutdown"));
            Thread redirectStdout = new Thread(new Runnable() {
                @Override
                public void run() {
                    InputStream inputStream = proc.getInputStream();
                    try {
                        IOUtils.copy(inputStream, System.out);
                    } catch (IOException e) {
                        IOUtils.close(inputStream);
                    }

                }
            }, "javashellradar-attach-stdout");

            Thread redirectStderr = new Thread(new Runnable() {
                @Override
                public void run() {
                    InputStream inputStream = proc.getErrorStream();
                    try {
                        IOUtils.copy(inputStream, System.err);
                    } catch (IOException e) {
                        IOUtils.close(inputStream);
                    }

                }
            }, "javashellradar-attach-stderr");
            redirectStdout.setDaemon(true);
            redirectStderr.setDaemon(true);
            redirectStdout.start();
            redirectStderr.start();

            long started = System.currentTimeMillis();
            while(isProcessRunning(proc)){
                if(targetPid > 0 && !isJavaProcessAlive(targetPid)){
                    AnsiLog.warn("Target java process " + targetPid + " is not alive, terminate attach process.");
                    destroyQuietly(proc);
                    break;
                }
                if(attachTimeoutMs > 0 && System.currentTimeMillis() - started > attachTimeoutMs){
                    AnsiLog.warn("Attach process timeout after " + attachTimeoutMs + " ms, terminate attach process. targetPid: " + targetPid);
                    destroyQuietly(proc);
                    break;
                }
                try {
                    Thread.sleep(ATTACH_MONITOR_INTERVAL_MS);
                } catch (InterruptedException e) {
                    destroyQuietly(proc);
                    Thread.currentThread().interrupt();
                    break;
                }
            }

            redirectStdout.join(1000L);
            redirectStderr.join(1000L);

            int exitValue = exitValueOf(proc);
            if (exitValue != 0) {
                AnsiLog.error("attach fail, targetPid: " + targetPid);
                System.exit(1);
            }
        } catch (Throwable e) {
            AnsiLog.error("attach fail, targetPid: " + targetPid + ", error: " + e.getClass().getName() + ": " + e.getMessage());
            System.exit(1);
        }
    }

    private static boolean isProcessRunning(Process process) {
        try {
            process.exitValue();
            return false;
        } catch (IllegalThreadStateException e) {
            return true;
        }
    }

    private static int exitValueOf(Process process) {
        try {
            return process.exitValue();
        } catch (IllegalThreadStateException e) {
            return -1;
        }
    }

    private static void destroyQuietly(Process process) {
        if (process == null) {
            return;
        }
        try {
            process.destroy();
        } catch (Throwable ignored) {
        }
    }

    private static boolean isJavaProcessAlive(long pid) {
        try {
            return listProcessByJps(false).containsKey(pid);
        } catch (Throwable ignored) {
            return true;
        }
    }

}
