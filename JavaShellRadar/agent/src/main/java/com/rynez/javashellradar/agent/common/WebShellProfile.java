package com.rynez.javashellradar.agent.common;

import com.rynez.javashellradar.agent.utils.PathUtils;
import com.rynez.javashellradar.detector.DetectionResult;

import java.io.File;
import java.util.ArrayList;
import java.util.List;

public class WebShellProfile {
    private final String possibleType;
    private final String confidence;
    private final String entry;
    private final String loader;
    private final String crypto;
    private final String protocol;
    private final String context;
    private final List<String> reasons;

    private WebShellProfile(String possibleType, String confidence, String entry, String loader,
                            String crypto, String protocol, String context, List<String> reasons) {
        this.possibleType = possibleType;
        this.confidence = confidence;
        this.entry = entry;
        this.loader = loader;
        this.crypto = crypto;
        this.protocol = protocol;
        this.context = context;
        this.reasons = reasons;
    }

    public static WebShellProfile analyze(Class<?> clazz, DetectionResult result, File sourceFile) {
        String source = readSource(sourceFile);
        String className = clazz == null ? "" : clazz.getName();
        String entry = entryOf(clazz, source);
        List<String> reasons = new ArrayList<String>();
        String type = "unknown";
        String confidence = "low";

        if (godzilla(source)) {
            type = "Godzilla-like";
            confidence = "high";
            add(reasons, "AES + md5 response wrapper");
            add(reasons, "static payload class cache");
            add(reasons, "equals-chain with ByteArrayOutputStream/request/bytes");
        } else if (behinder(source)) {
            type = "Behinder-like";
            confidence = "high";
            add(reasons, "AES decrypts request body");
            add(reasons, "session attribute u stores password/key");
            add(reasons, "payload receives request/response/session map");
        } else if (suo5(source, className)) {
            type = "suo5-like";
            confidence = has(source, "suo5") ? "high" : "medium";
            add(reasons, "embedded gzip/base64 second stage");
            add(reasons, "static class cache and equals(request,response)");
        } else if (websocketProxy(source)) {
            type = "WebSocket proxy/tunnel";
            confidence = "high";
            add(reasons, "WebSocket ByteBuffer tunnel");
            add(reasons, "AsynchronousSocketChannel connect/read/write");
            add(reasons, "HTTP CONNECT response markers");
        } else if (neoreGeorg(source)) {
            type = "NeoreGeorg-like";
            confidence = "medium";
            add(reasons, "custom base64 table and namespace cache");
            add(reasons, "embedded gzip stage and request/response context array");
        } else if (commandShell(source, result)) {
            type = "command-shell";
            confidence = "high";
            add(reasons, "request parameter/header controls command");
            add(reasons, "ProcessBuilder or Runtime.exec executes command");
        } else if (antSword(source)) {
            type = "AntSword-like";
            confidence = "medium";
            add(reasons, "base64 parameter decoded into class bytes");
            add(reasons, "defineClass + newInstance + equals(request,response)");
            add(reasons, "no strong AES/md5 protocol wrapper detected");
        } else if (has(source, "defineClass") || tag(result, "defineClass")) {
            type = "generic dynamic-loader webshell";
            confidence = "medium";
            add(reasons, "dynamic class definition");
        } else if (has(source, "SocketChannel") || tag(result, "tunnel")) {
            type = "generic proxy/tunnel";
            confidence = "medium";
            add(reasons, "socket/channel forwarding behavior");
        }

        if (reasons.isEmpty()) {
            add(reasons, "no stable family signature matched");
        }
        return new WebShellProfile(type, confidence, entry, loaderOf(source), cryptoOf(source),
                protocolOf(source), contextOf(source), reasons);
    }

    public String getPossibleType() { return possibleType; }
    public String getConfidence() { return confidence; }
    public String getEntry() { return entry; }
    public String getLoader() { return loader; }
    public String getCrypto() { return crypto; }
    public String getProtocol() { return protocol; }
    public String getContext() { return context; }
    public List<String> getReasons() { return reasons; }

    public String reasonText() {
        return join(reasons);
    }

    private static String readSource(File sourceFile) {
        if (sourceFile == null || !sourceFile.exists() || sourceFile.length() <= 0) {
            return "";
        }
        try {
            return PathUtils.getFileContent(sourceFile);
        } catch (Throwable ignored) {
            return "";
        }
    }

    private static boolean godzilla(String s) {
        return has(s, "Cipher.getInstance(\"AES\")") && has(s, "md5.substring(0, 16)")
                && has(s, "md5.substring(16)") && has(s, "ByteArrayOutputStream")
                && has(s, "payload") && has(s, "equals(byteArrayOutputStream)")
                && has(s, "equals(httpServletRequest)");
    }

    private static boolean behinder(String s) {
        return has(s, "Cipher.getInstance(\"AES\")") && has(s, "setAttribute(\"u\"")
                && has(s, "getReader().readLine()") && has(s, "HashMap")
                && has(s, "request") && has(s, "response") && has(s, "session")
                && has(s, "equals(hashMap)");
    }

    private static boolean antSword(String s) {
        return has(s, "base64Decode") && has(s, "getParameter") && has(s, "defineClass")
                && has(s, "newInstance") && (has(s, "equals(new Object[]{request, response})")
                || has(s, "equals(new Object[]{httpServletRequest, httpServletResponse})"))
                && !has(s, "Cipher.getInstance(\"AES\")") && !has(s, "md5.substring");
    }

    private static boolean neoreGeorg(String s) {
        return has(s, "namespace") && has(s, "base64Bytes") && has(s, "hello")
                && has(s, "gzipDecompress") && has(s, "getResponseFromRequest")
                && has(s, "equals(arrobject)");
    }

    private static boolean suo5(String s, String className) {
        return (has(s, "suo5") || has(className, "suo5")) && has(s, "GZipBase64")
                && has(s, "gzipDecompress") && has(s, "defineClass")
                && has(s, "equals(new Object[]{httpServletRequest, httpServletResponse})");
    }

    private static boolean websocketProxy(String s) {
        return has(s, "extends Endpoint") && has(s, "MessageHandler.Whole<ByteBuffer>")
                && has(s, "AsynchronousSocketChannel")
                && has(s, "HTTP/1.1 200 Connection Established") && has(s, "sendBinary");
    }

    private static boolean commandShell(String s, DetectionResult result) {
        return (has(s, "ProcessBuilder") || has(s, "Runtime.getRuntime().exec") || tag(result, "command"))
                && (has(s, "getParameter") || has(s, "getHeader"));
    }

    private static String entryOf(Class<?> clazz, String source) {
        if (assignable(clazz, "javax.servlet.Filter") || assignable(clazz, "jakarta.servlet.Filter")) return "Filter";
        if (assignable(clazz, "javax.servlet.Servlet") || assignable(clazz, "jakarta.servlet.Servlet")) return "Servlet";
        if (assignable(clazz, "javax.servlet.ServletRequestListener") || assignable(clazz, "jakarta.servlet.ServletRequestListener")
                || assignable(clazz, "javax.servlet.ServletContextListener") || assignable(clazz, "jakarta.servlet.ServletContextListener")) return "Listener";
        if (assignable(clazz, "org.apache.catalina.Valve")) return "Valve";
        if (assignable(clazz, "org.springframework.web.servlet.HandlerInterceptor")) return "Spring HandlerInterceptor";
        if (assignable(clazz, "org.springframework.web.servlet.mvc.Controller")) return "Spring Controller";
        if (assignable(clazz, "javax.websocket.Endpoint") || assignable(clazz, "jakarta.websocket.Endpoint") || has(source, "extends Endpoint")) return "WebSocket Endpoint";
        return "";
    }

    private static String loaderOf(String s) {
        List<String> values = new ArrayList<String>();
        if (has(s, "extends ClassLoader")) add(values, "extends ClassLoader");
        if (has(s, "defineClass")) add(values, "defineClass");
        if (has(s, "newInstance")) add(values, "newInstance");
        if (has(s, "GZIPInputStream") || has(s, "gzipDecompress")) add(values, "gzip stage");
        return join(values);
    }

    private static String cryptoOf(String s) {
        List<String> values = new ArrayList<String>();
        if (has(s, "Cipher.getInstance(\"AES\")")) add(values, "AES");
        if (has(s, "base64Decode") || has(s, "Base64") || has(s, "BASE64Decoder")) add(values, "Base64");
        if (has(s, "md5.substring")) add(values, "MD5 wrapper");
        if (has(s, "base64Bytes") || has(s, "chars =")) add(values, "custom base64 alphabet");
        return join(values);
    }

    private static String protocolOf(String s) {
        List<String> values = new ArrayList<String>();
        if (has(s, "md5.substring(0, 16)") && has(s, "md5.substring(16)")) add(values, "md5-wrapped encrypted response");
        if (has(s, "setAttribute(\"u\"")) add(values, "session key marker");
        if (has(s, "HTTP/1.1 200 Connection Established")) add(values, "HTTP CONNECT over WebSocket");
        if (has(s, "cmd.exe") || has(s, "/bin/sh")) add(values, "OS command execution");
        return join(values);
    }

    private static String contextOf(String s) {
        List<String> values = new ArrayList<String>();
        if (has(s, "equals(hashMap)")) add(values, "equals(HashMap request/response/session)");
        if (has(s, "equals(new Object[]{request, response})") || has(s, "equals(new Object[]{httpServletRequest, httpServletResponse})")) add(values, "equals(Object[] request/response)");
        if (has(s, "equals(byteArrayOutputStream)")) add(values, "equals(ByteArrayOutputStream)");
        if (has(s, "AsynchronousSocketChannel")) add(values, "socket channel forwarding");
        return join(values);
    }

    private static boolean assignable(Class<?> clazz, String target) {
        Class<?> current = clazz;
        while (current != null) {
            if (target.equals(current.getName())) return true;
            Class<?>[] interfaces = current.getInterfaces();
            for (int i = 0; i < interfaces.length; i++) {
                if (interfaceMatches(interfaces[i], target)) return true;
            }
            current = current.getSuperclass();
        }
        return false;
    }

    private static boolean interfaceMatches(Class<?> type, String target) {
        if (type == null) return false;
        if (target.equals(type.getName())) return true;
        Class<?>[] parents = type.getInterfaces();
        for (int i = 0; i < parents.length; i++) {
            if (interfaceMatches(parents[i], target)) return true;
        }
        return false;
    }

    private static boolean tag(DetectionResult result, String tag) {
        return result != null && tag != null && result.getTags().contains(tag);
    }

    private static boolean has(String source, String needle) {
        return source != null && needle != null && source.indexOf(needle) >= 0;
    }

    private static void add(List<String> values, String value) {
        if (value != null && value.length() > 0 && !values.contains(value)) values.add(value);
    }

    private static String join(List<String> values) {
        StringBuilder builder = new StringBuilder();
        for (int i = 0; i < values.size(); i++) {
            if (i > 0) builder.append(", ");
            builder.append(values.get(i));
        }
        return builder.toString();
    }
}
