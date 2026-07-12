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

        if (tag(result, "agent.injector")) {
            type = "agent-based memory shell injector";
            confidence = "high";
            add(reasons, "Instrumentation transformer retransforms protected request-path methods");
            add(reasons, "embedded payload is reflectively defined into the target runtime");
        } else if (tag(result, "agent.hook")) {
            type = "agent-hook memory shell";
            confidence = "high";
            add(reasons, "protected request-path method was short-circuited by an injected helper");
            add(reasons, "Object.equals(Object[]) gate with Throwable swallowing matches agent shell injection flow");
        } else if (embeddedJspPayload(className, source, result)) {
            type = "JSP embedded-payload injector";
            confidence = "high";
            add(reasons, "generated JSP contains an embedded Java class payload");
            add(reasons, "payload bytes are decoded, dynamically defined, and instantiated");
        } else if (jspLoaderHelper(className, source, result)) {
            type = "JSP payload-loader helper";
            confidence = "high";
            add(reasons, "nested JSP ClassLoader helper exposes defineClass for payload bytes");
        } else if (godzilla(source)) {
            type = "Godzilla-like";
            confidence = "high";
            add(reasons, "AES + md5 response wrapper");
            add(reasons, "static payload class cache");
            add(reasons, "payload equals-chain with request/context and encrypted bytes");
        } else if (behinder(source)) {
            type = "Behinder-like";
            confidence = "high";
            add(reasons, "AES decrypts request body");
            add(reasons, "session attribute u stores password/key");
            add(reasons, "payload receives request/response/session map");
        } else if (encryptedJspDynamicLoader(className, source)) {
            type = "encrypted JSP dynamic-loader webshell";
            confidence = "high";
            add(reasons, "generated JSP reads attacker-controlled request bytes");
            add(reasons, "Base64/AES decoding feeds a dynamically defined class");
            add(reasons, "the decoded class is instantiated and invoked with the JSP context");
        } else if (suo5v2Loader(source, className)) {
            type = "suo5v2-like embedded proxy loader";
            confidence = has(source, "suo5") ? "high" : "medium";
            add(reasons, "embedded gzip/base64 second stage");
            add(reasons, "static class cache and equals(request,response)");
        } else if (websocketCommandShell(entry, result)) {
            type = "WebSocket command-shell";
            confidence = tag(result, "runtime.component.no-location") ? "high" : "medium";
            add(reasons, "registered WebSocket endpoint executes an operating-system command");
            add(reasons, "WebSocket message handling is the command input channel");
        } else if (websocketProxy(source)) {
            type = "WebSocket proxy/tunnel";
            confidence = "high";
            add(reasons, "WebSocket ByteBuffer tunnel");
            add(reasons, "AsynchronousSocketChannel connect/read/write");
            add(reasons, "HTTP CONNECT response markers");
        } else if (suo5WebFluxProxy(source, className)) {
            type = "suo5-like WebFlux proxy/tunnel";
            confidence = "high";
            add(reasons, "WebFlux WebFilter entry");
            add(reasons, "Reactor Netty TcpClient forwarding");
            add(reasons, "custom binary frame markers");
        } else if (suo5ClassicProxy(source, className)) {
            type = "suo5-like servlet proxy/tunnel";
            confidence = "high";
            add(reasons, "header-gated streaming proxy protocol");
            add(reasons, "application/plain and application/octet-stream modes");
            add(reasons, "custom ac/dt/h/p/id binary frame markers");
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
        boolean payloadLoader = has(s, "payload") && (has(s, "defineClass") || has(s, "reflectionDefineClass"));
        boolean equalsChain = has(s, "ByteArrayOutputStream") && has(s, ".equals(")
                && (has(s, "equals(data)") || has(s, "equals(bytes)") || has(s, "equals(arrOut)")
                || has(s, "equals(byteArrayOutputStream)"));
        boolean entryShape = hasAny(s, "HttpServletRequest", "ServerWebExchange", "ChannelHandlerContext",
                "MessageHandler.Whole<ByteBuffer>", "DubboService");
        return has(s, "Cipher.getInstance(\"AES\")") && has(s, "md5.substring(0, 16)")
                && has(s, "md5.substring(16)") && has(s, "ByteArrayOutputStream")
                && payloadLoader && equalsChain && entryShape;
    }

    private static boolean behinder(String s) {
        return has(s, "Cipher.getInstance(\"AES\")") && has(s, "setAttribute(\"u\"")
                && hasAny(s, "getReader().readLine()", "readLine()") && has(s, "HashMap")
                && has(s, "request") && has(s, "response") && has(s, "session")
                && has(s, "defineClass") && has(s, "newInstance") && has(s, ".equals(")
                && !has(s, "md5.substring");
    }

    private static boolean antSword(String s) {
        return has(s, "base64Decode") && has(s, "getParameter") && has(s, "defineClass")
                && has(s, "newInstance") && (has(s, "equals(new Object[]{request, response})")
                || has(s, "equals(new Object[]{httpServletRequest, httpServletResponse})"))
                && !has(s, "Cipher.getInstance(\"AES\")") && !has(s, "md5.substring");
    }

    private static boolean encryptedJspDynamicLoader(String className, String source) {
        boolean generatedJsp = isGeneratedJsp(className);
        boolean requestBytes = hasAny(source, "getInputStream().read", "request.getReader()", "getReader().readLine()");
        boolean encrypted = has(source, "Cipher.getInstance(\"AES") || has(source, "SecretKeySpec");
        boolean decoded = hasAny(source, "java.util.Base64", "BASE64Decoder", "decodeBuffer");
        boolean executed = has(source, "newInstance") && has(source, ".equals(");
        boolean dynamicLoader = has(source, "defineClass") || has(source, "extends ClassLoader")
                || (has(source, ".g(this.Decrypt(") && has(source, ").newInstance().equals("));
        return generatedJsp && requestBytes && encrypted && decoded && executed && dynamicLoader;
    }

    private static boolean embeddedJspPayload(String className, String source, DetectionResult result) {
        boolean payload = tag(result, "payload") || hasAny(source, "yv66vg", "CAFEBABE");
        boolean decoded = hasAny(source, "java.util.Base64", "BASE64Decoder", "parseBase64Binary", "base64Decode");
        boolean executed = has(source, "defineClass") && has(source, "newInstance");
        return isGeneratedJsp(className) && payload && decoded && executed;
    }

    private static boolean jspLoaderHelper(String className, String source, DetectionResult result) {
        return isGeneratedJsp(className) && className.indexOf('$') >= 0
                && (className.endsWith("$ClassDefiner") || className.endsWith("$U"))
                && (tag(result, "defineClass") || has(source, "defineClass"));
    }

    private static boolean isGeneratedJsp(String className) {
        return className != null && (className.endsWith("_jsp") || className.indexOf("_jsp$") >= 0);
    }

    private static boolean neoreGeorg(String s) {
        return has(s, "namespace") && has(s, "base64Bytes") && has(s, "hello")
                && has(s, "gzipDecompress") && has(s, "defineClass")
                && hasAny(s, "equals(arrobject)", "equals(args)", "equals(map)");
    }

    private static boolean suo5v2Loader(String s, String className) {
        return (has(s, "suo5V2GZipBase64") || has(s, "Suo5v2") || has(className, "Suo5v2"))
                && has(s, "gzipDecompress") && has(s, "defineClass")
                && has(s, "newInstance") && has(s, "equals(new Object[]{request, response})");
    }

    private static boolean websocketProxy(String s) {
        return has(s, "extends Endpoint") && has(s, "MessageHandler.Whole<ByteBuffer>")
                && has(s, "AsynchronousSocketChannel")
                && has(s, "HTTP/1.1 200 Connection Established") && has(s, "sendBinary");
    }

    private static boolean websocketCommandShell(String entry, DetectionResult result) {
        return "WebSocket Endpoint".equals(entry) && tag(result, "command")
                && tag(result, "runtime.component");
    }

    private static boolean suo5WebFluxProxy(String s, String className) {
        return (has(s, "implements WebFilter") || has(className, "WebFilter"))
                && has(s, "TcpClient.create()")
                && has(s, "application/octet-stream")
                && has(s, "X-Accel-Buffering")
                && has(s, "HashMap")
                && has(s, "ac")
                && has(s, "dt")
                && has(s, "getLocalAddress");
    }

    private static boolean suo5ClassicProxy(String s, String className) {
        boolean entry = hasAny(className, "Suo5", "suo5") || hasAny(s, "headerName", "headerValue");
        boolean protocol = has(s, "application/plain") && has(s, "application/octet-stream")
                && has(s, "X-Accel-Buffering") && has(s, "unmarshal")
                && has(s, "marshal") && has(s, "newData") && has(s, "newStatus");
        boolean tunnel = hasAny(s, "new Socket()", "SocketChannel.open()", "TcpClient.create()")
                || (has(s, "HttpURLConnection") && has(s, "redirect"));
        boolean frameKeys = has(s, "\"ac\"") && (has(s, "\"dt\"") || has(s, "\"h\"") || has(s, "\"p\""));
        return entry && protocol && tunnel && frameKeys;
    }

    private static boolean commandShell(String s, DetectionResult result) {
        return (has(s, "ProcessBuilder") || has(s, "Runtime.getRuntime().exec") || tag(result, "command"))
                && (has(s, "getParameter") || has(s, "getHeader") || has(s, "HttpHeaders") || has(s, "request.uri()"));
    }

    private static String entryOf(Class<?> clazz, String source) {
        if (assignable(clazz, "javax.servlet.Filter") || assignable(clazz, "jakarta.servlet.Filter")) return "Filter";
        if (assignable(clazz, "javax.servlet.Servlet") || assignable(clazz, "jakarta.servlet.Servlet")) return "Servlet";
        if (assignable(clazz, "javax.servlet.ServletRequestListener") || assignable(clazz, "jakarta.servlet.ServletRequestListener")
                || assignable(clazz, "javax.servlet.ServletContextListener") || assignable(clazz, "jakarta.servlet.ServletContextListener")) return "Listener";
        if (assignable(clazz, "org.apache.catalina.Valve")) return "Valve";
        if (assignable(clazz, "com.tongweb.web.thor.Valve")
                || assignable(clazz, "com.tongweb.catalina.Valve")
                || assignable(clazz, "com.tongweb.server.Valve")) return "TongWeb Valve";
        if (assignable(clazz, "org.springframework.web.servlet.HandlerInterceptor")) return "Spring HandlerInterceptor";
        if (assignable(clazz, "org.springframework.web.servlet.mvc.Controller")) return "Spring Controller";
        if (assignable(clazz, "org.springframework.web.server.WebFilter")) return "Spring WebFlux WebFilter";
        if (assignable(clazz, "org.springframework.web.server.WebHandler")) return "Spring WebFlux WebHandler";
        if (assignable(clazz, "org.springframework.web.reactive.function.server.HandlerFunction")) return "Spring WebFlux HandlerFunction";
        if (assignable(clazz, "io.netty.channel.ChannelHandler")) return "Netty ChannelHandler";
        if (assignable(clazz, "reactor.netty.ChannelPipelineConfigurer")) return "Reactor Netty ChannelPipelineConfigurer";
        if (assignable(clazz, "javax.websocket.Endpoint") || assignable(clazz, "jakarta.websocket.Endpoint") || has(source, "extends Endpoint")) return "WebSocket Endpoint";
        if (assignable(clazz, "org.eclipse.jetty.server.Handler")) return "Jetty Handler";
        if (assignable(clazz, "org.eclipse.jetty.server.HttpConfiguration$Customizer")) return "Jetty HttpConfiguration Customizer";
        if (assignable(clazz, "io.undertow.server.HttpHandler")) return "Undertow HttpHandler";
        if (assignable(clazz, "com.opensymphony.xwork2.Action")) return "Struts2 Action";
        if (assignable(clazz, "org.apache.dubbo.rpc.Filter") || assignable(clazz, "com.alibaba.dubbo.rpc.Filter")) return "Dubbo Filter";
        if (has(source, "ServerWebExchange") && has(source, "ResponseEntity")) return "Spring WebFlux HandlerMethod";
        return "";
    }

    private static String loaderOf(String s) {
        List<String> values = new ArrayList<String>();
        if (has(s, "extends ClassLoader")) add(values, "extends ClassLoader");
        if (has(s, "defineClass")) add(values, "defineClass");
        if (has(s, "newInstance")) add(values, "newInstance");
        if (has(s, "GZIPInputStream") || has(s, "gzipDecompress")) add(values, "gzip stage");
        if (has(s, "suo5V2GZipBase64")) add(values, "embedded gzip/base64 class");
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
        if (has(s, "X-Accel-Buffering") && has(s, "application/octet-stream")) add(values, "streaming binary proxy");
        if (has(s, "application/plain") && has(s, "application/octet-stream")) add(values, "suo5 streaming modes");
        return join(values);
    }

    private static String contextOf(String s) {
        List<String> values = new ArrayList<String>();
        if (has(s, "equals(hashMap)")) add(values, "equals(HashMap request/response/session)");
        if (has(s, "equals(new Object[]{request, response})") || has(s, "equals(new Object[]{httpServletRequest, httpServletResponse})")) add(values, "equals(Object[] request/response)");
        if (has(s, "equals(byteArrayOutputStream)")) add(values, "equals(ByteArrayOutputStream)");
        if (has(s, "AsynchronousSocketChannel")) add(values, "socket channel forwarding");
        if (has(s, "new Socket()") || has(s, "SocketChannel.open()")) add(values, "socket forwarding");
        if (has(s, "TcpClient.create()")) add(values, "Reactor Netty TcpClient forwarding");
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

    private static boolean hasAny(String source, String... needles) {
        if (source == null || needles == null) return false;
        for (int i = 0; i < needles.length; i++) {
            if (has(source, needles[i])) return true;
        }
        return false;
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
