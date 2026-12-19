package com.rynez.javashellradar.detector.rules;

import com.rynez.javashellradar.detector.DetectionContext;
import com.rynez.javashellradar.detector.DetectionResult;
import com.rynez.javashellradar.detector.Detector;
import com.rynez.javashellradar.detector.Evidence;
import com.rynez.javashellradar.detector.score.RiskScore;
import org.objectweb.asm.ClassReader;
import org.objectweb.asm.ClassVisitor;
import org.objectweb.asm.MethodVisitor;
import org.objectweb.asm.Opcodes;

import java.util.List;

public class BehaviorCombinationDetector implements Detector {
    public String getName() {
        return "behavior-combination";
    }

    public void detect(DetectionContext context, DetectionResult result) {
        if (context == null || result == null) {
            return;
        }
        if (isWebFluxReactorTcpTunnel(context, result)) {
            result.addEvidence(new Evidence(getName(), "webflux-reactor-tcp-tunnel",
                    "No-CodeSource WebFlux entry combines request/response access, reactive sink flow, and Reactor Netty TcpClient forwarding",
                    RiskScore.HIGH, "behavior.tunnel"));
        }
        if (!isMemoryOnlyOrMismatched(context)) {
            return;
        }
        byte[] bytecode = context.getBytecode();
        if (bytecode == null || bytecode.length == 0) {
            return;
        }
        try {
            final BehavioralSignals signals = new BehavioralSignals();
            ClassReader reader = new ClassReader(bytecode);
            reader.accept(new ClassVisitor(Opcodes.ASM9) {
                public MethodVisitor visitMethod(int access, String name, String descriptor, String signature, String[] exceptions) {
                    if ("equals".equals(name) && "(Ljava/lang/Object;)Z".equals(descriptor)) {
                        signals.overridesEquals = true;
                    }
                    return new MethodVisitor(Opcodes.ASM9) {
                        public void visitLdcInsn(Object value) {
                            if (value instanceof String) {
                                signals.acceptString((String) value);
                            }
                        }

                        public void visitMethodInsn(int opcode, String owner, String name, String descriptor, boolean isInterface) {
                            String ownerName = owner == null ? "" : owner.replace('/', '.');
                            signals.acceptInvoke(ownerName, name);
                        }
                    };
                }
            }, ClassReader.SKIP_DEBUG | ClassReader.SKIP_FRAMES);

            boolean webEntry = isWebEntry(context) || signals.overridesEquals || signals.webStreamIo;
            if (webEntry && signals.matchesSuo5Tunnel()) {
                result.addEvidence(new Evidence(getName(), "servlet-binary-proxy-tunnel",
                        "No-CodeSource web entry combines SUO5-like binary frame protocol and socket/HTTP forwarding",
                        RiskScore.HIGH, "behavior.tunnel"));
            } else if (signals.matchesHttpSocketProxyTunnel(isWebEntry(context))) {
                result.addEvidence(new Evidence(getName(), "http-socket-proxy-tunnel",
                        "No-CodeSource class combines HTTP request/response streaming with raw Socket/SocketChannel tunneling",
                        RiskScore.HIGH, "behavior.tunnel"));
            }

            if (signals.matchesReflectiveForkAndExec()) {
                result.addEvidence(new Evidence(getName(), "reflection-fork-and-exec",
                        "No-CodeSource class references JDK ProcessImpl/UNIXProcess forkAndExec for reflective command execution",
                        RiskScore.HIGH, "command"));
            }
            if (signals.matchesReflectiveUnsafeBypass()) {
                result.addEvidence(new Evidence(getName(), "reflection-unsafe-access",
                        "No-CodeSource class reflectively accesses Unsafe internals (theUnsafe + low-level memory/module mutation)",
                        RiskScore.MEDIUM, "unsafe"));
            }
        } catch (Throwable ignored) {
        }
    }

    private static boolean isMemoryOnlyOrMismatched(DetectionContext context) {
        String location = context.getLocation();
        if (location == null || location.length() == 0) {
            return true;
        }
        return context.isCodeSourceBytecodeCompared() && !context.isCodeSourceBytecodeMatch();
    }

    private static boolean isWebFluxReactorTcpTunnel(DetectionContext context, DetectionResult result) {
        String location = context.getLocation();
        return (location == null || location.length() == 0)
                && isWebFluxEntry(context)
                && hasRule(result, "source.webflux.http")
                && hasRule(result, "method.reactor.tcp")
                && hasRule(result, "method.reactive.sink");
    }

    private static boolean isWebFluxEntry(DetectionContext context) {
        if (context == null) {
            return false;
        }
        if (isWebFluxEntry(context.getTargetClass())) {
            return true;
        }
        byte[] bytecode = context.getBytecode();
        if (bytecode == null || bytecode.length == 0) {
            return false;
        }
        try {
            String[] interfaces = new ClassReader(bytecode).getInterfaces();
            for (int i = 0; i < interfaces.length; i++) {
                String name = interfaces[i].replace('/', '.');
                if ("org.springframework.web.server.WebFilter".equals(name)
                        || "org.springframework.web.server.WebHandler".equals(name)) {
                    return true;
                }
            }
        } catch (Throwable ignored) {
            return false;
        }
        return false;
    }

    private static boolean isWebFluxEntry(Class clazz) {
        return assignable(clazz, "org.springframework.web.server.WebFilter")
                || assignable(clazz, "org.springframework.web.server.WebHandler");
    }

    private static boolean isWebEntry(DetectionContext context) {
        if (context == null) {
            return false;
        }
        Class clazz = context.getTargetClass();
        if (clazz != null && isWebEntryClass(clazz)) {
            return true;
        }
        byte[] bytecode = context.getBytecode();
        if (bytecode == null || bytecode.length == 0) {
            return false;
        }
        try {
            ClassReader reader = new ClassReader(bytecode);
            String superName = reader.getSuperName();
            if (superName != null && isWebEntryTypeName(superName.replace('/', '.'))) {
                return true;
            }
            String[] interfaces = reader.getInterfaces();
            for (int i = 0; i < interfaces.length; i++) {
                if (isWebEntryTypeName(interfaces[i].replace('/', '.'))) {
                    return true;
                }
            }
        } catch (Throwable ignored) {
        }
        return false;
    }

    private static boolean isWebEntryClass(Class clazz) {
        return assignable(clazz, "javax.servlet.Filter")
                || assignable(clazz, "jakarta.servlet.Filter")
                || assignable(clazz, "javax.servlet.Servlet")
                || assignable(clazz, "jakarta.servlet.Servlet")
                || assignable(clazz, "javax.servlet.ServletRequestListener")
                || assignable(clazz, "jakarta.servlet.ServletRequestListener")
                || assignable(clazz, "javax.servlet.ServletContextListener")
                || assignable(clazz, "jakarta.servlet.ServletContextListener")
                || assignable(clazz, "org.apache.catalina.Valve")
                || assignable(clazz, "com.tongweb.catalina.Valve")
                || assignable(clazz, "com.tongweb.container.Valve")
                || assignable(clazz, "com.tongweb.server.Valve")
                || assignable(clazz, "com.tongweb.web.thor.Valve")
                || assignable(clazz, "org.eclipse.jetty.server.Handler")
                || assignable(clazz, "io.undertow.server.HttpHandler")
                || assignable(clazz, "org.springframework.web.servlet.HandlerInterceptor")
                || assignable(clazz, "org.springframework.web.servlet.mvc.Controller")
                || assignable(clazz, "org.springframework.web.server.WebFilter")
                || assignable(clazz, "org.springframework.web.server.WebHandler");
    }

    private static boolean isWebEntryTypeName(String name) {
        return "javax.servlet.Filter".equals(name)
                || "jakarta.servlet.Filter".equals(name)
                || "javax.servlet.Servlet".equals(name)
                || "jakarta.servlet.Servlet".equals(name)
                || "javax.servlet.http.HttpServlet".equals(name)
                || "jakarta.servlet.http.HttpServlet".equals(name)
                || "javax.servlet.ServletRequestListener".equals(name)
                || "jakarta.servlet.ServletRequestListener".equals(name)
                || "org.apache.catalina.Valve".equals(name)
                || "org.apache.catalina.valves.ValveBase".equals(name)
                || "org.eclipse.jetty.server.Handler".equals(name)
                || "org.eclipse.jetty.server.handler.AbstractHandler".equals(name)
                || "org.eclipse.jetty.server.Handler$Abstract".equals(name)
                || "io.undertow.server.HttpHandler".equals(name)
                || "org.springframework.web.servlet.HandlerInterceptor".equals(name)
                || "org.springframework.web.server.WebFilter".equals(name)
                || "org.springframework.web.server.WebHandler".equals(name);
    }

    private static boolean assignable(Class clazz, String target) {
        Class current = clazz;
        while (current != null) {
            if (target.equals(current.getName())) {
                return true;
            }
            Class[] interfaces = current.getInterfaces();
            for (int i = 0; i < interfaces.length; i++) {
                if (interfaceMatches(interfaces[i], target)) {
                    return true;
                }
            }
            current = current.getSuperclass();
        }
        return false;
    }

    private static boolean interfaceMatches(Class type, String target) {
        if (type == null) {
            return false;
        }
        if (target.equals(type.getName())) {
            return true;
        }
        Class[] parents = type.getInterfaces();
        for (int i = 0; i < parents.length; i++) {
            if (interfaceMatches(parents[i], target)) {
                return true;
            }
        }
        return false;
    }

    private static boolean hasRule(DetectionResult result, String rule) {
        List evidenceList = result.getEvidenceList();
        for (int i = 0; i < evidenceList.size(); i++) {
            Evidence evidence = (Evidence) evidenceList.get(i);
            if (rule.equals(evidence.getRuleName())) {
                return true;
            }
        }
        return false;
    }

    private static final class BehavioralSignals {
        private boolean overridesEquals;
        private boolean plainMode;
        private boolean binaryMode;
        private boolean accelBuffering;
        private boolean actionKey;
        private boolean dataKey;
        private boolean hostKey;
        private boolean portKey;
        private boolean proxyKeyword;
        private boolean webReqIo;
        private boolean webRespIo;
        private boolean webStreamIo;
        private boolean socketForwarding;
        private boolean httpForwarding;
        private boolean processImplClass;
        private boolean forkAndExecMethod;
        private boolean unsafeClassName;
        private boolean theUnsafeField;
        private boolean unsafeMutationMethod;

        private void acceptString(String value) {
            if ("application/plain".equals(value)) {
                plainMode = true;
            } else if ("application/octet-stream".equals(value) || "text/event-stream".equals(value)) {
                binaryMode = true;
            } else if ("X-Accel-Buffering".equals(value)) {
                accelBuffering = true;
            } else if ("ac".equals(value)) {
                actionKey = true;
            } else if ("dt".equals(value)) {
                dataKey = true;
            } else if ("h".equals(value)) {
                hostKey = true;
            } else if ("p".equals(value)) {
                portKey = true;
            } else if ("CONNECT".equals(value) || "Transfer-Encoding".equals(value)
                    || "chunked".equals(value) || "X-STATUS".equals(value)
                    || "X-CMD".equals(value) || "X-TARGET".equals(value)) {
                proxyKeyword = true;
            } else if ("getInputStream".equals(value) || "getHeader".equals(value) || "getParameter".equals(value)) {
                webReqIo = true;
                updateWebStreamIo();
            } else if ("getOutputStream".equals(value) || "setHeader".equals(value)
                    || "flushBuffer".equals(value) || "setStatus".equals(value)) {
                webRespIo = true;
                updateWebStreamIo();
            } else if ("java.lang.UNIXProcess".equals(value) || "java.lang.ProcessImpl".equals(value)) {
                processImplClass = true;
            } else if ("forkAndExec".equals(value)) {
                forkAndExecMethod = true;
            } else if ("sun.misc.Unsafe".equals(value) || "jdk.internal.misc.Unsafe".equals(value)) {
                unsafeClassName = true;
            } else if ("theUnsafe".equals(value)) {
                theUnsafeField = true;
            } else if ("objectFieldOffset".equals(value) || "putObject".equals(value)
                    || "putObjectVolatile".equals(value) || "allocateInstance".equals(value)
                    || "defineClass".equals(value) || "defineAnonymousClass".equals(value)) {
                unsafeMutationMethod = true;
            }
        }

        private void acceptInvoke(String ownerName, String methodName) {
            if ("java.net.Socket".equals(ownerName)
                    && ("<init>".equals(methodName) || "connect".equals(methodName)
                    || "getInputStream".equals(methodName) || "getOutputStream".equals(methodName))) {
                socketForwarding = true;
                return;
            }
            if (("java.nio.channels.SocketChannel".equals(ownerName)
                    || "java.nio.channels.AsynchronousSocketChannel".equals(ownerName))
                    && ("open".equals(methodName) || "connect".equals(methodName)
                    || "read".equals(methodName) || "write".equals(methodName))) {
                socketForwarding = true;
                return;
            }
            if ("java.net.URL".equals(ownerName) && "openConnection".equals(methodName)) {
                httpForwarding = true;
                return;
            }
            if (("java.net.HttpURLConnection".equals(ownerName) || "javax.net.ssl.HttpsURLConnection".equals(ownerName))
                    && ("setRequestMethod".equals(methodName) || "getInputStream".equals(methodName)
                    || "getOutputStream".equals(methodName) || "getResponseCode".equals(methodName))) {
                httpForwarding = true;
                return;
            }
            if (isWebRequestOwner(ownerName)
                    && ("getInputStream".equals(methodName) || "getReader".equals(methodName)
                    || "getHeader".equals(methodName) || "getParameter".equals(methodName)
                    || "getRequestURI".equals(methodName) || "getMethod".equals(methodName))) {
                webReqIo = true;
                updateWebStreamIo();
            } else if (isWebResponseOwner(ownerName)
                    && ("getOutputStream".equals(methodName) || "getWriter".equals(methodName)
                    || "setHeader".equals(methodName) || "setStatus".equals(methodName)
                    || "flushBuffer".equals(methodName))) {
                webRespIo = true;
                updateWebStreamIo();
            } else if ("io.undertow.server.HttpServerExchange".equals(ownerName)
                    && ("getInputStream".equals(methodName) || "getOutputStream".equals(methodName)
                    || "getRequestHeaders".equals(methodName) || "getResponseHeaders".equals(methodName))) {
                webReqIo = true;
                webRespIo = true;
                webStreamIo = true;
            }
        }

        private void updateWebStreamIo() {
            if (webReqIo && webRespIo) {
                webStreamIo = true;
            }
        }

        private static boolean isWebRequestOwner(String ownerName) {
            return ownerName.indexOf("ServletRequest") >= 0
                    || "org.apache.catalina.connector.Request".equals(ownerName)
                    || "org.eclipse.jetty.server.Request".equals(ownerName);
        }

        private static boolean isWebResponseOwner(String ownerName) {
            return ownerName.indexOf("ServletResponse") >= 0
                    || "org.apache.catalina.connector.Response".equals(ownerName)
                    || "org.eclipse.jetty.server.Response".equals(ownerName);
        }

        private boolean matchesSuo5Tunnel() {
            if (!(socketForwarding || httpForwarding)) {
                return false;
            }
            // Classic Suo5 v1
            if (plainMode && binaryMode && accelBuffering && actionKey
                    && (dataKey || (hostKey && portKey))) {
                return true;
            }
            // Suo5 v2 (dropped application/plain)
            return accelBuffering && actionKey && (dataKey || (hostKey && portKey))
                    && (binaryMode || (dataKey && hostKey && portKey));
        }

        private boolean matchesHttpSocketProxyTunnel(boolean isWebEntry) {
            if (!socketForwarding) {
                return false;
            }
            if (webStreamIo && (accelBuffering || proxyKeyword || binaryMode || isWebEntry)) {
                return true;
            }
            return isWebEntry && (accelBuffering || proxyKeyword);
        }

        private boolean matchesReflectiveForkAndExec() {
            return processImplClass && forkAndExecMethod;
        }

        private boolean matchesReflectiveUnsafeBypass() {
            return unsafeClassName && theUnsafeField && unsafeMutationMethod;
        }
    }
}
