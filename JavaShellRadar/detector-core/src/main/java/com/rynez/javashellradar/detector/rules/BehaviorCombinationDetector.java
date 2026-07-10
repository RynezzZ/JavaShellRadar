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
        if (isClassicServletProxyTunnel(context)) {
            result.addEvidence(new Evidence(getName(), "servlet-binary-proxy-tunnel",
                    "No-CodeSource servlet entry combines SUO5-like binary frame protocol and socket/HTTP forwarding",
                    RiskScore.HIGH, "behavior.tunnel"));
        }
    }

    private static boolean isWebFluxReactorTcpTunnel(DetectionContext context, DetectionResult result) {
        String location = context.getLocation();
        return (location == null || location.length() == 0)
                && isWebFluxEntry(context.getTargetClass())
                && hasRule(result, "source.webflux.http")
                && hasRule(result, "method.reactor.tcp")
                && hasRule(result, "method.reactive.sink");
    }

    private static boolean isWebFluxEntry(Class clazz) {
        return assignable(clazz, "org.springframework.web.server.WebFilter")
                || assignable(clazz, "org.springframework.web.server.WebHandler");
    }

    private static boolean isClassicServletProxyTunnel(DetectionContext context) {
        String location = context.getLocation();
        if (location != null && location.length() > 0) {
            return false;
        }
        if (!isServletEntry(context.getTargetClass())) {
            return false;
        }
        byte[] bytecode = context.getBytecode();
        if (bytecode == null || bytecode.length == 0) {
            return false;
        }
        try {
            final ClassicProxySignals signals = new ClassicProxySignals();
            ClassReader reader = new ClassReader(bytecode);
            reader.accept(new ClassVisitor(Opcodes.ASM9) {
                public MethodVisitor visitMethod(int access, String name, String descriptor, String signature, String[] exceptions) {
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
            return signals.matches();
        } catch (Throwable ignored) {
            return false;
        }
    }

    private static boolean isServletEntry(Class clazz) {
        return assignable(clazz, "javax.servlet.Filter")
                || assignable(clazz, "jakarta.servlet.Filter")
                || assignable(clazz, "javax.servlet.Servlet")
                || assignable(clazz, "jakarta.servlet.Servlet")
                || assignable(clazz, "javax.servlet.ServletRequestListener")
                || assignable(clazz, "jakarta.servlet.ServletRequestListener")
                || assignable(clazz, "javax.servlet.ServletContextListener")
                || assignable(clazz, "jakarta.servlet.ServletContextListener");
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

    private static final class ClassicProxySignals {
        private boolean plainMode;
        private boolean binaryMode;
        private boolean accelBuffering;
        private boolean actionKey;
        private boolean dataKey;
        private boolean hostKey;
        private boolean portKey;
        private boolean socketForwarding;
        private boolean httpForwarding;

        private void acceptString(String value) {
            if ("application/plain".equals(value)) {
                plainMode = true;
            } else if ("application/octet-stream".equals(value)) {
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
            }
        }

        private void acceptInvoke(String ownerName, String methodName) {
            if ("java.net.Socket".equals(ownerName)
                    && ("<init>".equals(methodName) || "connect".equals(methodName)
                    || "getInputStream".equals(methodName) || "getOutputStream".equals(methodName))) {
                socketForwarding = true;
                return;
            }
            if ("java.nio.channels.SocketChannel".equals(ownerName)
                    && ("open".equals(methodName) || "connect".equals(methodName))) {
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
            }
        }

        private boolean matches() {
            return plainMode
                    && binaryMode
                    && accelBuffering
                    && actionKey
                    && (dataKey || (hostKey && portKey))
                    && (socketForwarding || httpForwarding);
        }
    }
}
