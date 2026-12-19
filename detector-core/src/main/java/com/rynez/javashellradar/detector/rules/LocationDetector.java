package com.rynez.javashellradar.detector.rules;

import com.rynez.javashellradar.detector.DetectionContext;
import com.rynez.javashellradar.detector.DetectionResult;
import com.rynez.javashellradar.detector.Detector;
import com.rynez.javashellradar.detector.Evidence;
import com.rynez.javashellradar.detector.score.RiskScore;

public class LocationDetector implements Detector {
    private static final int NO_LOCATION_SCORE = 5;
    private static final int ENTRYPOINT_NO_LOCATION_SCORE = 20;

    private static final String[] RISK_ENTRY_INTERFACES = new String[]{
            "javax.servlet.Filter",
            "jakarta.servlet.Filter",
            "javax.servlet.Servlet",
            "jakarta.servlet.Servlet",
            "javax.servlet.ServletRequestListener",
            "jakarta.servlet.ServletRequestListener",
            "javax.servlet.ServletContextListener",
            "jakarta.servlet.ServletContextListener",
            "javax.servlet.FilterChain",
            "jakarta.servlet.FilterChain",
            "org.apache.catalina.Valve",
            "com.tongweb.web.thor.Valve",
            "com.tongweb.catalina.Valve",
            "com.tongweb.container.Valve",
            "com.tongweb.server.Valve",
            "org.springframework.web.servlet.HandlerInterceptor",
            "org.springframework.web.servlet.HandlerAdapter",
            "org.springframework.web.servlet.mvc.Controller",
            "org.springframework.web.HttpRequestHandler",
            "org.springframework.web.socket.WebSocketHandler",
            "org.springframework.web.socket.sockjs.SockJsService",
            "org.springframework.web.server.WebFilter",
            "org.springframework.web.server.WebHandler",
            "org.springframework.web.server.WebExceptionHandler",
            "org.springframework.web.reactive.function.server.HandlerFunction",
            "org.springframework.web.reactive.function.server.HandlerFilterFunction",
            "org.springframework.web.reactive.socket.WebSocketHandler",
            "com.bes.enterprise.webtier.Valve",
            "org.glassfish.web.valve.GlassFishValve",
            "javax.servlet.http.HttpUpgradeHandler",
            "jakarta.servlet.http.HttpUpgradeHandler",
            "org.apache.coyote.http11.upgrade.InternalHttpUpgradeHandler",
            "io.netty.channel.ChannelHandler",
            "io.netty.channel.ChannelInboundHandler",
            "io.netty.channel.ChannelOutboundHandler",
            "reactor.netty.ChannelPipelineConfigurer",
            "javax.websocket.Endpoint",
            "jakarta.websocket.Endpoint",
            "javax.websocket.MessageHandler",
            "jakarta.websocket.MessageHandler",
            "org.eclipse.jetty.server.Handler",
            "org.eclipse.jetty.server.HttpConfiguration$Customizer",
            "org.eclipse.jetty.websocket.api.WebSocketListener",
            "org.eclipse.jetty.websocket.api.WebSocketConnectionListener",
            "org.eclipse.jetty.websocket.api.Session$Listener",
            "org.eclipse.jetty.websocket.servlet.WebSocketCreator",
            "org.eclipse.jetty.websocket.server.JettyWebSocketCreator",
            "io.undertow.server.HttpHandler",
            "io.undertow.websockets.WebSocketConnectionCallback",
            "com.opensymphony.xwork2.Action",
            "org.apache.struts2.Action",
            "org.apache.struts2.interceptor.ServletRequestAware",
            "org.apache.struts2.interceptor.ServletResponseAware",
            "org.apache.dubbo.rpc.Filter",
            "com.alibaba.dubbo.rpc.Filter",
            "org.apache.dubbo.rpc.ExporterListener",
            "com.alibaba.dubbo.rpc.ExporterListener",
            "com.caucho.websocket.WebSocketListener",
            "org.glassfish.grizzly.filterchain.Filter",
            "org.apache.coyote.UpgradeProtocol",
            "java.lang.instrument.ClassFileTransformer"
    };

    private static final String[] RISK_ENTRY_SUPER_CLASSES = new String[]{
            "javax.servlet.http.HttpServlet",
            "jakarta.servlet.http.HttpServlet",
            "javax.websocket.Endpoint",
            "jakarta.websocket.Endpoint",
            "io.netty.channel.ChannelHandlerAdapter",
            "io.netty.channel.ChannelInboundHandlerAdapter",
            "io.netty.channel.ChannelOutboundHandlerAdapter",
            "io.netty.channel.ChannelDuplexHandler",
            "io.netty.channel.SimpleChannelInboundHandler",
            "org.eclipse.jetty.server.Handler$Abstract",
            "org.eclipse.jetty.server.Handler$Wrapper",
            "com.opensymphony.xwork2.ActionSupport",
            "org.apache.struts2.ActionSupport",
            "io.undertow.websockets.core.AbstractReceiveListener",
            "com.sun.org.apache.xalan.internal.xsltc.runtime.AbstractTranslet"
    };

    private static final String[] REMOTE_PROTOCOLS = new String[]{
            "http:",
            "https:",
            "ldap:",
            "rmi:",
            "ftp:"
    };

    public String getName() {
        return "location";
    }

    public void detect(DetectionContext context, DetectionResult result) {
        if (context == null) {
            return;
        }
        String location = context.getLocation();
        if (location == null || location.length() == 0) {
            if (isPlatformClass(context.getClassName())) {
                return;
            }
            result.addEvidence(new Evidence(getName(), "location-none",
                    "Class has no CodeSource location", NO_LOCATION_SCORE, "location"));
            String entryPoint = findRiskEntryPoint(context.getTargetClass());
            if (entryPoint != null) {
                result.addEvidence(new Evidence(getName(), "entrypoint-no-location",
                        "Entry-point class has no CodeSource location: " + entryPoint,
                        ENTRYPOINT_NO_LOCATION_SCORE, "location.entrypoint"));
            }
            return;
        }
        String lower = location.toLowerCase();
        for (int i = 0; i < REMOTE_PROTOCOLS.length; i++) {
            if (lower.startsWith(REMOTE_PROTOCOLS[i])) {
                result.addEvidence(new Evidence(getName(), "location-remote",
                        "Class CodeSource uses remote protocol: " + location,
                        RiskScore.HIGH, "location"));
                return;
            }
        }
    }

    private String findRiskEntryPoint(Class targetClass) {
        Class current = targetClass;
        while (current != null && !"java.lang.Object".equals(current.getName())) {
            Class[] interfaces = current.getInterfaces();
            for (int i = 0; i < interfaces.length; i++) {
                String interfaceName = findRiskInterface(interfaces[i]);
                if (interfaceName != null) {
                    return interfaceName;
                }
            }
            Class superClass = current.getSuperclass();
            if (superClass != null && isRiskSuperClass(superClass.getName())) {
                return superClass.getName();
            }
            current = superClass;
        }
        return null;
    }

    private String findRiskInterface(Class interfaceClass) {
        if (interfaceClass == null) {
            return null;
        }
        String interfaceName = interfaceClass.getName();
        for (int i = 0; i < RISK_ENTRY_INTERFACES.length; i++) {
            if (RISK_ENTRY_INTERFACES[i].equals(interfaceName)) {
                return interfaceName;
            }
        }
        if (interfaceName.endsWith("NioEndpoint.Poller")) {
            return interfaceName;
        }
        Class[] parentInterfaces = interfaceClass.getInterfaces();
        for (int i = 0; i < parentInterfaces.length; i++) {
            String riskInterface = findRiskInterface(parentInterfaces[i]);
            if (riskInterface != null) {
                return riskInterface;
            }
        }
        return null;
    }

    private boolean isRiskSuperClass(String className) {
        for (int i = 0; i < RISK_ENTRY_SUPER_CLASSES.length; i++) {
            if (RISK_ENTRY_SUPER_CLASSES[i].equals(className)) {
                return true;
            }
        }
        return false;
    }

    private boolean isPlatformClass(String className) {
        if (className == null) {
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
}
