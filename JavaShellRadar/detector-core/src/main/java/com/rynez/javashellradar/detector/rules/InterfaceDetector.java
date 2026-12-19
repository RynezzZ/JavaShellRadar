package com.rynez.javashellradar.detector.rules;

import com.rynez.javashellradar.detector.DetectionContext;
import com.rynez.javashellradar.detector.DetectionResult;
import com.rynez.javashellradar.detector.Detector;
import com.rynez.javashellradar.detector.Evidence;
import com.rynez.javashellradar.detector.score.RiskScore;

public class InterfaceDetector implements Detector {
    private static final String[] RISK_INTERFACES = new String[]{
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

    public String getName() {
        return "interface";
    }

    public void detect(DetectionContext context, DetectionResult result) {
        if (context == null || context.getTargetClass() == null) {
            return;
        }
        Class current = context.getTargetClass();
        while (current != null && !"java.lang.Object".equals(current.getName())) {
            Class[] interfaces = current.getInterfaces();
            for (int i = 0; i < interfaces.length; i++) {
                String interfaceName = findRiskInterface(interfaces[i]);
                if (interfaceName != null) {
                    result.addEvidence(new Evidence(getName(), "servlet-interface",
                            "Class hierarchy implements risk interface: " + interfaceName,
                            RiskScore.LOW, "interface"));
                    return;
                }
            }
            current = current.getSuperclass();
        }
    }

    private String findRiskInterface(Class interfaceClass) {
        if (interfaceClass == null) {
            return null;
        }
        String interfaceName = interfaceClass.getName();
        for (int i = 0; i < RISK_INTERFACES.length; i++) {
            if (RISK_INTERFACES[i].equals(interfaceName)) {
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
}
