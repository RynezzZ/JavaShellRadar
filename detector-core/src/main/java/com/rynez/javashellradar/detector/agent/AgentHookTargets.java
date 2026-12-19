package com.rynez.javashellradar.detector.agent;

import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * Request-path methods commonly modified by agent-style memory shells.
 *
 * The list is intentionally small and contains only concrete framework methods.
 * It is used to select extra bytecode inspection targets, never as a risk score
 * on its own.
 */
public final class AgentHookTargets {
    private static final Map<String, String> TARGET_METHODS;

    static {
        Map<String, String> targets = new LinkedHashMap<String, String>();
        add(targets, "org.apache.catalina.core.ApplicationFilterChain", "doFilter");
        add(targets, "org.apache.catalina.core.StandardContextValve", "invoke");

        add(targets, "com.tongweb.web.thor.core.ApplicationFilterChain", "doFilter");
        add(targets, "com.tongweb.catalina.core.ApplicationFilterChain", "doFilter");
        add(targets, "com.tongweb.container.core.ApplicationFilterChain", "doFilter");
        add(targets, "com.tongweb.server.core.ApplicationFilterChain", "doFilter");
        add(targets, "com.tongweb.web.thor.core.StandardContextValve", "invoke");
        add(targets, "com.tongweb.catalina.core.StandardContextValve", "invoke");
        add(targets, "com.tongweb.container.core.StandardContextValve", "invoke");
        add(targets, "com.tongweb.server.core.StandardContextValve", "invoke");

        add(targets, "org.springframework.web.servlet.FrameworkServlet", "service");
        add(targets, "weblogic.servlet.internal.WebAppServletContext", "securedExecute");
        add(targets, "io.undertow.servlet.handlers.ServletInitialHandler", "handleFirstRequest");

        add(targets, "org.eclipse.jetty.servlet.ServletHandler", "doHandle");
        add(targets, "org.eclipse.jetty.ee8.servlet.ServletHandler", "doHandle");
        add(targets, "org.eclipse.jetty.ee9.servlet.ServletHandler", "doHandle");
        add(targets, "org.eclipse.jetty.ee10.servlet.ServletHandler$Chain", "doFilter");
        add(targets, "org.eclipse.jetty.ee11.servlet.ServletHandler$Chain", "doFilter");
        add(targets, "org.mortbay.jetty.servlet.ServletHandler", "handle");

        add(targets, "com.caucho.server.http.FilterChainFilter", "doFilter");
        add(targets, "com.caucho.server.dispatch.FilterFilterChain", "doFilter");

        add(targets, "com.bes.enterprise.webtier.core.ApplicationFilterChain", "doFilter");
        add(targets, "com.bes.enterprise.webtier.core.DefaultContextValve", "invoke");
        add(targets, "com.apusic.web.container.FilterChainImpl", "performFilter");
        add(targets, "com.ibm.ws.webcontainer.filter.WebAppFilterManager", "doFilter");
        TARGET_METHODS = Collections.unmodifiableMap(targets);
    }

    private AgentHookTargets() {
    }

    public static boolean isProtectedTarget(Class<?> type) {
        return type != null && TARGET_METHODS.containsKey(type.getName());
    }

    public static boolean isProtectedMethod(String className, String methodName) {
        if (className == null || methodName == null) {
            return false;
        }
        return methodName.equals(TARGET_METHODS.get(className));
    }

    public static boolean isProtectedClassName(String className) {
        return className != null && TARGET_METHODS.containsKey(className.replace('/', '.'));
    }

    public static String methodNameFor(Class<?> type) {
        return type == null ? null : TARGET_METHODS.get(type.getName());
    }

    public static String methodNameForClassName(String className) {
        return className == null ? null : TARGET_METHODS.get(className.replace('/', '.'));
    }

    private static void add(Map<String, String> targets, String className, String methodName) {
        targets.put(className, methodName);
    }
}
