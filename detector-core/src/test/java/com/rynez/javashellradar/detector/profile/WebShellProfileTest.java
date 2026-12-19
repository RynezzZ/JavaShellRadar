package com.rynez.javashellradar.detector.profile;

import com.rynez.javashellradar.detector.DetectionContext;
import com.rynez.javashellradar.detector.DetectionResult;
import com.rynez.javashellradar.detector.Evidence;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

public class WebShellProfileTest {
    @Test
    public void shouldPreserveAgentInjectorFamilyProfile() {
        DetectionResult result = result("sample.AgentInjector");
        result.addEvidence(new Evidence("agent-transformer", "embedded-payload-request-hook-injector",
                "fixture", 90, "agent.injector"));

        WebShellProfile profile = WebShellProfile.analyze(null, result, "");

        assertEquals("agent-based memory shell injector", profile.getPossibleType());
        assertEquals("high", profile.getConfidence());
    }

    @Test
    public void shouldNotCallGenericRuntimeExecAMemoryShellWithoutRequestContext() {
        DetectionResult result = result("sample.MaintenanceTask");
        result.addEvidence(new Evidence("bytecode-invoke", "method.command.exec",
                "fixture", 30, "command"));

        WebShellProfile profile = WebShellProfile.analyze(null, result, "");

        assertEquals("unknown", profile.getPossibleType());
        assertEquals("low", profile.getConfidence());
    }

    @Test
    public void shouldProfileObfuscatedAndTunnelBytecodeWithoutDecompiledSource() {
        DetectionResult obf = result("evil.ObfShell");
        obf.addEvidence(new Evidence("bytecode-invoke", "obfuscation.custom-indy", "fixture", 60, "obfuscation.indy"));
        WebShellProfile obfProfile = WebShellProfile.analyze(null, obf, "");
        assertEquals("obfuscated in-memory webshell", obfProfile.getPossibleType());
        assertEquals("high", obfProfile.getConfidence());
        assertTrue(obfProfile.getCrypto().indexOf("custom InvokeDynamic") >= 0);

        DetectionResult proxy = result("evil.ProxyShell");
        proxy.addEvidence(new Evidence("behavior-combination", "http-socket-proxy-tunnel", "fixture", 60, "behavior.tunnel"));
        WebShellProfile proxyProfile = WebShellProfile.analyze(null, proxy, "");
        assertEquals("HTTP socket proxy/tunnel", proxyProfile.getPossibleType());
        assertEquals("high", proxyProfile.getConfidence());
    }

    private static DetectionResult result(String className) {
        DetectionContext context = new DetectionContext();
        context.setClassName(className);
        return new DetectionResult(context);
    }
}
