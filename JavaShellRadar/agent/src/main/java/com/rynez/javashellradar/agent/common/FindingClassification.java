package com.rynez.javashellradar.agent.common;

import com.rynez.javashellradar.detector.DetectionResult;
import com.rynez.javashellradar.detector.Evidence;

import java.util.List;
import java.util.Set;

public final class FindingClassification {
    private static final int DISK_BACKED_MEMORY_SCORE_CAP = 20;

    private final String category;
    private final String findingConfidence;
    private final String memoryConfidence;
    private final int memoryScore;
    private final boolean primaryFinding;

    private FindingClassification(String category, String findingConfidence, String memoryConfidence,
                                  int memoryScore, boolean primaryFinding) {
        this.category = category;
        this.findingConfidence = findingConfidence;
        this.memoryConfidence = memoryConfidence;
        this.memoryScore = memoryScore;
        this.primaryFinding = primaryFinding;
    }

    public static FindingClassification classify(DetectionResult result,
                                                  List<RuntimeComponentScanner.ComponentDescriptor> runtimeComponents) {
        return classify(result, runtimeComponents, null);
    }

    public static FindingClassification classify(DetectionResult result,
                                                  List<RuntimeComponentScanner.ComponentDescriptor> runtimeComponents,
                                                  WebShellProfile profile) {
        int behaviorScore = result == null ? 0 : result.getScore();
        Set<String> tags = result == null ? null : result.getTags();

        // Mode D: on-disk archive class itself is poisoned with an agent hook or inline risky sink.
        // Never demote to disk-backed-risk or cap memoryScore even when live matches poisoned disk.
        if (hasRule(result, "agent-hook-disk-tampered")) {
            return new FindingClassification("disk-poisoned-agent-hook", "high", "high", behaviorScore, true);
        }

        // High-priority memory / runtime tampering & evasion threats always stay in primary findings.
        if (has(tags, "agent.hook")
                || hasRule(result, "jvmti-live-method-tampered")
                || hasRule(result, "short-circuit-request-hook")
                || hasRule(result, "agent-hook-inline-sink")
                || hasRule(result, "obfuscation.custom-indy")
                || hasRule(result, "spoofed-lambda-class-name")
                || hasRule(result, "spoofed-proxy-class-name")
                || has(tags, "class-name.spoof")) {
            return new FindingClassification("memory-threat", "high", "high", behaviorScore, true);
        }

        boolean noCodeSource = result == null || result.getLocation() == null || result.getLocation().length() == 0
                || hasRuntimeWithoutCodeSource(runtimeComponents);
        boolean modified = has(tags, "codesource.modified") || has(tags, "codesource.missing");
        boolean memoryMatch = has(tags, "codesource.memory-match");
        if (noCodeSource || modified) {
            return new FindingClassification("memory-threat", "high", "high", behaviorScore, true);
        }
        if (isHighConfidenceJspWebShell(profile)) {
            return new FindingClassification("jsp-webshell", "high", "medium", behaviorScore, true);
        }
        if (memoryMatch) {
            if (hasActiveRuntimeHook(runtimeComponents) && hasStrongBehavior(tags)) {
                return new FindingClassification("active-runtime-hook", "high", "low",
                        cap(behaviorScore), true);
            }
            if (hasController(runtimeComponents) && hasInjectorBehavior(tags)) {
                return new FindingClassification("disk-backed-injector", "high", "low",
                        cap(behaviorScore), false);
            }
            if (hasController(runtimeComponents)) {
                return new FindingClassification("disk-backed-application-risk", "medium", "low",
                        cap(behaviorScore), false);
            }
            return new FindingClassification("disk-backed-risk", "medium", "low",
                    cap(behaviorScore), false);
        }
        return new FindingClassification("suspicious-class", "medium", "medium", behaviorScore, true);
    }

    private static boolean isHighConfidenceJspWebShell(WebShellProfile profile) {
        if (profile == null || !"high".equals(profile.getConfidence())) {
            return false;
        }
        String type = profile.getPossibleType();
        return "encrypted JSP dynamic-loader webshell".equals(type)
                || "JSP embedded-payload injector".equals(type)
                || "JSP payload-loader helper".equals(type);
    }

    private static int cap(int score) {
        return Math.min(score, DISK_BACKED_MEMORY_SCORE_CAP);
    }

    private static boolean hasRuntimeWithoutCodeSource(List<RuntimeComponentScanner.ComponentDescriptor> descriptors) {
        if (descriptors == null) {
            return false;
        }
        for (int i = 0; i < descriptors.size(); i++) {
            RuntimeComponentScanner.ComponentDescriptor descriptor = descriptors.get(i);
            if (descriptor != null && descriptor.isNoCodeSource()) {
                return true;
            }
        }
        return false;
    }

    private static boolean hasController(List<RuntimeComponentScanner.ComponentDescriptor> descriptors) {
        return hasRuntimeType(descriptors, "controller");
    }

    private static boolean hasActiveRuntimeHook(List<RuntimeComponentScanner.ComponentDescriptor> descriptors) {
        if (descriptors == null) {
            return false;
        }
        for (int i = 0; i < descriptors.size(); i++) {
            RuntimeComponentScanner.ComponentDescriptor descriptor = descriptors.get(i);
            String type = descriptor == null || descriptor.getType() == null ? "" : descriptor.getType().toLowerCase();
            if (type.indexOf("filter") >= 0 || type.indexOf("servlet") >= 0
                    || type.indexOf("listener") >= 0 || type.indexOf("valve") >= 0
                    || type.indexOf("interceptor") >= 0 || type.indexOf("websocket") >= 0
                    || type.indexOf("web-socket") >= 0 || type.indexOf("channelhandler") >= 0
                    || type.indexOf("pipelineconfigurer") >= 0
                    || type.indexOf("webfilter") >= 0 || type.indexOf("httphandler") >= 0
                    || type.indexOf("customizer") >= 0 || type.indexOf("upgradeprotocol") >= 0
                    || type.indexOf("action") >= 0
                    || type.indexOf("handlerfunction") >= 0
                    || type.indexOf("handlerfilterfunction") >= 0
                    || type.indexOf("webexceptionhandler") >= 0
                    || "handler".equals(type)) {
                return true;
            }
        }
        return false;
    }

    private static boolean hasRuntimeType(List<RuntimeComponentScanner.ComponentDescriptor> descriptors, String wanted) {
        if (descriptors == null) {
            return false;
        }
        for (int i = 0; i < descriptors.size(); i++) {
            RuntimeComponentScanner.ComponentDescriptor descriptor = descriptors.get(i);
            String type = descriptor == null || descriptor.getType() == null ? "" : descriptor.getType().toLowerCase();
            if (type.indexOf(wanted) >= 0) {
                return true;
            }
        }
        return false;
    }

    private static boolean hasStrongBehavior(Set<String> tags) {
        return has(tags, "command") || has(tags, "defineClass") || has(tags, "payload")
                || has(tags, "tunnel") || has(tags, "behavior.tunnel") || has(tags, "script")
                || has(tags, "obfuscation") || has(tags, "obfuscation.indy")
                || has(tags, "tomcat.api") || has(tags, "tongweb.api") || has(tags, "weblogic.api")
                || has(tags, "deserialize") || has(tags, "agent.hook") || has(tags, "agent.injector");
    }

    private static boolean hasInjectorBehavior(Set<String> tags) {
        return has(tags, "tomcat.api") || has(tags, "tongweb.api") || has(tags, "weblogic.api")
                || has(tags, "agent.injector") || has(tags, "defineClass");
    }

    private static boolean has(Set<String> tags, String tag) {
        return tags != null && tag != null && tags.contains(tag);
    }

    private static boolean hasRule(DetectionResult result, String ruleName) {
        if (result == null || ruleName == null) {
            return false;
        }
        List<Evidence> list = result.getEvidenceList();
        for (int i = 0; i < list.size(); i++) {
            Evidence ev = list.get(i);
            if (ev != null && ruleName.equals(ev.getRuleName())) {
                return true;
            }
        }
        return false;
    }

    public String getCategory() { return category; }
    public String getFindingConfidence() { return findingConfidence; }
    public String getMemoryConfidence() { return memoryConfidence; }
    public int getMemoryScore() { return memoryScore; }
    public boolean isPrimaryFinding() { return primaryFinding; }
}
