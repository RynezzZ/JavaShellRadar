package com.rynez.javashellradar.detector;

import com.rynez.javashellradar.detector.rules.AccessorDetector;
import com.rynez.javashellradar.detector.rules.AgentHookDetector;
import com.rynez.javashellradar.detector.rules.AgentTransformerDetector;
import com.rynez.javashellradar.detector.rules.AnnotationDetector;
import com.rynez.javashellradar.detector.rules.BehaviorCombinationDetector;
import com.rynez.javashellradar.detector.rules.ClassLoaderDetector;
import com.rynez.javashellradar.detector.rules.ClassNameDetector;
import com.rynez.javashellradar.detector.rules.CodeSourceVerifierDetector;
import com.rynez.javashellradar.detector.rules.FieldAccessDetector;
import com.rynez.javashellradar.detector.rules.InterfaceDetector;
import com.rynez.javashellradar.detector.rules.InvokeRuleDetector;
import com.rynez.javashellradar.detector.rules.LocationDetector;
import com.rynez.javashellradar.detector.rules.MethodHandleDetector;
import com.rynez.javashellradar.detector.rules.ObfuscationAnomalyDetector;
import com.rynez.javashellradar.detector.rules.PackageNameDetector;
import com.rynez.javashellradar.detector.rules.PayloadConstantDetector;
import com.rynez.javashellradar.detector.rules.ProxyDetector;
import com.rynez.javashellradar.detector.rules.SuperClassDetector;

/** Keeps the detector ordering stable and centralized across hosts and test harnesses. */
public final class DefaultDetectorChains {
    private DefaultDetectorChains() {
    }

    public static DetectorChain outlook() {
        return new DetectorChain()
                .addDetector(new PackageNameDetector())
                .addDetector(new ClassNameDetector())
                .addDetector(new LocationDetector())
                .addDetector(new ClassLoaderDetector())
                .addDetector(new AnnotationDetector())
                .addDetector(new InterfaceDetector())
                .addDetector(new SuperClassDetector());
    }

    /** Outlook chain without reflective annotation lookup (for callers that resolve annotations from disk bytecode first). */
    public static DetectorChain outlookWithoutAnnotations() {
        return new DetectorChain()
                .addDetector(new PackageNameDetector())
                .addDetector(new ClassNameDetector())
                .addDetector(new LocationDetector())
                .addDetector(new ClassLoaderDetector())
                .addDetector(new InterfaceDetector())
                .addDetector(new SuperClassDetector());
    }

    public static DetectorChain bytecode() {
        return new DetectorChain()
                .addDetector(new AnnotationDetector())
                .addDetector(new PayloadConstantDetector())
                .addDetector(new InvokeRuleDetector())
                .addDetector(new FieldAccessDetector())
                .addDetector(new BehaviorCombinationDetector())
                .addDetector(new AgentTransformerDetector())
                .addDetector(new ObfuscationAnomalyDetector())
                .addDetector(new MethodHandleDetector())
                .addDetector(new AccessorDetector())
                .addDetector(new ProxyDetector());
    }

    public static DetectorChain agentHook() {
        return new DetectorChain().addDetector(new AgentHookDetector());
    }

    public static DetectorChain payload() {
        return new DetectorChain().addDetector(new PayloadConstantDetector());
    }

    public static DetectorChain finalVerification() {
        return new DetectorChain().addDetector(new CodeSourceVerifierDetector());
    }
}
