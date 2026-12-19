# Known Issues

## JDK instrumentation assertion after memshell injection

- Date: 2026-07-08
- Status: observed, not blocking Phase 1
- Symptom: after injecting one or more MemShellParty samples, the target JVM may print:

```text
*** java.lang.instrument ASSERTION FAILED ***: "!errorOutstanding" with message transform method call failed at JPLISAgent.c line: 844
```

- Scope observed:
  - Clean Spring test process did not reproduce this in repeated scans.
  - Injected test process could reproduce it during scan timing windows or later during Spring/JPA shutdown hooks.
  - Scan output still completed successfully in observed runs.
  - No target application crash or business-side impact was observed.
- Investigation notes:
  - A temporary `--flow-pause` diagnostic mode was added and later removed from the main code path.
  - The assertion did not bind reliably to one JavaShellRadar rule or to bytecode capture only.
  - The behavior appears timing-sensitive and may involve JDK 8 `java.lang.instrument` native handling, debugger evaluation, Tomcat/Spring lazy class loading, and application shutdown class loading.
- Current handling:
  - Do not treat this as a Phase 1 blocker.
  - Keep `--attach-timeout-sec` and `--bytecode-batch-size` as useful diagnostic/operational controls.
  - Latest reviewed T2 run `20260708-194417_pid25048_unknown_496f23b4` completed with expected findings and runtime registration output.
  - Revisit after core detection/reporting work is stable if more time is available.

## Transformer inventory can be empty on old JDK despite an active injector

- Date: 2026-07-10
- Status: resolved in 0.2.0 (full-JVM JVMTI InstrumentationImpl audit + zero-retransform AgentHookTargets probe)
- Environment: TongWeb on Oracle JDK `1.8.0_65`.
- Symptom: `logs/registeredTransformers.txt` reported `[empty]` and scan progress printed `Registered transformers: 0`, while an Agent injector was actively modifying `com.tongweb.catalina.core.StandardContextValve.invoke`.
- Evidence:
  - The injector class was loaded from `TongWebBehinderMemShellAgent.jar` and implemented `ClassFileTransformer`.
  - Its bytecode contained an Agent entrypoint, `addTransformer`, `retransformClasses`, protected request-hook target strings, embedded gzip payload, and reflective `defineClass`.
  - The captured `StandardContextValve` bytecode contained the expected `Object.equals(Object[])` short-circuit helper prologue.
- Current handling (0.2.0+):
  - `AgentInventoryService` enumerates all `sun.instrument.InstrumentationImpl` instances across the target JVM via the read-only JVMTI probe and JNI field reads (penetrating JDK 17/21+ strong encapsulation without `--add-opens`).
  - Protected `AgentHookTargets` are verified unconditionally via zero-retransform JVMTI `GetBytecodes` + `GetConstantPool` (covering Mode A/B/C/D even when no transformer is resident in the current `InstrumentationImpl`).
  - `AgentTransformerDetector` and `AgentHookDetector` continue to operate independently on bytecode evidence.
