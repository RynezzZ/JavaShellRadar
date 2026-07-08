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
