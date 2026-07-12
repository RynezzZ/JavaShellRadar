# JavaShellRadar

JavaShellRadar is a JVM runtime detector for Java memory shells and web entry-point abuse. Phase 1 keeps a scan-only posture: it attaches to a target JVM, inspects already loaded classes, scores suspicious entry points, and writes evidence without killing classes or modifying web container state.

The current implementation is based on the original copagent workflow, with detection logic extended around common memory-shell landing points and payload-loading patterns.

## Features

- Attach to a running JVM and scan loaded classes.
- Detect suspicious Filter, Servlet, Listener, Valve, Interceptor, Controller, WebSocket, WebFlux, Netty ChannelHandler, Struts2, Dubbo, TongWeb, and JSP-related entry points.
- Correlate suspicious classes with runtime registrations such as Tomcat Filter/Servlet/Listener/Valve/WebSocket entries, Jetty servlet/customizer registrations, Undertow servlet registrations, WebLogic Filter/Servlet/Listener entries, TongWeb Tomcat-like registrations, Spring MVC mappings, Spring WebFlux handler chains, and Reactor Netty pipeline hooks.
- Score classes before bytecode inspection, so higher-risk classes are analyzed more deeply without relying on subjective framework package skips.
- Inspect bytecode and constants for payload-loading evidence such as Base64 class bytes, gzip payloads, CAFEBABE markers, BCEL markers, reflection, process execution, class loading, and servlet request access.
- Support incremental status marking with a local cache.
- Write Markdown, text, and JSON reports for follow-up triage.

## Build

JavaShellRadar is built with Maven and currently targets Java 6 bytecode for broad incident-response compatibility. Building with JDK 8 is recommended.

```bash
cd JavaShellRadar
mvn package
```

In an offline development environment with dependencies already cached:

```bash
mvn -o package
```

The runnable jar is generated at:

```text
JavaShellRadar/cli/target/javashellradar.jar
```

## Usage

Scan a target JVM by PID:

```bash
java -jar JavaShellRadar/cli/target/javashellradar.jar -p <pid>
```

Useful options:

```text
-p, --pid <pid>                 target JVM process id
-c, --class <regex>             only scan classes matching the regex
--threshold <score>             minimum score to report, default 30
--bytecode-threshold <score>    minimum outlook score to run bytecode detectors, default 10
--class-budget-ms <ms>          soft scan budget per class, default 50
--payload-sweep <priority|all>  payload constant sweep mode, default priority
--bytecode-batch-size <count>   classes per bytecode capture batch
--attach-timeout-sec <seconds>  attach handshake timeout, default 300, 0 disables timeout
--scan-timeout-sec <seconds>    end-to-end scan timeout, default 300, 0 disables timeout
--scan-mode <standard|deep>     bytecode candidate strategy, default standard
--deep                          shorthand for --scan-mode deep
--deep-confirm-threshold <n>    ask before deep mode captures more than n classes, default 512
--deep-force                    skip the deep candidate-count confirmation
--json <true|false>             write result.json, default true
--incremental                   mark status by comparing the local cache
```

Results are written under:

```text
.javashellradar/runs/<timestamp>_pid<pid>_<class-filter>_<random>/
```

Common files include `result.md`, `result.txt`, `result.json`, dumped class files, decompiled Java output, runtime component inventory, and bytecode capture diagnostics.

Each run also writes `scan-status.properties`. The attach entry point only accepts the scan and starts a guarded worker thread, then returns immediately so the target JVM's Attach Listener is not occupied for the duration of the scan. The CLI handles the non-terminal `confirmation_required` state and waits for a terminal `completed`, `failed`, `timed_out`, `cancelled`, or `busy` state. It returns a non-zero exit code unless the state is `completed`.

## Scan Modes

`standard` preserves the original outlook-score candidate selection and is the default for routine production scans. `deep` expands memory-bytecode capture for protected framework hooks, high-value runtime components, missing or late-modified CodeSource artifacts, unexpected application class loaders, and runtime entry classes whose on-disk bytecode already contains high-risk behavior. Large Controller/Servlet sets are first inspected from their on-disk class entries so trusted business entry classes do not all require JVM retransformation.

When the planned deep capture count exceeds `--deep-confirm-threshold`, an interactive CLI asks whether to continue. Non-interactive execution rejects the oversized deep scan safely; use `--deep-force` after reviewing the planned count, or raise the threshold explicitly. The threshold is a warning boundary rather than a hard truncation, and the report records standard/deep candidate counts plus planning and capture time for environment-specific tuning.

## Detection Notes

JavaShellRadar focuses on runtime entry points. A normal business class is usually less actionable unless it is wired into a request path, container extension point, controller mapping, WebSocket endpoint, or loader chain. This keeps the signal centered on classes that can directly receive or route attacker-controlled traffic.

The detector intentionally avoids broad framework package whitelists. If a class is suspicious by interface, superclass, annotation, loader, location, payload constants, or bytecode behavior, it remains eligible for reporting even when its package name imitates a common library.

Runtime registration evidence is used as an additional signal. For example, a reported class may show the matched Filter URL pattern, Servlet mapping, Listener registration, Tomcat/TongWeb Valve pipeline position, WebLogic registration entry, Jetty customizer, Jetty or Undertow deployment entry, Spring MVC/WebFlux handler mapping, Reactor Netty pipeline/configurer hook, or JSR356 WebSocket endpoint path when that information can be recovered safely from the target JVM.

## Limitations

- JavaShellRadar scans loaded JVM classes; it does not replace disk webshell scanning.
- JSP files that have not been requested and compiled may not appear as loaded classes.
- Phase 1 does not remove memory shells. Location and cleanup workflows are planned for the Arthas-based Phase 2 project.

## Credits

This project builds on ideas and code paths from copagent and uses lessons from RASP-style runtime analysis. Arthas remains the planned base for Phase 2 incident-response workflows.
