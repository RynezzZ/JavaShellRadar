# JavaShellRadar

JavaShellRadar is a JVM runtime detector for Java memory shells and web entry-point abuse. Phase 1 keeps a scan-only posture: it attaches to a target JVM, inspects already loaded classes, scores suspicious entry points, and writes evidence without killing classes or modifying web container state.

The current implementation is based on the original copagent workflow, with detection logic extended around common memory-shell landing points and payload-loading patterns.

## Features

- Attach to a running JVM and scan loaded classes.
- Detect suspicious Filter, Servlet, Listener, Valve, Interceptor, Controller, WebSocket, and JSP-related entry points.
- Score classes before bytecode inspection, so higher-risk classes are analyzed more deeply without relying on subjective framework package skips.
- Inspect bytecode and constants for payload-loading evidence such as Base64 class bytes, gzip payloads, CAFEBABE markers, BCEL markers, reflection, process execution, class loading, and servlet request access.
- Support incremental status marking with a local cache.
- Write text and JSON reports for follow-up triage.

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
--json <true|false>             write result.json, default true
--incremental                   mark status by comparing the local cache
```

Results are written under:

```text
.javashellradar/
```

Common files include `result.txt`, `result.json`, dumped class files, decompiled Java output, and the loaded-class inventory.

## Detection Notes

JavaShellRadar focuses on runtime entry points. A normal business class is usually less actionable unless it is wired into a request path, container extension point, controller mapping, WebSocket endpoint, or loader chain. This keeps the signal centered on classes that can directly receive or route attacker-controlled traffic.

The detector intentionally avoids broad framework package whitelists. If a class is suspicious by interface, superclass, annotation, loader, location, payload constants, or bytecode behavior, it remains eligible for reporting even when its package name imitates a common library.

## Limitations

- JavaShellRadar scans loaded JVM classes; it does not replace disk webshell scanning.
- JSP files that have not been requested and compiled may not appear as loaded classes.
- Phase 1 does not remove memory shells. Location and cleanup workflows are planned for the Arthas-based Phase 2 project.

## Credits

This project builds on ideas and code paths from copagent and uses lessons from RASP-style runtime analysis. Arthas remains the planned base for Phase 2 incident-response workflows.
