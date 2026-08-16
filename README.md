# BOTSv3 Case 1 — Threat Hunting & DFIR Investigation

> **Evidence-Driven Threat Hunting | Splunk | Windows Security Telemetry | Network Forensics | MITRE ATT&CK**

## Executive Summary

This repository contains a full **Threat Hunting and Digital Forensics & Incident Response (DFIR)** investigation of **Splunk BOTSv3 — Case 1**.

The investigation was conducted as an evidence-driven analysis of a multi-host intrusion, using correlated **Windows Security Events, process creation telemetry, privilege events, authentication artifacts, DNS activity, HTTP/HTTPS telemetry, network flow data, and temporal relationships** to reconstruct the attack progression.

The investigation deliberately avoided treating individual events as standalone proof. Every major conclusion was tested against multiple independent evidence sources and classified according to its evidentiary confidence.

The resulting investigation established a defensible attack sequence involving:

```text
Unknown Initial Access
        │
        ▼
FYODOR-L
SYSTEM-Level Execution
        │
        ▼
Native Windows Reconnaissance
        │
        ▼
BGIST-L
Highly Similar Reconnaissance
~25 Seconds Later
        │
        ▼
Probable Lateral Movement
        │
        ▼
PCERF-L
Azure Communication
        │
        ▼
~4.29 GB Outbound Transfer
        │
        ▼
Probable Data Exfiltration
```

### Key Findings

| Finding                                            | Assessment                      |
| -------------------------------------------------- | ------------------------------- |
| Earliest observable compromised endpoint           | **FYODOR-L — High Confidence**  |
| SYSTEM-level reconnaissance                        | **Confirmed — High Confidence** |
| Native Windows utilities used for reconnaissance   | **Confirmed**                   |
| BGIST-L compromised through lateral movement       | **Confirmed — High Confidence** |
| Explicit credential authentication (Event ID 4648) | **Rejected — High Confidence**  |
| Initial Access mechanism                           | **Unknown**                     |
| Privilege escalation mechanism                     | **Unknown**                     |
| PCERF-L → Microsoft Azure communication            | **Confirmed — High Confidence** |
| ~4.29 GB outbound transfer                         | **Confirmed — High Confidence** |
| Data exfiltration                                  | **Confirmed / High Confidence** |
| Exact exfiltration process                         | **Unknown**                     |
| Direct C2 evidence                                 | **Not confirmed**               |

A central principle throughout the investigation was:

> **The conclusion must never be stronger than the evidence supporting it.**

---

## Investigation Scope

### Primary Hosts

* `FYODOR-L`
* `BGIST-L`
* `PCERF-L`

### Primary Platform

**Splunk Enterprise**

### Dataset

**Splunk Boss of the SOC v3 (BOTSv3)**

### Investigation Type

* Threat Hunting
* Digital Forensics & Incident Response
* Windows Endpoint Investigation
* Network Forensics
* Cross-Host Correlation
* Timeline Reconstruction
* MITRE ATT&CK Analysis
* Detection Engineering

---

# Investigation Objectives

The investigation was designed to answer the following questions:

1. Which endpoint exhibited the earliest observable malicious behavior?
2. What processes were executed?
3. Under which security context did they execute?
4. Was privileged execution involved?
5. How did the attacker move between hosts?
6. Can the Initial Access mechanism be established?
7. What network infrastructure was contacted?
8. Did data leave the environment?
9. Which process performed the exfiltration?
10. Which MITRE ATT&CK techniques can be defensibly mapped?
11. Which conclusions are confirmed, probable, or unsupported by the available telemetry?

---

# Evidence-Driven Investigation Methodology

The investigation followed a DFIR methodology based on **hypothesis → evidence collection → correlation → validation → assessment**.

No major conclusion was accepted solely because an individual log appeared suspicious.

Evidence was correlated across:

* Windows Security Events
* Process Creation events
* Process Termination events
* Privilege Assignment events
* Logon events
* Command-line telemetry
* Parent/child process relationships
* Token elevation information
* Network flow telemetry
* DNS activity
* HTTP/HTTPS communications
* Source/destination IP analysis
* Data-volume analysis
* Temporal relationships
* Cross-host behavioral similarity

This approach reduced analytical bias and allowed the investigation to distinguish between **observed behavior**, **probable activity**, and **unresolved forensic questions**.

---

# Windows Telemetry Analysis

Key Windows events examined during the investigation included:

| Event ID | Investigative Purpose              |
| -------- | ---------------------------------- |
| `4624`   | Successful logon analysis          |
| `4648`   | Explicit credential authentication |
| `4672`   | Special privilege assignment       |
| `4673`   | Sensitive privilege usage          |
| `4688`   | Process creation                   |
| `4689`   | Process termination                |
| `4697`   | Service installation               |
| `7045`   | Service creation                   |

Process executions were not evaluated solely by executable name.

Each suspicious process was examined through:

* Process name
* Parent process
* Process ID
* Creator Process ID
* Command line
* Account
* Token elevation
* Timestamp
* Surrounding activity

This allowed complete execution chains to be reconstructed rather than treating individual process events as isolated artifacts.

---

# Phase 1 — Initial Discovery

The investigation began with abnormal command execution involving multiple Windows hosts.

The initial scope consisted of:

```text
FYODOR-L
BGIST-L
PCERF-L
```

Chronological analysis of Process Creation telemetry identified **FYODOR-L as the earliest endpoint exhibiting the suspicious administrative command sequence**.

BGIST-L displayed highly similar behavior shortly afterward, while PCERF-L became significant during the network investigation because of its outbound communication and transfer volume.

---

# Phase 2 — FYODOR-L Process Reconstruction

Process Creation telemetry on `FYODOR-L` revealed a structured reconnaissance sequence.

The reconstructed activity included:

```text
cmd.exe
 ├── netstat.exe
 ├── findstr.exe
 └── WMIC.exe
```

Observed command behavior included:

```text
cmd.exe /c netstat -nao | findstr "LISTENING"
```

and:

```text
cmd.exe /c wmic os get LocalDateTime
```

The sequence was consistent with systematic host and network reconnaissance using legitimate Windows administrative utilities.

The investigation found no evidence that custom malware or an external offensive framework was required for this reconnaissance phase.

### Assessment

**Native Windows / Living-off-the-Land reconnaissance — Confirmed**

---

# Phase 3 — Privilege Context

Every observed reconnaissance command on FYODOR-L executed under:

```text
NT AUTHORITY\SYSTEM
```

Privilege telemetry further supported the elevated execution context.

Evidence included:

* Event ID `4672`
* Event ID `4673`
* Token elevation information
* Privilege assignments
* Sensitive privilege usage

The investigation confirmed:

* SYSTEM-level execution
* Administrative privilege assignment
* Sensitive privilege usage
* Full elevated security context

However, the telemetry did **not** establish how those privileges were originally obtained.

Therefore:

> **Privileged execution is confirmed; the privilege-escalation mechanism is not.**

---

# Phase 4 — Authentication Investigation

Authentication artifacts were investigated independently from process execution.

The analysis examined:

* Event ID `4624`
* Event ID `4648`
* Event ID `4672`
* Logon Type
* Source network address
* Authentication package
* Target account

The relevant successful logons associated with the observed activity were **Logon Type 5 — Service Logon**.

The investigation did not identify supporting evidence for:

* Interactive logon
* Remote Desktop authentication
* Explicit credential authentication
* Attacker-associated network logon

### Initial Access Assessment

Several possible Initial Access mechanisms were investigated, including:

* Remote interactive sessions
* Credential theft
* Explicit credentials
* Scheduled tasks
* Remote service creation
* PsExec artifacts
* Remote-management artifacts

No conclusive evidence supporting a specific vector was recovered.

### Final Assessment

**Initial Access: Unknown**

This was intentionally recorded as an unresolved forensic question rather than replaced with speculation.

---

# Phase 5 — BGIST-L & Lateral Movement

Following the FYODOR-L reconstruction, the investigation examined `BGIST-L`.

BGIST-L exhibited a highly similar sequence involving:

```text
cmd.exe
netstat.exe
findstr.exe
wmic.exe
```

The activity occurred approximately **25 seconds after the reconnaissance sequence observed on FYODOR-L**.

Correlation demonstrated strong similarity across:

* Command syntax
* Process ancestry
* Execution order
* Privilege context
* Timing
* Overall behavioral pattern

This made an independent coincidence unlikely and provided strong evidence that BGIST-L represented a subsequent stage of the same intrusion.

Multiple possible movement mechanisms were investigated, including:

* Event ID `4648`
* PsExec artifacts
* Service installation
* Remote execution artifacts

No direct artifact established the exact transport mechanism.

### Assessment

**Lateral Movement: Confirmed — High Confidence**

**Exact Lateral Movement Technique: Not Determined**

---

# Phase 6 — PCERF-L Network Investigation

The investigation subsequently shifted to `PCERF-L`.

Network telemetry showed repeated outbound communication from PCERF-L toward **Microsoft Azure infrastructure** immediately before the suspected exfiltration period.

The network investigation correlated:

* Source IP
* Destination IP
* DNS activity
* HTTP activity
* Connection timing
* Flow duration
* Traffic volume
* Cloud infrastructure
* Host activity

The timing of the Azure communication aligned with the final stage of the reconstructed intrusion.

### Assessment

**PCERF-L as the origin of the relevant outbound traffic: Confirmed — High Confidence**

---

# Phase 7 — Data Exfiltration

Network flow analysis identified approximately:

**4.29 GB of outbound transfer activity**

during the relevant period.

The transfer volume, destination infrastructure, timing, and preceding attacker activity supported the assessment that data was being transferred outside the environment.

However, process-level telemetry immediately preceding the transfer did not identify a malicious executable directly responsible for the final network activity.

The investigation explicitly rejected unsupported attribution to common LOLBins such as:

* PowerShell
* `cmd.exe`
* `certutil.exe`
* `bitsadmin.exe`
* `rundll32.exe`
* `mshta.exe`

The final visible process activity consisted primarily of `MicrosoftEdgeCP.exe` and routine Windows activity.

### Assessment

**Data Exfiltration: Confirmed / High Confidence**

**Exact Exfiltration Process: Unknown**

---

# Hypothesis-Driven Analysis

A major component of the investigation was formal hypothesis testing.

| Hypothesis                                                     | Result                    | Confidence |
| -------------------------------------------------------------- | ------------------------- | ---------- |
| FYODOR-L was the first compromised endpoint                    | **Confirmed**             | High       |
| BGIST-L was compromised through lateral movement               | **Confirmed**             | High       |
| Explicit credential authentication occurred                    | **Rejected**              | High       |
| Windows-native utilities were used for reconnaissance          | **Confirmed**             | High       |
| Reconnaissance executed under SYSTEM                           | **Confirmed**             | High       |
| Privilege escalation mechanism was observable                  | **Not established**       | High       |
| PCERF-L originated the relevant outbound traffic               | **Confirmed**             | High       |
| Large outbound transfer represented exfiltration               | **Confirmed**             | High       |
| Exact exfiltration process was identifiable                    | **Rejected / Unresolved** | High       |
| Complete intrusion could be explained using Windows logs alone | **Rejected**              | High       |

This structure made the investigation **falsifiable and reproducible**, rather than narrative-driven.

---

# MITRE ATT&CK Mapping

The investigation mapped behavior only where the available evidence supported the technique.

| Tactic               | Technique                                        | Evidence                                            |
| -------------------- | ------------------------------------------------ | --------------------------------------------------- |
| **Execution**        | **T1059.003 — Windows Command Shell**            | `cmd.exe` execution                                 |
| **Discovery**        | **T1049 — System Network Connections Discovery** | `netstat.exe` reconnaissance                        |
| **Discovery**        | **T1047 — Windows Management Instrumentation**   | `WMIC.exe` execution                                |
| **Lateral Movement** | Behavioral lateral movement finding              | Near-identical execution across hosts               |
| **Exfiltration**     | **T1567 — Exfiltration Over Web Service**        | Large outbound transfer toward cloud infrastructure |

Where the exact ATT&CK technique could not be established, the investigation did not force a mapping.

---

# Detection Engineering Opportunities

The case provides several concrete opportunities for SOC detection development.

### 1. Suspicious Native Utility Chains

Detect unusual combinations such as:

```text
cmd.exe
   ↓
netstat.exe
   ↓
findstr.exe
```

or:

```text
cmd.exe
   ↓
wmic.exe
```

particularly under privileged accounts.

### 2. Cross-Host Behavioral Correlation

A useful detection concept:

```text
Similar command sequence
+
Similar process ancestry
+
Same privilege context
+
Multiple hosts
+
Short time interval
        ↓
Potential Lateral Movement
```

### 3. Privileged Reconnaissance

Alert on network/system discovery utilities executed under:

```text
NT AUTHORITY\SYSTEM
```

when the execution is inconsistent with known administrative activity.

### 4. Cloud Egress Monitoring

Monitor:

* Large outbound transfers
* Unexpected Azure destinations
* Abnormal cloud egress
* Transfer spikes following endpoint reconnaissance

### 5. Authentication Correlation

Correlate:

```text
4624
+
4648
+
4672
+
Source IP
+
Process Creation
```

to identify suspicious administrative access.

---

# Telemetry Gaps Identified

One of the strongest aspects of this investigation was documenting what the dataset **could not answer**.

The available evidence could not conclusively establish:

* Initial Access mechanism
* Privilege escalation mechanism
* Exact lateral movement transport
* Exact process responsible for exfiltration
* Direct Command & Control mechanism

These gaps are themselves operationally valuable because they identify where additional telemetry would improve future investigations.

Recommended visibility improvements include:

* Sysmon Process Creation
* PowerShell Script Block Logging
* WMI operational telemetry
* Service creation auditing
* SMB authentication telemetry
* Enhanced EDR process/network correlation
* Network flow monitoring
* Cloud egress telemetry
* Packet capture for high-value systems

---

# Evidence Confidence Model

The investigation used an explicit confidence model.

### High Confidence

Multiple independent evidence sources supported the same conclusion with consistent temporal and behavioral correlation.

### Medium Confidence

The observed behavior strongly supported a conclusion, but the exact mechanism could not be proven.

### Low / Unknown

The available telemetry was insufficient to establish the conclusion.

This prevented the investigation from overstating certainty and kept the final attack narrative aligned with the actual evidence.

---

# Reconstructed Attack Chain

```text
                    ┌─────────────────────┐
                    │  Initial Access     │
                    │      UNKNOWN        │
                    └──────────┬──────────┘
                               │
                               ▼
                    ┌─────────────────────┐
                    │     FYODOR-L        │
                    │ SYSTEM Execution    │
                    └──────────┬──────────┘
                               │
                               ▼
                    ┌─────────────────────┐
                    │ Native Reconnaissance│
                    │ cmd / netstat /     │
                    │ findstr / WMIC      │
                    └──────────┬──────────┘
                               │
                         ~25 seconds
                               │
                               ▼
                    ┌─────────────────────┐
                    │      BGIST-L        │
                    │ Similar Recon Chain │
                    └──────────┬──────────┘
                               │
                               ▼
                    ┌─────────────────────┐
                    │ Lateral Movement    │
                    │ Mechanism UNKNOWN   │
                    └──────────┬──────────┘
                               │
                               ▼
                    ┌─────────────────────┐
                    │      PCERF-L        │
                    │ Azure Communication │
                    └──────────┬──────────┘
                               │
                               ▼
                    ┌─────────────────────┐
                    │ ~4.29 GB Outbound   │
                    │ Data Transfer       │
                    └──────────┬──────────┘
                               │
                               ▼
                    ┌─────────────────────┐
                    │ Probable Data       │
                    │ Exfiltration        │
                    └─────────────────────┘
```

---

# Key Takeaways

This investigation demonstrates a complete SOC/DFIR workflow:

**Triage → Evidence Collection → Timeline Reconstruction → Process Analysis → Privilege Analysis → Authentication Analysis → Cross-Host Correlation → Network Investigation → Hypothesis Testing → ATT&CK Mapping → Detection Engineering**

The most important analytical result was not simply identifying malicious activity.

It was establishing **what could be proven, what could only be inferred, and what remained unknown**.

The investigation therefore demonstrates the core principle of professional threat hunting:

> **Evidence determines the conclusion. Not the other way around.**

---

## Project Metadata

| Category           | Details                                                                                  |
| ------------------ | ---------------------------------------------------------------------------------------- |
| **Project**        | BOTSv3 Case 1                                                                            |
| **Discipline**     | Threat Hunting / DFIR                                                                    |
| **Platform**       | Splunk Enterprise                                                                        |
| **Dataset**        | Splunk BOTSv3                                                                            |
| **Primary Hosts**  | FYODOR-L, BGIST-L, PCERF-L                                                               |
| **Framework**      | MITRE ATT&CK                                                                             |
| **Analysis Style** | Evidence-driven / Hypothesis-based                                                       |
| **Core Skills**    | SPL, Windows Event Analysis, Process Trees, Network Correlation, Timeline Reconstruction |
| **Outcome**        | Multi-host intrusion reconstructed from correlated telemetry                             |

**Author: Autherion**
