# Week 10: Suspicious Executable Running on a Server

**Course:** CPSC 4584 | Special Topics in Information Security  
**Date:** November 3, 2026  
**Analyst:** Inka Salinas  
**Case ID:** EXEC-2026-1030-001

---

## Incident Summary

An unauthorized executable named `mhs_monitor` was discovered running on a Maplewood Health System production Electronic Health Record (EHR) application server for at least 72 hours. The executable contains several suspicious network and file-system indicators, including the external IP address `185.220.101.47`, which correlates with the destination identified during the Week 7 network investigation. These findings raise concerns about potentially unauthorized network communication and warrant further investigation by the Incident Response team.

---

## Static Analysis Findings

| # | Tool | Output Line | Finding | Severity |
|---|---|---|---|---|
| 1 | `strings` | `185.220.101.47` | Embedded external IP address that correlates with the Week 7 network anomaly. Suggests a potential external communication destination. | High |
| 2 | `strings` | `/tmp/.mhs_session` | Reference to a hidden temporary file that may be used for session information or other file-system activity. | Moderate |
| 3 | `strings` | `Mozilla/5.0 (compatible; MHSMonitor/1.0)` | Embedded HTTP user-agent identifier suggesting potential automated HTTP communication. | Moderate |
| 4 | `readelf` | `[NEEDED] libcurl.so.4` | Dynamic dependency on libcurl, a library supporting HTTP/HTTPS communication and data transfers. | High |

### Static Analysis Interpretation

The four findings identify artifacts and potential capabilities within the `mhs_monitor` executable. The embedded IP address provides the strongest static indicator because it matches the destination associated with the Week 7 network investigation. The hidden file reference, customized user-agent string, and libcurl dependency provide additional investigative leads.

Although these artifacts suggest potential network and file-system capabilities, their presence alone does not establish malicious execution. Their significance increases when correlated with independently observed process and network activity.

---

## Process-Level IOCs

| IOC | Observed Value | Significance |
|---|---|---|
| Not in inventory | No package manager entry | The executable is not represented in the approved software inventory or package manager records. This raises concerns about unauthorized installation or deployment and requires verification of its origin and legitimacy. |
| Parent process | init (PID 1) | PID 1 is the initial system process responsible for managing system services and adopting orphaned processes. Its presence as the parent does not independently establish malicious activity or legitimate authorization. Investigators should examine service configurations and process history to determine how the executable was launched. |
| Repeated outbound connection | 185.220.101.47 every 4 minutes | The recurring outbound HTTPS connections resemble a beacon-like communication
