# SSH Brute-Force Attack Simulation and Authentication Investigation
SOC L1 Practical Project – SSH Brute Force Attack Detection and Investigation Using Splunk SIEM.

SSH Brute Force Attack Detection & Investigation Using Splunk

**Project Overview**

This project demonstrates a practical SOC Level 1 investigation of an SSH brute-force attack simulation using Kali Linux, Windows 10, and Splunk SIEM.

The objective was to simulate multiple SSH login attempts against a Windows 10 machine, collect authentication logs, and investigate failed and successful login activities in Splunk.

This hands-on lab helped me understand how a SOC Analyst monitors authentication events, identifies suspicious login patterns, investigates source IP addresses, and reviews successful logins after repeated failures.

## Lab Environment

| Component | Details |
|---|---|
| Attacker Machine | Kali Linux |
| Target Machine | Windows 10 |
| SIEM Tool | Splunk Enterprise |
| Log Source | Windows OpenSSH Operational Logs |
| Protocol | SSH |
| Default Port | 22 |
| Virtualization | VMware |

## Lab Network Details

| Description | IP Address |
|---|---|
| Kali Linux (Source) | `192.168.40.130` |
| Windows 10 (Target) | `192.168.40.129` |
| Target Username | `hp` |

## Attack Simulation

I performed an authorized SSH login simulation from Kali Linux against my Windows 10 lab machine.

The simulation included:

- Two incorrect SSH password attempts.
- One successful SSH login.
- Collection of authentication events from the Windows OpenSSH Operational log.
- Forwarding and investigation of logs in Splunk.

**SSH connection command:**

```bash
ssh hp@192.168.40.129
```

## Log Investigation in Splunk

I used Splunk Search Processing Language (SPL) to investigate authentication activities.

### 1. Identify Failed SSH Login Attempts

```spl
index=* "Failed password"
| rex field=_raw "from (?<attacker_ip>\d{1,3}(?:\.\d{1,3}){3}) port"
| stats count as Failed_Attempts by attacker_ip
| sort - Failed_Attempts
```

**Purpose:** Identifies source IP addresses and counts failed SSH authentication attempts.

### 2. Identify Successful SSH Login

```spl
index=* "Accepted password"
| rex field=_raw "Accepted password for (?<username>\S+) from (?<src_ip>\d{1,3}(?:\.\d{1,3}){3})"
| table _time username src_ip _raw
```

**Purpose:** Identifies successful SSH authentication, the username, and the source IP address.

### 3. Investigate Failed and Successful Login Timeline

```spl
index=* "sshd:"
| rex field=_raw "sshd: (?<action>Failed password|Accepted password)"
| rex field=_raw "for (?<username>\S+) from (?<src_ip>\d{1,3}(?:\.\d{1,3}){3})"
| table _time action username src_ip
| sort _time
```

**Purpose:** Displays authentication events in chronological order to understand the login sequence.

### 4. Count Login Attempts by Username and Source IP

```spl
index=* "sshd:"
| rex field=_raw "password for (?<username>\S+)"
| rex field=_raw "from (?<src_ip>\d{1,3}(?:\.\d{1,3}){3})"
| stats count by username src_ip
```

**Purpose:** Identifies which username was targeted and how many authentication events were recorded from a source IP.

### 5. Investigate Windows Failed Logon Events (Event ID 4625)

```spl
index=* EventCode=4625
| stats count by Account_Name Logon_Type Status Sub_Status
```

**Purpose:** Investigates failed Windows logon events and examines account names, logon types, and failure status codes.

## Investigation Findings

The lab generated the following authentication events:

| Activity | Result |
|---|---|
| Failed SSH Attempts | 2 |
| Successful SSH Attempts | 1 |
| Source IP | `192.168.40.130` |
| Target IP | `192.168.40.129` |
| Target Username | `hp` |
| SSH Port | `22` |

**Key Observation:**

The Windows OpenSSH Operational logs recorded both failed and successful authentication attempts. The source IP address and attempted username were visible in the SSH log messages.

The Windows Security Event ID 4625 also recorded failed logon activity. However, the source IP address was not populated in the particular Security event examined, so the OpenSSH logs were used to identify the source IP.

## Skills Learned

- SIEM Log Analysis using Splunk
- SPL (Search Processing Language)
- SSH Authentication Monitoring
- Brute Force Attack Detection Concepts
- Windows Event Log Analysis
- Event ID 4625 Investigation
- Source IP Address Identification
- Failed vs Successful Login Analysis
- Authentication Timeline Investigation
- Basic SOC L1 Incident Investigation

## Project Screenshots

Add your actual lab screenshots in this section.

Suggested screenshots:

1. Kali Linux SSH login simulation.
2. Windows OpenSSH Operational authentication logs.
3. Splunk failed SSH login investigation.
4. Splunk successful SSH login investigation.
5. Splunk authentication timeline.
6. Splunk source IP and username investigation.

Example:

```markdown
![SSH Brute-Force Attack using Hydra](screenshots/SSH Brute-Force Attack using Hydra .png)
![SSH Brute-Force Attack 2 using Hydra](screenshots/SSH Brute-Force Attack using Hydra 2.png)
![01-splunk-data-sources-overview](screenshots/01-splunk-data-sources-overview.png)
![02-splunk-attacker-ip-extraction](screenshots/02-splunk-attacker-ip-extraction.png)
![03-splunk-attacker-ip-extraction](screenshots/03-splunk-attacker-ip-extraction.png)
![04-splunk-failed-ssh-login-investigation](screenshots/04-splunk-failed-ssh-login-investigation.png)
![05-splunk-successful-ssh-login-investigation](screenshots/05-splunk-successful-ssh-login-investigation.png)
![06-splunk-ssh-attack-timeline-summary](screenshots/06-splunk-ssh-attack-timeline-summary.png)
![07-splunk-targeted-username-analysis.png](screenshots/07-splunk-targeted-username-analysis.png)
![08-splunk-post-compromise-command-analysis](screenshots/08-splunk-post-compromise-command-analysis.png)
![09-splunk-user-post-compromise-verification](screenshots/09-splunk-user-post-compromise-verification.png)


## Conclusion

This project provided hands-on experience with SSH authentication monitoring and SIEM-based investigation.

I learned how to identify repeated failed login attempts, investigate successful authentication, extract source IP addresses, and analyze Windows authentication logs using Splunk.

This project represents an authorized home-lab simulation performed for cybersecurity learning and SOC L1 practical experience.

---

**Project Type:** Cybersecurity | SOC L1 | SIEM Investigation

**Tools:** Kali Linux, Windows 10, Splunk Enterprise, VMware
