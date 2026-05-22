# Honeypot SOC Lab: Azure VM with Microsoft Sentinel, Logic App, & Email Notification

**Author:** Jean Carlo Celeste
**Date:** [04/2026]
**Lab Duration:** 7 days
**Platform:** Microsoft Azure

---

## Table of Contents

1. [Introduction](#introduction)
2. [Objectives](#objectives)
3. [Architecture & Logical Diagram](#architecture--logical-diagram)
4. [Infrastructure Specs](#infrastructure-specs)
5. [Network Security Group (NSG) Configuration](#network-security-group-nsg-configuration)
6. [Log Analytics Workspace Setup](#log-analytics-workspace-setup)
7. [Azure Monitor Agent & Log Collection](#azure-monitor-agent--log-collection)
8. [Microsoft Sentinel Setup](#microsoft-sentinel-setup)
9. [KQL Detection Queries](#kql-detection-queries)
10. [Incident Alerts & Analytics Rules](#incident-alerts--analytics-rules)
11. [Watchlist Configuration](#watchlist-configuration)
12. [Logic App (Automated Response)](#logic-app-automated-response)
13. [Workbook & Threat Map](#workbook--threat-map)
14. [Testing](#testing)
15. [Issues & Resolutions](#issues--resolutions)
16. [Conclusion & Lessons Learned](#conclusion--lessons-learned)
17. [Resources](#resources)
18. [Documentation/Screenshots](#documentationscreenshots)

---

## Introduction

As someone actively working toward a career in cybersecurity, I built this lab to observe real-world attack behavior by deploying a deliberately exposed virtual machine (honeypot) on Microsoft Azure. Unlike the previous lab where I focused in simulating attacks myself, this project captures **organic, real-world attacker traffic** — making the telemetry and findings authentic (for testing purposes I also simulated some bruteforce attacks on the Vm, but mostly it's objective is to capture realworld attackers). I configured Microsoft Sentinel as the SIEM to ingest and analyze the attack data, set up automated alerting through a Logic App that sends email notifications, and built a Sentinel Workbook to visualize attacker origins on a Threat Map. This project was another step in bridging the gap between theory and hands-on security operations practice.

---

## Objectives

- [ ] Deploy a deliberately exposed Azure VM (honeypot) to attract real-world attackers
- [ ] Configure a Network Security Group (NSG) to intentionally allow inbound traffic for attack surface exposure
- [ ] Install Azure Monitor Agent (AMA) on the VM to collect security event logs
- [ ] Forward logs to a Log Analytics Workspace via a Data Collection Rule (DCR)
- [ ] Connect Microsoft Sentinel to the Log Analytics Workspace as the SIEM
- [ ] Write KQL detection queries to identify brute force and unauthorized login attempts
- [ ] Configure Sentinel Analytics Rules to trigger Incident Alerts
- [ ] Automate email notification to SOC analyst via a Logic App
- [ ] Build a Sentinel Workbook with a Threat Map to visualize attacker geolocations
- [ ] Use a Sentinel Watchlist for IP enrichment (e.g., GeoIP data)

---

## Architecture & Logical Diagram

### Logical Diagram

![Logical Diagram](./images/honeypot_diagram.png)
*Caption: High-level logical diagram of the Azure Honeypot SOC lab environment*

**Traffic Flow Summary:**
1. Real-world attackers (from the internet) probe the exposed VM — targeting open ports like RDP (3389) and SSH (22)
2. The NSG logs all inbound connection attempts (flow logs)
3. Azure Monitor Agent (AMA) on the VM ships Windows Security Event logs → Log Analytics Workspace via a Data Collection Rule (DCR)
4. Microsoft Sentinel ingests the logs from Log Analytics Workspace and evaluates them against Analytics Rules
5. A matched rule triggers an **Incident Alert** in Sentinel
6. The Incident Alert fires a **Logic App**, which sends an **Email Notification** to the SOC analyst
7. A Sentinel **Workbook** with a **Threat Map** visualizes attacker IP geolocations, enriched via a **Watchlist**

---

## Infrastructure Specs

All resources are hosted on **Microsoft Azure**.

Resource Group: **RG_JC-SOC-Proj**

| Resource | Role | Type / OS | Region | Notes |
|---|---|---|---|---|
| `CORP-FILESHARE01` | Honeypot / Attack Target | Windows 10 Enterprise / Standard D2s v3 (2 vcpus, 8 GiB memory) | Southeast Asia | Intentionally exposed and named to make it enticing to attackers |
| `LAW-SOC-Proj` | Log Aggregation | Azure Log Analytics Workspace | Southeast Asia | Connected to Sentinel |
| `Sentinel Instance` | SIEM | Microsoft Sentinel | Southeast Asia | Deployed on top of LAW |
| `Vnet_JC_SOC_Proj` | Virtual Network | Azure Virtual Network | Southeast Asia | Hosts the VM subnet |
| `[NSG Name]` | Traffic Filtering / Logging | Network Security Group | Southeast Asia | This will be created automatically (Configuration on the later part) and will be set to be highly permissive |
| `NotifyViaEmail` | Automated Response | Azure Logic App | Southeast Asia | Triggered by Sentinel alert |

**External / Cloud Services:**
- **SIEM:** Microsoft Sentinel (cloud-native, deployed via Azure Portal)
- **Alerting:** Email — via Logic App using Outlook.com
- **Visualization:** Sentinel Workbook with Map panel

---

## Network Security Group (NSG) Configuration

The NSG was intentionally configured to **allow broad inbound access** to the VM, simulating a misconfigured or exposed internet-facing machine — the core concept of a honeypot.

> ⚠️ **This configuration is intentional for lab purposes only.** Do NOT replicate this in a production environment.

### Inbound Security Rules

Currently this is the configuration of my NSG: 
> Only the first rule is added, the rest are default

| Priority | Name | Port | Protocol | Source | Destination | Action |
|---|---|---|---|---|---|---|
| 100 | `DANGER__AllowAllTraffic` | Any | Any | Any | Any | Allow |
| 65000 | `AllowVnetInBound` | Any | Any | VirtualNetwork | VirtualNetwork | Allow |
| 65001 | `AllowAzureLoadBalancerInBound` | Any | Any | AzureLoadBalancer | Any | Allow |
| 65500 | `DenyAllInBound` | Any | Any | Any | Any | Deny |

> ⚠️ **This is a highly permissive NSG**. You can also configure it as shown below

| Priority | Rule Name | Port | Protocol | Source | Destination Action |
|---|---|---|---|---|---|
| 100 | Allow-RDP | 3389 | TCP | Any | Any | Allow |
| 110 | Allow-SSH | 22 | TCP | Any | Any | Allow |
| 65000 | DenyAllInBound | Any | Any | Any | Any | Deny |

---

## Log Analytics Workspace Setup

The **Log Analytics Workspace (LAW)** is the central log store. Microsoft Sentinel is deployed on top of it.

### Creation

> Azure Portal → Log Analytics Workspaces → Create

| Setting | Value |
|---|---|
| Workspace Name | `LAW-SOC-Proj` |
| Resource Group | `rg_jc-soc-proj` |
| Region | `South East Asia` |
| Pricing Tier | Pay-as-you-go |

### Linking to the VM

The VM is connected to this workspace via the Data Collection Rule created in the next section. No manual agent configuration is needed with AMA — the DCR handles the routing.

---

## Azure Monitor Agent & Log Collection

The **Azure Monitor Agent (AMA)** was installed on the honeypot VM to forward Windows Security Event logs to the Log Analytics Workspace. This replaces the legacy Log Analytics Agent (MMA).

### Data Collection Rule (DCR)

A DCR defines **what** data to collect and **where** to send it.

> Azure Portal → Monitor → Data Collection Rules → Create

| Setting | Value |
|---|---|
| DCR Name | `DCR-WinLogs]` |
| Resource Group | `rg_jc-soc-proj` |
| Region | `Southeast Asia` |
| Platform Type | Windows |
| Data Source | Windows Event Logs |
| Log Level | Security (All Events) |
| Destination | Log Analytics Workspace → `LAW-SOC-Proj` |

### Verify AMA Installation on VM

```powershell
# Check if AMA extension is installed on the VM
Get-WmiObject Win32_Service | Where-Object { $_.Name -like "*Azure Monitor*" }
```

Or verify from the Azure Portal:

> VM → Extensions + Applications → Confirm `AzureMonitorWindowsAgent` is listed and provisioned successfully

### Verify Log Ingestion

wait for like 5 minutes and run the following KQL query in Log Analytics to confirm logs are flowing:

```kql
SecurityEvent
| summarize count() by Computer
| order by count_ desc
```

---

## Microsoft Sentinel Setup

### Enable Sentinel on the Log Analytics Workspace

> Azure Portal → Microsoft Sentinel → Create → Select your Log Analytics Workspace → Add

### Enable Data Connectors

Data connectors tell Sentinel where to pull logs from.

> Sentinel → Configuration → Data Connectors → Search: **Windows Security Events via AMA** → Open Connector Page → Create Data Collection Rule

| Connector | Status | Notes |
|---|---|---|
| Windows Security Events via AMA | Connected | Requires DCR linked to VM |

### Verify Sentinel is Receiving Logs

> Sentinel → General → Logs → Run:

```kql
SecurityEvent
| take 10
```

If results return, Sentinel is ingesting data successfully.

---

## KQL Detection Queries

The following KQL queries are used to detect suspicious activity from the honeypot logs.

### Alert Query: Failed Login Attempts (Event ID 4625)

```kql
SecurityEvent
| where EventID == 4625
| summarize FailedAttempts = count() by Account, IpAddress, Computer, bin(TimeGenerated, 1h)
| where FailedAttempts >= 5
```

### Alert Query: Successful Logins After Failed Attempts (Potential Successful Brute Force)

```kql
SecurityEvent
| where EventID in (4625, 4624)
| extend CleanAccount = tostring(split(Account, "\\")[-1])
| summarize FailedAttempts = countif(EventID == 4625),
            SuccessCount = countif(EventID == 4624)
            by CleanAccount, Computer, IpAddress
| where FailedAttempts >= 5 and SuccessCount >=1
```

---

## Incident Alerts & Analytics Rules

Sentinel Analytics Rules evaluate scheduled KQL queries and trigger incidents when conditions are met.

### Create an Analytics Rule

> Sentinel → Configuration → Analytics → Create → Scheduled Query Rule

#### Rule: Brute Force Detection

| Field | Value |
|---|---|
| Rule Name | `Brute Force Detected` |
| Description | `Fires when 5 or more failed RDP login attempts are detected from the same IP within 1 hour` |
| Severity | Medium |
| MITRE ATT&CK Tactic | Credential Access — T1110 (Brute Force) |
| Rule Query | *(Use the Failed Login Attempts query above)* |
| Alert Enhancement | *You can also configure this if you want* |
| Automated Response | `[your-logic-app-playbook]` *(configured in next section)* |

#### Rule: Successful Login After Multiple Failed Login Attempts

| Field | Value |
|---|---|
| Rule Name | `Successful Login After Multiple failed attempts` |
| Description | `Fires when a successful login occured after multiple failed attempts` |
| Severity | High |
| MITRE ATT&CK Tactic | Initial Access — T1078.003 (Initial Access/Valid Accounts/Local Account) |
| Rule Query | *(Use the Successful Logins After Failed Attempts query above)* |
| Alert Enhancement | *You can also configure this if you want* |
| Automated Response | `[your-logic-app-playbook]` *(configured in next section)* |

---

## Watchlist Configuration

A **Sentinel Watchlist** is used to enrich attacker IP data with geolocation information — enabling the Threat Map in the Workbook.

### Create the GeoIP Watchlist

> Sentinel → Configuration → Watchlist → Add new

| Setting | Value |
|---|---|
| Name | `geoip` |
| Alias | `geoip` |
| Source Type | Local file (CSV) *uploading the csv into Sentinel has limitation. Please upload the CSV file to Azure storage if necessary*|
| Search Key | `network` |

**CSV Source:**
Download a free GeoIP CSV dataset (e.g., from [db-ip.com](https://db-ip.com/db/download/ip-to-country-lite) or similar). Or you can use the CSV in this project [geoiip](./geoip.csv).

The CSV should contain at minimum these columns:

| Column | Description |
|---|---|
| `network` | IP CIDR range (e.g., `1.0.0.0/24`) |
| `country_name` | Country name |
| `latitude` | Latitude coordinate |
| `longitude` | Longitude coordinate |

> **Note:** Watchlist upload may take several minutes to become queryable via `_GetWatchlist('geoip')`.

---

## Logic App (Automated Response)

The **Logic App** acts as the automated response playbook — triggered by a Sentinel Incident Alert, it sends an email notification to the SOC analyst.

### Create the Logic App Playbook

> Azure Portal → Logic Apps → Create (Consumption plan)

| Setting | Value |
|---|---|
| Logic App Name | `NotifyViaEmail` |
| Resource Group | `rg_jc-soc-proj` |
| Region | `Southeast Asia` |
| Plan Type | Consumption |



### Workflow Configuration

| Step | Trigger / Action | Description |
|---|---|---|
| 1 | Trigger: **When a Microsoft Sentinel incident is created** | Fires when Sentinel raises a new incident |
| 2 | Action: **Send an email (V2)** — Outlook.com (not the Offic 365 version) | Sends alert details to the SOC analyst's inbox |

📷 See the [Playbook/Logic App Workflow](#playbook) screenshot in the Documentation/Screenshots section.

### Email Body Template

Configure the email action with the following:

| Field | Value |
|---|---|
| To | `[soc-analyst@yourdomain.com]` |
| Subject | `[SENTINEL] : @{triggerBody()?['object']?['properties']?['severity']} - @{triggerBody()?['object']?['properties']?['title']}` |
| Body | See template below |

```
Dear Security Team,

Microsoft Sentinel has detected a Brute Force attack.
Immediate investigation is required.

───────────────────────────────────────────────
INCIDENT DETAILS
───────────────────────────────────────────────
Title: @{triggerBody()?['object']?['properties']?['title']}
Severity: @{triggerBody()?['object']?['properties']?['severity']}
Number of Alerts: @{triggerBody()?['object']?['properties']?['additionalData']?['alertsCount']}
Status: @{triggerBody()?['object']?['properties']?['status']}
Created: @{triggerBody()?['object']?['properties']?['createdTimeUtc']}

To investigate further, here is the incident URL: @{triggerBody()?['object']?['properties']?['incidentUrl']}
```

**Note:** *This looks messy, but it's just the code version of the dynamic entities that you can put in those fields, Please look at the image below for reference:*

![Email Template](./images/email_temp.png)

### Link Logic App to Sentinel Automation

> Sentinel → Configuration → Automation → Create → Automation Rule

| Field | Value |
|---|---|
| Rule Name | `Email Notification` |
| Trigger | When incident is created |
| Action | Run playbook → Select `NotifyViaEmail (your logic app name)` |

---

## Workbook & Threat Map

A **Sentinel Workbook** was created to visualize attack telemetry, with a **Threat Map** showing the geographic origin of attacker IPs.

### Create the Workbook

> Sentinel → Threat Management → Workbooks → Add Workbook → Edit

Remove the default tiles and add a new tile using the query below.

Go to the Advance Editor copy and paste the content JSON file: https://drive.google.com/file/d/1ErlVEK5cQjpGyOcu4T02xYy7F31dWuir/view?usp=drive_link

*This is from Josh Madakor*

### Threat Map Configuration

**KQL Query (uses GeoIP Watchlist for enrichment):**

```kql
let GeoIPDB_FULL = _GetWatchlist("geoip");
let WindowsEvents = SecurityEvent;
WindowsEvents | where EventID == 4625
| order by TimeGenerated desc
| evaluate ipv4_lookup(GeoIPDB_FULL, IpAddress, network)
| summarize FailureCount = count() by IpAddress, latitude, longitude, cityname, countryname
| project FailureCount, AttackerIp = IpAddress, latitude, longitude, city = cityname, country = countryname,
friendly_location = strcat(cityname, " (", countryname, ")");
```

---

## Testing

Let the VM turned on for about **12-24 hours**. Real world attackers will try to brute force the machine, do not be surprise if there's a lot of attempts because it was configured to be brute forced.

If you want result immediately, you can simulate some brute force attempts yourself. Please practice utmost safety, use **VPN** if necessary *(using VPN not just hide your public IP in windows event log but also let's you generate brute froce as if you're in another country)*

---

## Issues & Resolutions

| # | Issue | Root Cause | Resolution |
|---|---|---|---|
| 1 | Unable to uplaod the Geo IP file | Large size | Instead of uploading the file directly into Sentinel, I uploaded it first to Azure Storage |
| 2 | The virtual machine was locked down, and I could not log in | Excessive login attempts | Activate and Reset the local administrator password in Azure CLI.<br><br> From Azure → Virtual Machines → My virtual machine → Operations → RunPowerShellScript → Run these commands <br><br> `net user <username> /active:yes` <br> `net user <username> <NewPassword>` <br><br> *execute the latter command to reset the password in case you can't remember it* |
| 3 | Error using Gmail as Email provider | Gmail connector problem | Switched to Outlook (not Oulook 365) for the Email provider |

---

## Conclusion & Lessons Learned

### What Was Accomplished

> Successfully deployed a cloud-native honeypot on Azure, captured real-world brute force attack telemetry, and built an end-to-end detection, alerting, and visualization pipeline using Microsoft Sentinel, Logic Apps, and Workbooks. I also practice attack simulation to generate some telemetry. This project demonstrated how Azure's native security tooling can be used to monitor, detect, and respond to threats without any on-premises infrastructure.

### Key Takeaways

- **[Takeaway 1]** — The volume and diversity of real-world attacks on an exposed VM was surprising — within hours of deployment, brute force attempts from several countries were being logged.
- **[Takeaway 2]** — KQL is a bit similar to SPL. It is a powerful query language and a must learned language for SOC analysts. 
- **[Takeaway 3]** — Automation improves incident response efficiency. Integrating Sentinel with Logic Apps reduced manual effort by automatically notifying analysts when incidents were generated, demonstrating how SOAR capabilities can accelerate response workflows.
- **[Takeaway 4]** — Threat intelligence enrichment provides valuable context. Using a GeoIP watchlist transformed raw IP addresses into meaningful geographic information, making attacker activity easier to analyze and visualize through

### What I Would Do Differently

- Configure the NSG as less permissive to make it more believable that it's a vulnerable system than an actual honeypot.
- Integrate and configure Sysmon Logs.
- Simulate additional attack types beyond RDP brute force, such as SSH attempts and web application scanning.
- Add more automation such as automated account disablement just by Email.

---

## Resources

| Resource | URL | Note | 
|---|---|---|
| Josh Madakor's Honeypot Lab (YouTube) | https://www.youtube.com/watch?v=g5JL2RIbThM | For detailed step-by-step guide, please watch Josh's video |
| Vedant Tapdiya — Microsoft Sentinel SOC Lab (Medium) | https://vedanttapdiya.medium.com/exploring-microsoft-sentinel-deploying-a-soc-lab-for-threat-hunting-22d32aa1f80b | For additional info regarding lab setup | 
| Microsoft Azure Portal | https://portal.azure.com |  
| Microsoft Sentinel Documentation | https://learn.microsoft.com/en-us/azure/sentinel/ |
| Azure Monitor Agent Overview | https://learn.microsoft.com/en-us/azure/azure-monitor/agents/azure-monitor-agent-overview |
| Log Analytics Workspace | https://learn.microsoft.com/en-us/azure/azure-monitor/logs/log-analytics-workspace-overview |
| KQL Quick Reference | https://learn.microsoft.com/en-us/azure/data-explorer/kql-quick-reference |
| Azure Logic Apps | https://learn.microsoft.com/en-us/azure/logic-apps/ |
| Sentinel Workbooks | https://learn.microsoft.com/en-us/azure/sentinel/monitor-your-data |
| DB-IP GeoIP Database (Free) | https://db-ip.com/db/download/ip-to-country-lite |

---

## Documentation/Screenshots

### Infrastructure / Azure Resources

#### Resource Group Overview

![Resource Group](./images/azure_resource_group.png)
*Caption: Azure Resource Group showing all deployed resources for the honeypot lab*

---

#### Virtual Machine (Honeypot)

![Honeypot VM](./images/azure_vm.png)
*Caption: Honeypot VM deployed in Azure with public IP exposed*

---

### NSG & Network

#### NSG Inbound Rules

![NSG Rules](./images/nsg_inbound_rules.png)
*Caption: NSG inbound rules — intentionally permissive to attract real-world attackers*

#### Virtual Network
![Virtual Network](./images/vnet.png)
---

### Log Analytics & Sentinel

#### Log Analytics — Logs Ingestion

![Log Analytics Logs](./images/law_logs.png)
*Caption: SecurityEvent logs visible in Log Analytics Workspace, confirming AMA is shipping data*

---

#### Sentinel Incidents

![Sentinel Incidents](./images/sentinel_incidents.png)
*Caption: Sentinel Incidents panel showing triggered alerts from brute force activity*

---

### Alerting

#### Email Notification

![Email Notification - Brute Force](./images/email_notification_brute.png)
*Caption: Email notification sent by Logic App to SOC analyst when a brute force incident is triggered*

![Email Notification - Success Login](./images/email_notification_success.png)
*Caption: Email notification sent by Logic App to SOC analyst when a successful login after multiple failed login attempts incident is triggered*

---

### Playbook

#### Logic App Workflow — NotifyViaEmail

![NotifyViaEmail Playbook](./images/playbook_email.png)

---

### Threat Map

#### Workbook — Threat Map

![Threat Map](./images/threat_map.png)
*Caption: Sentinel Workbook Threat Map showing geographic origins of real-world attacker IPs*

---

*Lab documented by Jean Carlo Celeste · [Month Year]*
