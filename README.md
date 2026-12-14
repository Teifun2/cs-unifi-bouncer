<p align="center">
<img src="https://github.com/cachamber/cs-unifi-bouncer/raw/main/docs/assets/crowdsec_unifi_logo.png" alt="CrowdSec" title="CrowdSec" width="300" height="280" />
</p>

# CrowdSec Unifi Bouncer

A CrowdSec Bouncer for Unifi appliance

![GitHub](https://img.shields.io/github/license/cachamber/cs-unifi-bouncer)
![GitHub go.mod Go version](https://img.shields.io/github/go-mod/go-version/cachamber/cs-unifi-bouncer)
[![Go Report Card](https://goreportcard.com/badge/github.com/cachamber/cs-unifi-bouncer)](https://goreportcard.com/report/github.com/cachamber/cs-unifi-bouncer)
[![Maintainability](https://qlty.sh/badges/c1f1c4cf-fabf-45bb-a5c2-4ad04ec6d4ac/maintainability.svg)](https://qlty.sh/gh/cachamber/projects/cs-unifi-bouncer)
[![ci](https://github.com/cachamber/cs-unifi-bouncer/actions/workflows/container-release.yaml/badge.svg)](https://github.com/cachamber/cs-unifi-bouncer/actions/workflows/container-release.yaml)
![GitHub tag (latest SemVer)](https://img.shields.io/github/v/tag/cachamber/cs-unifi-bouncer)

> [!WARNING]
> **MongoDB CPU Overload Issue**: Some users experience high CPU usage and slow UniFi control plane performance when running this bouncer due to excessive audit logging. See the [MongoDB CPU Overload](#mongodb-cpu-overload) troubleshooting section for details and the workaround solution.

# Description

This repository aim to implement a [CrowdSec](https://doc.crowdsec.net/) bouncer for the routers of [Unifi](https://www.ui.com/) to block malicious IP to access your services.
For this it leverages [Unifi API](https://ubntwiki.com/products/software/unifi-controller/api) to populate a dynamic Firewall Address List. Specically the Go Library [go-unifi](https://github.com/filipowm/go-unifi) is used.

# Architecture

## Flow Diagram

```mermaid
flowchart TD
    A[Container starts] --> B[Load env config]
    B --> C[Connect to CrowdSec LAPI<br/>with bouncer API key]
    B --> D[Connect to UniFi API<br/>with API key or user/pass]

    C --> E[Main sync loop<br/>every CROWDSEC_UPDATE_INTERVAL]
    D --> E

    E --> F[Fetch current decisions from CrowdSec]
    F --> G[Filter decisions by origins<br/>optional CROWDSEC_ORIGINS]
    G --> H[Split IPv4 / IPv6 decisions]
    H --> I[Chunk by UNIFI_MAX_GROUP_SIZE]
    I --> J[Update UniFi IP Groups]
    J --> K[Create/Update UniFi firewall rules]
    K --> L{UNIFI_POLICY_REORDERING?}
    L -- yes --> M[Reorder policies to top priority]
    L -- no --> N[Keep existing order]
    M --> O[Wait for next interval]
    N --> O
    O --> E

    B --> P{UNIFI_LOG_CLEANUP enabled?}
    P -- yes --> Q[Periodic SSH cleanup of admin_activity_log]
    P -- no --> R[No cleanup job]

    B --> S{ENABLE_METRICS enabled?}
    S -- yes --> T[Poll UniFi traffic flows periodically]
    T --> U[Send remediation metrics to CrowdSec]
    S -- no --> V[No metrics job]
```

## Sequence Diagram

```mermaid
sequenceDiagram
    autonumber
    participant C as CrowdSec LAPI
    participant B as cs-unifi-bouncer
    participant U as UniFi Controller
    participant S as UniFi SSH (optional)

    Note over B: Startup
    B->>C: Authenticate with CROWDSEC_BOUNCER_API_KEY
    B->>U: Authenticate with UNIFI_API_KEY or user/pass

    loop Every CROWDSEC_UPDATE_INTERVAL
        B->>C: Fetch active decisions
        C-->>B: IPv4/IPv6 decisions
        B->>B: Filter by CROWDSEC_ORIGINS (optional)
        B->>B: Chunk by UNIFI_MAX_GROUP_SIZE
        B->>U: Create/Update IP Groups
        B->>U: Create/Update firewall rules
        alt UNIFI_POLICY_REORDERING=true
            B->>U: Reorder policies for higher priority
        end
    end

    par Optional metrics path
        loop Every CROWDSEC_METRICS_MINUTES
            B->>U: Fetch traffic flows
            B->>C: Send remediation metrics
        end
    and Optional log cleanup path
        loop Every UNIFI_LOG_CLEANUP_MINUTES
            B->>S: SSH login
            B->>S: Cleanup admin_activity_log
        end
    end
```

# Acknowledgment

This is a Fork of [funkolab/cs-mikrotik-bouncer](https://github.com/funkolab/cs-mikrotik-bouncer) and would not have been possible without this previous work

# Tested Devices

- [x] Dream Machine Pro (UDM-Pro)
- [x] Dream Machine SE (UDM-SE)
- [ ] Dream Machine Pro Max (UDM-Pro-Max)
- [x] Gateway Lite (UXG-Lite)
- [ ] Gateway Pro (UXG-Pro)
- [ ] Gateway Enterprise (UXG-Enterprise)
- [x] Cloud Gateway Max (UCG-Max)
- [x] Cloud Gateway Ultra (UCG-Ultra)
- [x] Cloud Gateway Fiber (UCG-Fiber)
- [x] UniFi Express (UX)
- [ ] Dream Wall (DW)
- [ ] Enterprise Fortress Gateway (EFG)

# Usage

For now, this web service is mainly thought to be used as a container.  
If you need to build from source, you can get some inspiration from the Dockerfile.

## Build the container

There is no production `Dockerfile` at the repository root. For local Docker-based builds, use the test Dockerfile:

```shell
docker build -t cs-unifi-bouncer:local -f testing/Dockerfile .
```

Optional: build and push a multi-arch image with `buildx`:

```shell
docker buildx build \
  --platform linux/amd64,linux/arm64 \
  -t ghcr.io/<your-user>/cs-unifi-bouncer:latest \
  -f testing/Dockerfile \
  --push .
```

Production releases are built with [`ko`](https://ko.build/) (see `.github/workflows/container-release.yaml`):

```shell
ko build -B --platform=linux/amd64,linux/arm64,linux/arm .
```

## Prerequisites

You should have a Unifi appliance and a CrowdSec instance running.  
The container is available as docker image `ghcr.io/cachamber/cs-unifi-bouncer`. It must have access to CrowdSec and to Unifi.

Generate a bouncer API key following [CrowdSec documentation](https://doc.crowdsec.net/docs/cscli/cscli_bouncers_add)

## Procedure

1. Get a bouncer API key from your CrowdSec with command `cscli bouncers add unifi-bouncer`
2. Copy the API key printed. You **_WON'T_** be able the get it again.
3. Paste this API key as the value for bouncer environment variable `CROWDSEC_BOUNCER_API_KEY`, instead of "MyApiKey"
4. Start bouncer with `docker-compose up bouncer` in the `example` directory
5. It will directly communicate with your Unifi appliance and configure Rules and IP Groups

## Configuration

The bouncer configuration is made via environment variables:

| Name                          | Description                                                                                                                                     | Default                 |       Required        |
| ----------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------- | ----------------------- | :-------------------: |
| `CROWDSEC_BOUNCER_API_KEY`    | CrowdSec bouncer API key required to be authorized to request local API                                                                         | `none`                  |          ✅           |
| `CROWDSEC_BOUNCER_API_KEY_FILE` | Path to a file containing `CROWDSEC_BOUNCER_API_KEY` (use instead of `CROWDSEC_BOUNCER_API_KEY`)                                            | `none`                  |          ❌           |
| `CROWDSEC_URL`                | Host and port of CrowdSec agent                                                                                                                 | `http://crowdsec:8080/` |          ✅           |
| `CROWDSEC_ORIGINS`            | Space separated list of CrowdSec origins to filter from LAPI (EG: "crowdsec cscli")                                                             | `none`                  |          ❌           |
| `CROWDSEC_UPDATE_INTERVAL`    | Interval Frequency Querying the Crowdsec API for changes to the blocklist.                                                                      | `5s`                    |          ❌           |
| `CROWDSEC_SKIP_TLS_VERIFY`    | Skips Certificate check for CrowdSec LAPI without proper SSL Certificate                                                                        | `false`                 |          ❌           |
| `LOG_LEVEL`                   | Minimum log level for bouncer (`trace`, `debug`, `info`, `warn`, `error`, `fatal`, `panic`)                                                     | `info`                  |          ❌           |
| `UNIFI_HOST`                  | Unifi appliance address                                                                                                                         | `none`                  |          ✅           |
| `UNIFI_API_KEY`               | Unifi appliance API key                                                                                                                         | `none`                  |        ✅ / ❌        |
| `UNIFI_API_KEY_FILE`          | Path to a file containing `UNIFI_API_KEY` (use instead of `UNIFI_API_KEY`)                                                                    | `none`                  |          ❌           |
| `UNIFI_USER`                  | Unifi appliance username                                                                                                                        | `none`                  |        ✅ / ❌        |
| `UNIFI_PASS`                  | Unifi appliance password                                                                                                                        | `none`                  |        ✅ / ❌        |
| `UNIFI_PASS_FILE`             | Path to a file containing `UNIFI_PASS` (use instead of `UNIFI_PASS`)                                                                           | `none`                  |          ❌           |
| `UNIFI_IPV6`                  | Enable / Disable IPv6 support                                                                                                                   | `true`                  |          ❌           |
| `UNIFI_SITE`                  | Unifi Site Configuration in case of multiple sites                                                                                              | `default`               |          ❌           |
| `UNIFI_MAX_GROUP_SIZE`        | UDM has a max IP Group size of 10'000 This might be different for other appliances                                                              | `10000`                 |          ❌           |
| `UNIFI_IPV4_START_RULE_INDEX` | If you have other custom Rules defined in your Firewall this might need to be changed to prevent collisions (NOT FOR ZONE BASED FIREWALL)       | `22000`                 |          ❌           |
| `UNIFI_IPV6_START_RULE_INDEX` | If you have other custom Rules defined in your Firewall this might need to be changed to prevent collisions (NOT FOR ZONE BASED FIREWALL)       | `27000`                 |          ❌           |
| `UNIFI_SKIP_TLS_VERIFY`       | Skips Certificate check for unifi controllers without proper SSL Certificate                                                                    | `false`                 |          ❌           |
| `UNIFI_LOGGING`               | Generate Syslog entries when the firewall rules are matched                                                                                     | `false`                 |          ❌           |
| `UNIFI_ZONE_SRC`              | Space separated list of Source Zones for Firewall Policy in Zone Based mode                                                                     | `External`              |          ❌           |
| `UNIFI_ZONE_DST`              | Space separated list of Destination Zones for Firewall Policy in Zone Based mode                                                                | `Internal Vpn Hotspot`  |          ❌           |
| `UNIFI_POLICY_REORDERING`     | Enable automatic reordering of firewall policies to ensure cs-unifi-bouncer policies have highest priority (before custom and default policies) | `false`                 |          ❌           |
| `UNIFI_LOG_CLEANUP`           | Enable automatic cleanup of MongoDB audit log entries to prevent CPU overload (see [Troubleshooting](#mongodb-cpu-overload))                    | `false`                 |          ❌           |
| `UNIFI_LOG_CLEANUP_USER`      | SSH username for audit log cleanup (usually `root` for UDM devices)                                                                             | `root`                  |          ❌           |
| `UNIFI_LOG_CLEANUP_PASSWORD`  | SSH password for audit log cleanup                                                                                                              | `none`                  | ✅ if cleanup enabled |
| `UNIFI_LOG_CLEANUP_PASSWORD_FILE` | Path to a file containing `UNIFI_LOG_CLEANUP_PASSWORD` (use instead of `UNIFI_LOG_CLEANUP_PASSWORD`)                                     | `none`                  |          ❌           |
| `UNIFI_LOG_CLEANUP_MINUTES`   | How often (in minutes) the audit log cleanup runs and how far back (in minutes) it removes audit log entries                                    | `30`                    |          ❌           |
| `ENABLE_METRICS`              | Enable reporting of remediation metrics (blocked requests and active decisions) to CrowdSec using UniFi traffic flows.                          | `false`                 |          ❌           |
| `CROWDSEC_METRICS_MINUTES`    | How often (in minutes) to poll UniFi for new traffic flows and send metrics back to CrowdSec.                                                   | `15`                    |          ❌           |

`*_FILE` variables are useful when mounting secrets from Docker/Kubernetes. For each secret, set either the environment variable or the corresponding `*_FILE` variable, not both.

> **Metrics origin:** the bouncer currently reports every remediation metric with `origin=crowdsec`. The original decision origin (`CAPI`, `cscli`, `lists:...`) is not tracked yet, so per-origin breakdowns in the CrowdSec Console are approximate.

# Troubleshooting

## MongoDB CPU Overload

Some users have reported that the UniFi control plane becomes slow or unresponsive after running the bouncer for a while. This is caused by the UniFi controller logging every individual IP address change to the `admin_activity_log` collection in MongoDB, which can grow very large (1GB+) and cause high CPU usage (300%+).

**Symptoms:**

- UniFi console becomes slow or unresponsive
- Console shows "Getting ready" for extended periods
- `mongod` process at 300%+ CPU usage
- Network continues to work, but control plane is unusable

**Solution A: One-time MongoDB collection capping (no SSH credentials required)**

This fix caps the `admin_activity_log` collection to 10 MB. Once applied, MongoDB automatically discards older entries to stay within the limit, preventing the collection from growing out of control. No bouncer configuration changes are needed.

[Original Discussion](https://community.ui.com/questions/High-CPU-usage-MongoDB/535a4ab9-9a09-45f8-9ed7-a17560912edf?reply=16)

SSH into your UniFi device and run:

```shell
# Drop the collection so it can be recreated as a capped collection
mongo ace --port 27117 --quiet --eval 'db.admin_activity_log.drop()'

# Cap the collection to 10 MB
mongo ace --port 27117 --quiet --eval 'db.runCommand({ convertToCapped: "admin_activity_log", size: 10000000 })'
```

> **Note:** The `drop` command is optional — `convertToCapped` works on an existing collection too and is sufficient on its own if you prefer not to lose existing log entries.

> **⚠️ Important:** UniFi firmware/software updates may recreate the `admin_activity_log` collection without the capped configuration, causing the issue to reappear. If you notice the slowdown returning after an update, re-run the `convertToCapped` command above. If you prefer a fully automated fix that survives updates, use Solution B instead.

**Solution B: Automatic periodic cleanup via SSH (bouncer-managed)**

Enable the audit log cleanup feature by setting these environment variables:

```yaml
environment:
  UNIFI_LOG_CLEANUP: "true"
  UNIFI_LOG_CLEANUP_USER: "root"
  UNIFI_LOG_CLEANUP_PASSWORD: "your-ssh-password"
```

This feature connects via SSH to your UniFi device periodically (based on `UNIFI_LOG_CLEANUP_MINUTES`) and cleans up the verbose audit log entries, replacing thousands of individual IP entries with a simple "Updated from bouncer" message. This preserves the audit trail while eliminating the performance impact.

**⚠️ Security Warning (Solution B only):**

This feature requires enabling SSH access on your UniFi device and storing the SSH password in your configuration. Please be aware:

- **This is a workaround** for a problem caused by UniFi's excessive audit logging, not our intended method of operation
- Enabling SSH and storing credentials increases your security risk
- SSH uses `InsecureIgnoreHostKey` for host key verification (accepts any host key)
- Only enable this feature if you are experiencing the MongoDB CPU overload issue
- Use this at your own risk and ensure your network is properly secured
- Consider using strong passwords and restricting SSH access to specific IP addresses if possible

**Note:** You need to enable SSH access on your UniFi device and know the root password. The SSH password is typically the same as your device's management password.

# Contribution

Any constructive feedback is welcome, feel free to add an issue or a pull request. I will review it and integrate it to the code.
