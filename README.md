# VLESS Manager 1.1.0

VLESS Manager routes outbound IPv4 TCP connections from selected Docker Swarm services and standalone containers through VLESS over WebSocket with TLS. It runs on Ubuntu Server 24.04 LTS and requires Docker Engine, systemd, and Python 3.10 or later. Containers must reach the internet through the local Docker bridge `docker_gwbridge`.

You only need `manager.py` to install the manager. This release was tested with sing-box 1.14.11.

**Traffic can go directly to the internet before the rules take effect, while the VPN is stopped, or if it fails.** UDP traffic (including QUIC) and DNS queries on port 53 always bypass the VPN. After Docker recreates a container, use option **5** to refresh the rules.

## Quick start

Install the manager on each Ubuntu node whose traffic you want to route. Each installation manages only the tasks running on that node and supports multiple profiles. If you already have an earlier version, see [Upgrading](#upgrading).

With Docker running, open the directory containing `manager.py`. Check that the Docker gateway network exists, then launch the installer.

```bash
sudo docker network inspect docker_gwbridge --format '{{json .IPAM.Config}}'
sudo python3 manager.py
```

If Docker cannot find the network, check the node's Swarm status before continuing. This release does not support the default `docker0` bridge.

1. Select **1** and confirm the installation. The installer uses apt to install dependencies. If `/usr/bin/sing-box` is missing, it adds the SagerNet repository and installs sing-box. The manager keeps its configuration separate from `/etc/sing-box/config.json`.
2. Select **2 → 1**, enter a profile name, and paste the VLESS URL at the hidden prompt.
3. Select **3**. Enter the service or container IDs from the current list, separated by commas, then select the profile number.
4. Select **5** to review the proposed rules. While the service is stopped, this option only shows a preview.
5. Select **6** and enter `y` to start the VPN. For the first test, decline the prompt to enable startup at boot.
6. Select **8** to check the service status, then [compare public IP addresses](#test-routing-with-a-swarm-service) using fresh connections.

From now on, run `sudo vless-manager` to open the menu. Replacing the downloaded copy of `manager.py` alone does not update the installed command.

## Menu

| Option | What it does |
|---|---|
| 1 · Install or update VLESS Manager | Installs the script and systemd unit. Stop the service first. |
| 2 · Manage VLESS profiles | Adds, replaces, or deletes a profile. |
| 3 · Manage containers | Assigns a profile to services or containers. Select `0` for direct access (DIRECT). |
| 4 · Manage bypass hosts | Edits the list of hostnames that bypass the VPN across all profiles. |
| 5 · Sync routing rules | Refreshes IP and MAC addresses. Prompts you to restart a running service or shows a preview if the service is stopped. |
| 6 · Start VPN | Applies saved settings and offers to enable startup at boot. Entering `n` leaves the current boot setting unchanged. |
| 7 · Stop VPN | Stops the VPN for all profiles and offers to disable startup at boot. |
| 8 · Status | Shows the systemd service state, profile assignments, and nftables counters. |
| 9 · Restart VPN | Restarts the running service with saved settings and current addresses. Leaves the boot setting unchanged. |
| 0 · Exit | Closes the menu. A running service keeps running. |

## Profiles, assignments, and bypass hosts

### Replace a VLESS URL

Select **2 → 1**, enter an existing profile name, and confirm the replacement. The manager keeps the profile's assignments. Use **5** or **6** to apply the change.

Profile names must be 1–40 characters long. Use ASCII letters, digits, underscores (`_`), or hyphens (`-`). Names cannot start with a hyphen. The name `DIRECT` is reserved.

Each profile accepts a single `vless://` URL with a UUID, server address, port, `type=ws`, and `security=tls`. The manager recognizes `path`, `host`, `sni`, `fp`, and `alpn`. Omit `encryption` or set it to `none`. This release does not support nonempty `flow` values, REALITY, or subscription URLs.

### Disable the VPN for selected services or containers

Select **3**, enter the IDs separated by commas, then choose **0 · Disable VPN (DIRECT)**. The profile remains available. For a Swarm service, the change applies to all local replicas. You can also remove assignments for offline tasks.

The manager saves assignment changes immediately. If you decline the restart, the existing rules stay in effect until you apply the changes. When you remove the last assignment, you can stop the service and disable startup at boot.

### Delete a profile

Select **2 → 2**, choose a profile number, and review the list of services and containers that will switch to DIRECT. Deleting a profile clears all its assignments, including those for offline tasks. Containers keep running. Deleting an unused profile requires no restart.

If deleting an active profile leaves no assigned tasks online, confirming `Save and stop VPN?` stops the service **without changing the boot setting**. To disable startup at boot separately, run `sudo systemctl disable vless-manager`.

### Manage bypass hosts

Select **4 → 1** and enter exact hostnames separated by commas, such as `api.ipify.org,example.org`. Use **4 → 2** to remove entries by number or **4 → 3** to clear the list.

sing-box applies bypass rules once it identifies the hostname in the traffic. This is why domain names do not appear in the nftables table. A bypass rule may fail to match if the client hides the TLS server name (SNI) or connects by IP address.

### Save and apply changes

When you delete an active profile or edit the bypass list, the `Save and restart` prompt covers both steps. Declining discards that edit. If you confirm, the manager saves the settings before restarting the shared service. The changes remain on disk even if the restart fails.

**Any restart can interrupt connections using other profiles.**

## Sync routing rules after Docker changes

In **8 · Status**, compare `SAVED` (the assignment on disk) with `APPLIED` (the assignment when the rules last took effect). A `stale` label means the task addresses have changed. Docker can assign a new MAC address to a replacement task even if it keeps the same IPv4 address.

1. Wait for the new replicas to start and the old ones to stop. Check `docker service ps SERVICE_NAME` on a Swarm manager and `docker ps` on the local node.
2. Select **5** and confirm the restart.
3. Open **8** again. If you see `OUT OF SYNC`, check which tasks are still running. During scaling, Docker may stop an old task after the manager has applied the rules. If so, repeat **5** once the old task has stopped.

## Test routing with a Swarm service

Run this test on a Swarm manager node. Choose an unused service name and an existing overlay network. This example uses `vless-probe` and `proxy`. Make sure `ifconfig.me` is absent from the bypass list. Docker pulls the image from Docker Hub and gives the container access to the selected network.

```bash
docker service create --name vless-probe --constraint "node.id==$(docker info --format '{{.Swarm.NodeID}}')" \
  --network proxy --entrypoint /bin/sh curlimages/curl:8.12.1 -c 'sleep 1800'
```

Wait for the task to start. On the same node, record the public IP addresses of the container and the host before changing any assignments. The first request runs inside the container and the second runs on the host.

```bash
CID=$(docker ps -q --filter label=com.docker.swarm.service.name=vless-probe)
docker exec "$CID" curl -4fsS --max-time 15 https://ifconfig.me/ip
echo
curl -4fsS --max-time 15 https://ifconfig.me/ip
echo
```

Assign a profile only to `service/vless-probe`. Review the plan, start the VPN, and repeat both requests.

- The container's public IP should match the exit IP you expect from your provider.
- The host's public IP should stay the same.
- Local resources should remain accessible, and another container configured for DIRECT should still use its usual route.
- Check the counters in **8 · Status**. NAT counters track new connections.

To clean up, select **3**, choose the ID for `service/vless-probe` only, then select **0** for DIRECT. Confirm the change and remove the test service. Leave the shared VPN service running if other services use it.

```bash
docker service rm vless-probe
```

## Upgrading

Stop the service before replacing any files. The following commands preserve the experimental systemd override for rollback if it exists. Otherwise, they simply stop the service and reload systemd. The installer preserves profiles and assignments in `/etc/vless-manager/config.json`.

```bash
(
  set -e
  sudo systemctl stop vless-manager
  override=/etc/systemd/system/vless-manager.service.d/boot-test.conf
  if sudo test -f "$override"; then
    sudo mv -n "$override" "$override.disabled"
    sudo test ! -e "$override"
  fi
  sudo systemctl daemon-reload
)
```

If the commands fail, check whether `boot-test.conf.disabled` already exists. If you are migrating from an older TProxy release, run `sudo nft list tables` and `ip -4 rule show` to verify that the `vless_manager` table and rule `22075` are gone.

Run the new copy of `manager.py` and select **1** to replace both the installed script and the systemd unit. Then check the version and the commands in the unit.

```bash
sudo python3 manager.py
# Select 1, confirm the installation, then select 0 to exit.
sudo vless-manager --version
systemctl cat vless-manager
```

The version should be `1.1.0`. The unit should reference `/usr/local/sbin/vless-manager` without the `-boot` suffix. Run `sudo vless-manager`, review the plan with **5**, and start the VPN with **6**. Enter `y` to enable startup at boot. You can reuse your existing profiles without entering the VLESS URLs again.

## Limitations and recovery

### Traffic coverage

The manager uses REDIRECT for outbound IPv4 TCP connections. IPv6, UDP (including QUIC), traffic to port 53, ICMP, traffic to the host's own addresses or private subnets, and marked packets bypass the rules. Traffic may go directly to the internet when the service stops. Always open new connections after changing the rules.

### Container discovery

The manager checks whether the route to `1.1.1.1` goes through `docker_gwbridge` and matches each task by its IP and MAC address pair. Other Docker bridges, host networking, remote nodes, and shared network namespaces are unsupported.

Use **5** whenever Docker recreates a task. A new task may connect directly until you sync. If Docker reuses both addresses for a different task, the old rule may apply to that task.

### Startup and retries

At startup, the manager waits for two identical snapshots of the assigned tasks, taken two seconds apart. It waits up to 40 seconds for missing assignments. If some tasks are available and stable, it applies rules for those tasks. If all assigned tasks are missing, startup fails.

systemd retries after five seconds and allows up to three starts in ten minutes. If systemd reaches that limit, resolve the underlying issue, run `sudo systemctl reset-failed vless-manager`, and select **6**.

The manager does not continuously poll Docker. Use **5** to pick up tasks that come online later.

### Network and firewall

The manager uses TCP port `15679` on the Docker gateway address and a dedicated nftables table, `ip vless_manager`. It reads the gateway address from Docker IPAM and finds the matching interface among the node's addresses. Startup stops if the manager cannot identify a unique match.

The manager leaves IP policy routing rules and firewall settings in place. If UFW blocks the connection in the INPUT chain, stop the test.

### Credentials

The manager stores profile credentials in plain text in `/etc/vless-manager/config.json` and the runtime file `/run/vless-manager/sing-box.json`. Both files are restricted to root. Keep them private and replace any credentials you have exposed.

### Stop the service and inspect the logs

The first command below stops the VPN and disables startup at boot. The remaining commands show recent logs, nftables tables, and IPv4 policy routing rules. The unit's `ExecStopPost` hook removes the manager's rules. If cleanup fails, inspect the remaining rules manually. **Do not flush the entire ruleset.**

```bash
sudo systemctl disable --now vless-manager.service
sudo journalctl -u vless-manager.service -n 40 --no-pager
sudo nft list tables
ip -4 rule show
```

## Testing and verification for 1.1.0

Run the unit tests as a regular Ubuntu user from the directory containing `manager.py` and `test_manager.py`.

```bash
python3 -B -m unittest -v test_manager
```

All 22 unit tests passed on Ubuntu 24.04.4. Separate integration tests on a node running sing-box 1.14.11 covered two profiles, routing for Swarm services and a standalone container, DIRECT access, adding and removing bypass hosts, deleting an assigned profile, restarting the service, manually syncing rules, and starting the service automatically after a reboot.

The network tests used a local VLESS server with WebSocket and TLS. Server logs confirmed which connections passed through the tunnel. Check your external provider's availability and stability separately.

See [sing-box REDIRECT](https://sing-box.sagernet.org/en/docs/configuration/inbound/redirect/) and [SagerNet packages](https://sing-box.sagernet.org/en/docs/installation/package-manager/).
