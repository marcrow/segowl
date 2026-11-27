# Add the missing management ports to the admin Port Group

Status: ready-for-agent
Blocked by: –
Spec: ../spec.md
Type: task

## What

Add to `admin` in `segowl/defaults/port_groups.csv` (all TCP):

- 47001 WinRM listener
- 2375, 2376 Docker API; 6443 Kubernetes API; 10250 kubelet; 2379 etcd
- 5480 vCenter VAMI; 8006 Proxmox VE; 9440 Nutanix Prism
- 8728, 8729 MikroTik API; 830 NETCONF; 4786 Cisco Smart Install
- 4505, 4506 Salt master; 17990 iLO remote console
- Already in nmap's top 1000, added for highlight/policy: 902, 2179, 16992, 16993, 17988

Port Labels (`segowl/defaults/port_labels.csv`): add 47001 (Microsoft WinRM listener, admin), 1311 (Dell OpenManage), 2381 (HPE System Management Homepage); tag 2379 `admin`. Second-tier candidates (Veeam 9392/9419, Puppet 8140, SCCM 2701, Dameware 6129, Fortinet 541, Panorama 3978, Check Point 18190, XClarity 3900, Cisco IMC 2068) stay labels only.

Kept as is for now: 514/tcp (also TCP syslog), 5902-5903.

## Acceptance

- A test pins the `admin` group contents (none does today).
- Docs: the admin group list in the guide, if any, matches.
