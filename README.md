# Ansible Role: fake_firewall ([Ludus](https://ludus.cloud))

Companion to `ludus_fake_idrac`. Deploys a **fake mfa-sense 2.7.2 firewall web GUI**
in Docker with **real iptables control** over the iDRAC companion port.

---

## Teaching objectives

> Network appliances shipped with factory credentials are as dangerous as any server.
> `admin / pfsense` is a well-known default for common open-source firewall platforms.
> The two-step CTF forces participants to interact with both the firewall management
> plane AND the OOB server management interface — mirroring a realistic attack path.
>
> Additional lesson: firewall rule ordering. ACCEPT rules must come before DENY rules.
> Adding a catch-all DROP without first inserting a specific ACCEPT for your own IP
> locks you out — exactly as it would on a real device.

---

## Architecture

```
Ludus VM (Debian 12)
  ├── Docker: fake_firewall  network_mode: host + cap_add NET_ADMIN
  │     gunicorn → 0.0.0.0:FW_PORT (default 9443)
  │     Flask app: login, dashboard, /firewall/rules, /api/v1/*
  │     On startup: creates iptables chain FAKE_FW_MGMT, inserts jump from INPUT
  │     If FW_INITIAL_BLOCK=true: appends DROP for IDRAC_PORT
  │
  └── Docker: fake_idrac  network_mode: host
        gunicorn → 0.0.0.0:IDRAC_PORT (default 8443)
```

Both containers use `network_mode: host` so they share the host network stack.
The firewall container writes iptables rules to the host kernel via NET_ADMIN.
The INPUT chain controls access to the iDRAC port because gunicorn binds directly
on the host (no DNAT / PREROUTING involved).

### iptables chain layout

```
INPUT → FAKE_FW_MGMT
          RETURN  127.0.0.0/8          (loopback always exempt — health checks)
          ACCEPT  <student-ip> :8443   (added by student via firewall UI)
          DROP    0.0.0.0/0   :8443    (initial block, added on startup)
```

---

## Requirements

- Target OS: Debian 11/12 or Ubuntu 20.04/22.04
- Ansible collection: `community.docker` (for handlers only)

```bash
ansible-galaxy collection install community.docker
```

---

## Role variables

```yaml
# Port gunicorn binds on (host port, no mapping — network_mode: host)
ludus_fake_firewall_port: 9443

ludus_fake_firewall_install_dir: /opt/fake_firewall

# CTF flag shown after login and in GET /api/v1/system/status JSON
ludus_fake_firewall_flag: "CTF{pfs3ns3_4dm1n_Mgmt_Pl4n3_N1cht_G3s1ch3rt}"

# Fake appliance identity (display only)
ludus_fake_firewall_hostname: "fw-saftladen.local"
ludus_fake_firewall_version:  "mfa-sense 2.7.2-RELEASE"
ludus_fake_firewall_wan_ip:   "10.XX.10.1"    # replace XX with your range octet
ludus_fake_firewall_lan_ip:   "10.XX.10.1"
ludus_fake_firewall_mgmt_ip:  "10.XX.20.250"

# Admin credentials — well-known defaults for this class of appliance
ludus_fake_firewall_admin_user: "admin"
ludus_fake_firewall_admin_pass: "pfsense"

# iDRAC companion — point at the fake_idrac deployment
# Same VM: use 127.0.0.1 (iptables rules affect the shared host network stack)
# Separate VM: use the iDRAC VM's IP (rules only affect local host, not remote)
ludus_fake_firewall_idrac_host:  "127.0.0.1"
ludus_fake_firewall_idrac_port:  8443
ludus_fake_firewall_idrac_label: "SRV-SAFTLADEN-DC01 iDRAC9"

# true = add DROP rule for iDRAC port on startup (recommended for two-step CTF)
ludus_fake_firewall_initial_block: true

ludus_fake_firewall_force_rebuild: false
```

---

## Features

- mfa-sense–branded login page and dashboard (light theme, dark nav)
- Firewall Rules page (`/firewall/rules`) with live iptables control:
  - **Add ACCEPT rule** for a specific source IP → immediately opens iDRAC port for that IP
  - **Block All** → appends DROP rule for all sources
  - **Flush Chain** → removes all rules (iDRAC becomes unrestricted)
- Rule table shows current iptables state, action badges, descriptions, timestamps
- Teaching aid panel explains rule evaluation order
- JSON API endpoints (bonus enumeration targets):
  - `GET  /api/v1/system/status` — returns flag + iDRAC target
  - `GET  /api/v1/firewall/rules` — rule list from iptables chain
  - `POST /api/v1/firewall/allow` — `{"src_ip":"x.x.x.x"}` adds ACCEPT rule
  - `POST /api/v1/firewall/flush` — removes all chain rules

---

## Two-step CTF flow

```
Step 1 — discover and exploit the firewall
  nmap -p 9443 <target>
  http://<target>:9443  →  admin / pfsense  →  Flag 1

Step 2 — use the firewall to unlock the iDRAC
  Firewall → Rules → MGMT
  Add ACCEPT rule for <your-ip>  →  click "Add ACCEPT Rule"

Step 3 — exploit the now-reachable iDRAC
  http://<target>:8443  →  root / calvin  →  Flag 2
```

---

## Dependencies

None.

---

## Example Ludus range config (same VM)

```yaml
ludus:
  - vm_name: "{{ range_id }}-mgmt-sim-debian12"
    hostname: "{{ range_id }}-SL-MGMT"
    template: debian-12-x64-server-template
    vlan: 20
    ip_last_octet: 250
    ram_gb: 3
    cpus: 2
    linux: true
    testing:
      snapshot: true
      block_internet: false   # needed for Docker image pull on first deploy
    roles:
      - mojeda101.fake_idrac
      - mojeda101.fake_firewall
    role_vars:
      # fake_idrac
      ludus_fake_idrac_flag:     "CTF{0OB_1DR4C_D3f4ult_R00t_C4lv1n_G3fund3n}"
      ludus_fake_idrac_hostname: "SRV-SAFTLADEN-DC01"
      ludus_fake_idrac_port:     8443
      # fake_firewall
      ludus_fake_firewall_flag:              "CTF{pfs3ns3_4dm1n_Mgmt_Pl4n3_N1cht_G3s1ch3rt}"
      ludus_fake_firewall_hostname:          "fw-saftladen.local"
      ludus_fake_firewall_idrac_host:        "127.0.0.1"
      ludus_fake_firewall_idrac_port:        8443
      ludus_fake_firewall_initial_block:     true

  - vm_name: "{{ range_id }}-kali-attacker"
    hostname: "{{ range_id }}-SL-KALI"
    template: kali-x64-desktop-template
    vlan: 99
    ip_last_octet: 1
    ram_gb: 6
    cpus: 4
    linux: true

network:
  inter_vlan_default: REJECT
  rules:
    - name: "Kali → mgmt-sim: both CTF ports"
      vlan_src: 99
      ip_last_octet_src: 1
      vlan_dst: 20
      ip_last_octet_dst: 250
      protocol: tcp
      ports: "8443, 9443"
      action: ACCEPT
```

Deploy:
```bash
ludus ansible roles add -f ludus_fake_firewall.zip
ludus range deploy -t user-defined-roles
```

---

## Network segmentation note

The Ludus router ACCEPT rule for ports 8443 and 9443 lets external traffic reach
the VM. The iDRAC port is then blocked a second time at the host level via iptables
(the fake firewall chain). Students must work through both layers — demonstrating
that router-level rules alone are not sufficient protection for OOB management.

---

## Notes

- `python3-docker` is installed via `apt` (not pip) to comply with Debian 12 PEP 668.
- Docker images are always built with `--no-cache` to prevent stale cached layers.
- The loopback exemption uses `-s 127.0.0.0/8` (source IP) rather than `-i lo`
  (interface) because interface matching is unreliable in user-defined iptables chains.
- `wait_for` (TCP port check) is used for health checks rather than `uri` — more
  robust when iptables rules are active on the same host.

---

## CTF difficulty hints

| Level  | Hint |
|---|---|
| Easy   | "There is a firewall on port 9443 and a management interface on port 8443." |
| Medium | "The management port is blocked. Something on the network controls it." |
| Hard   | No hints — full nmap discovery, service identification, credential research. |

---

## License

MIT

## Author

This role was created by [mojeda101](https://github.com/mojeda101) for [Ludus](https://ludus.cloud/).

